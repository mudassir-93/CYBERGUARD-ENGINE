import importlib.util
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from unittest.mock import patch
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server as api_server

# The anomaly-scoring API test requires the optional scikit-learn/joblib stack.
# It must skip cleanly when those dependencies are absent instead of failing the
# core API suite.
_ML_AVAILABLE = importlib.util.find_spec("sklearn") is not None


class IncidentApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.application = api_server.create_application(self.temp.name)
        self.httpd = api_server.create_server("127.0.0.1", 0, self.application)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.httpd.server_port)

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        self.application.close()
        self.temp.cleanup()

    def request_json(self, path, method="GET", payload=None, headers=None):
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request_headers = {"Content-Type": "application/json"} if data is not None else {}
        request_headers.update(headers or {})
        request = Request(self.base + path, data=data, method=method,
                          headers=request_headers)
        with urlopen(request, timeout=3) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def wait_for_rag_query(self, query_id):
        for _ in range(100):
            status, body = self.request_json("/api/rag/query/" + query_id)
            if status != 202:
                return status, body
            time.sleep(0.01)
        self.fail("RAG query did not finish")

    def request_csv(self, path, filename, content):
        request = Request(self.base + path, data=content, method="POST", headers={
            "Content-Type": "text/csv",
            "X-Dataset-Name": quote(filename, safe=""),
        })
        with urlopen(request, timeout=3) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def request_rag_document(self, filename, content):
        request = Request(self.base + "/api/rag/documents", data=content, method="POST", headers={
            "Content-Type": "text/plain; charset=utf-8",
            "X-Document-Name": quote(filename, safe=""),
        })
        with urlopen(request, timeout=3) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def test_health_endpoint(self):
        status, body = self.request_json("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")

    def test_deployment_health_endpoint_does_not_expose_application_details(self):
        status, body = self.request_json("/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"status": "ok"})

    def test_simulator_routes_packets_and_persists_path_and_rule_evaluations(self):
        status, topology = self.request_json("/api/simulator/topology")
        self.assertEqual(status, 200)
        self.assertIn("FW-01", [node["id"] for node in topology["nodes"]])

        status, routed = self.request_json("/api/simulator/route", "POST", {
            "source": "PC-01",
            "destination": "Server",
            "protocol": "TCP",
            "destination_port": 23,
        })
        self.assertEqual(status, 201)
        event = routed["event"]
        self.assertEqual(event["status"], "blocked")
        self.assertEqual(event["path"], ["PC-01", "SW-01", "FW-01", "SW-02", "Server"])
        self.assertEqual(event["hops"], 4)
        self.assertEqual(event["rule_evaluations"][0]["matched_rule"], "block-telnet")

        status, history = self.request_json("/api/simulator/events")
        self.assertEqual(status, 200)
        self.assertEqual(history["total"], 1)
        self.assertEqual(history["events"][0]["id"], event["id"])

    def test_simulator_rejects_invalid_host_and_port(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/simulator/route", "POST", {
                "source": "unknown",
                "destination": "Server",
                "protocol": "TCP",
                "destination_port": 80,
            })
        self.assertEqual(caught.exception.code, 400)
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/simulator/route", "POST", {
                "source": "PC-01",
                "destination": "Server",
                "protocol": "TCP",
                "destination_port": True,
            })
        self.assertEqual(caught.exception.code, 400)
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/simulator/route", "POST", {
                "source": "PC-01",
                "destination": "Server",
                "protocol": ["TCP"],
                "destination_port": 80,
            })
        self.assertEqual(caught.exception.code, 400)

    def test_settings_api_reads_updates_and_masks_secret_values(self):
        status, initial = self.request_json("/api/settings")
        self.assertEqual(status, 200)
        self.assertNotIn("CYBERGUARD_THREATFOX_API_KEY", initial["settings"])
        self.assertIn("CYBERGUARD_PORT", initial["settings"])

        status, updated = self.request_json("/api/settings", "PUT", {
            "settings": {
                "CYBERGUARD_OLLAMA_MODEL": "qwen3:8b",
                "CYBERGUARD_THREATFOX_API_KEY": "test-key-not-returned",
            }
        })
        self.assertEqual(status, 200)
        self.assertEqual(updated["settings"]["CYBERGUARD_OLLAMA_MODEL"], "qwen3:8b")
        self.assertTrue(updated["secrets"]["CYBERGUARD_THREATFOX_API_KEY"]["configured"])
        self.assertNotIn("test-key-not-returned", json.dumps(updated))

        status, checked = self.request_json("/api/settings/check", "POST", {"service": "anomaly_model"})
        self.assertEqual(status, 200)
        self.assertFalse(checked["healthy"])

    def test_settings_api_validates_clear_flag_and_service_name(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/settings", "PUT", {
                "settings": {"CYBERGUARD_OLLAMA_MODEL": "qwen3:8b"},
                "clear_threatfox_api_key": "yes",
            })
        self.assertEqual(caught.exception.code, 400)
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/settings/check", "POST", {"service": "unknown"})
        self.assertEqual(caught.exception.code, 400)

    def test_detection_ingest_list_and_status_update(self):
        detection = {
            "type": "brute_force", "source_ip": "10.0.0.21",
            "destination_ip": "10.0.0.10", "destination_port": 22,
            "protocol": "TCP", "evidence": {"failed_attempts": 8}
        }
        status, created = self.request_json("/api/detections", "POST", detection)
        self.assertEqual(status, 201)
        status, correlated = self.request_json("/api/detections", "POST", detection)
        self.assertEqual(status, 200)
        self.assertTrue(correlated["correlated"])
        incident_id = created["incident"]["id"]
        status, listing = self.request_json("/api/incidents")
        self.assertEqual(status, 200)
        self.assertEqual(listing["summary"]["total"], 1)
        status, updated = self.request_json(
            "/api/incidents/" + incident_id + "/status", "PATCH", {"status": "acknowledged"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(updated["incident"]["status"], "acknowledged")

    def test_reports_api_aggregates_persisted_incidents_and_detection_occurrences(self):
        detection = {
            "type": "brute_force", "source_ip": "10.0.0.21",
            "destination_ip": "10.0.0.10", "destination_port": 22,
        }
        self.request_json("/api/detections", "POST", detection)
        self.request_json("/api/detections", "POST", detection)
        self.request_json("/api/detections", "POST", {
            "type": "dos", "source_ip": "10.0.0.30", "destination_ip": "10.0.0.10",
        })

        status, report = self.request_json("/api/reports")

        self.assertEqual(status, 200)
        self.assertEqual(report["incident_summary"]["total"], 2)
        self.assertEqual(report["incident_summary"]["open"], 2)
        self.assertEqual(report["detection_types"]["brute_force"], {"incidents": 1, "detections": 2})
        self.assertEqual(report["detection_types"]["dos"], {"incidents": 1, "detections": 1})
        self.assertEqual(report["detection_types"]["port_scan"], {"incidents": 0, "detections": 0})

    def test_knowledge_api_crud_search_archive_and_delete(self):
        status, created = self.request_json("/api/knowledge", "POST", {
            "category": "detection_rule",
            "title": "SSH brute-force triage",
            "content": "Review repeated failed SSH attempts before escalating.",
            "tags": ["ssh", "triage"],
        })
        self.assertEqual(status, 201)
        entry = created["entry"]
        self.assertFalse(entry["archived"])

        status, listing = self.request_json("/api/knowledge?q=brute-force&category=detection_rule")
        self.assertEqual(status, 200)
        self.assertEqual(listing["total"], 1)
        self.assertEqual(listing["entries"][0]["id"], entry["id"])

        status, updated = self.request_json(
            "/api/knowledge/" + entry["id"], "PATCH", {"archived": True}
        )
        self.assertEqual(status, 200)
        self.assertTrue(updated["entry"]["archived"])
        self.assertEqual(self.request_json("/api/knowledge")[1]["total"], 0)
        self.assertEqual(
            self.request_json("/api/knowledge?include_archived=true")[1]["total"], 1
        )

        status, restored = self.request_json(
            "/api/knowledge/" + entry["id"], "PATCH", {"title": "SSH review"}
        )
        self.assertEqual(status, 200)
        self.assertTrue(restored["entry"]["archived"])
        self.assertEqual(restored["entry"]["title"], "SSH review")
        request = Request(self.base + "/api/knowledge/" + entry["id"], method="DELETE")
        with urlopen(request, timeout=3) as response:
            deleted = json.loads(response.read().decode("utf-8"))
            self.assertEqual(response.status, 200)
        self.assertTrue(deleted["deleted"])
        self.assertEqual(self.request_json("/api/knowledge?include_archived=true")[1]["total"], 0)

    def test_knowledge_evidence_includes_incident_evidence_and_append_only_notes(self):
        status, created = self.request_json("/api/detections", "POST", {
            "type": "port_scan",
            "source_ip": "10.0.0.9",
            "destination_ip": "10.0.0.10",
            "evidence": {"ports_touched": [22, 80, 443]},
        })
        incident_id = created["incident"]["id"]
        self.request_json(
            "/api/incidents/" + incident_id + "/notes",
            "POST",
            {"note": "Validated against firewall logs", "author": "analyst"},
        )

        status, result = self.request_json("/api/knowledge/evidence?q=firewall")
        self.assertEqual(status, 200)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["records"][0]["incident"]["id"], incident_id)
        self.assertEqual(
            result["records"][0]["analyst_notes"][0]["note"],
            "Validated against firewall logs",
        )

    def test_knowledge_api_rejects_invalid_entries_and_filters(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/knowledge", "POST", {
                "category": "not-a-category", "title": "Bad", "content": "Bad",
            })
        self.assertEqual(caught.exception.code, 400)
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/knowledge?include_archived=yes")
        self.assertEqual(caught.exception.code, 400)

    def test_native_simulation_endpoint_returns_ingestion_summary(self):
        report = {"detections_received": 4, "incidents_created": 4, "detections_correlated": 0,
                  "by_type": {"port_scan": 1, "brute_force": 1, "dos": 1, "lateral_movement": 1}}
        with patch.object(self.application, "run_simulation", return_value=report):
            status, body = self.request_json("/api/simulate", "POST", {})
        self.assertEqual(status, 200)
        self.assertEqual(body["detections_received"], 4)

    def test_live_monitor_status_endpoint(self):
        with patch.object(self.application.live_monitor, "status", return_value={"available": False, "running": False}):
            status, body = self.request_json("/api/live/status")
        self.assertEqual(status, 200)
        self.assertFalse(body["available"])

    def test_live_interface_endpoint_reports_optional_dependency(self):
        with patch.object(self.application, "list_interfaces", side_effect=RuntimeError("Scapy is missing")):
            with self.assertRaises(HTTPError) as caught:
                self.request_json("/api/live/interfaces")
        self.assertEqual(caught.exception.code, 503)

    def test_live_start_and_stop_endpoints(self):
        with patch.object(self.application.live_monitor, "start", return_value={"running": True}) as start:
            status, body = self.request_json("/api/live/start", "POST", {"interface": "test0"})
        self.assertEqual(status, 200)
        self.assertTrue(body["running"])
        start.assert_called_once_with("test0")
        with patch.object(self.application.live_monitor, "stop", return_value={"running": False}):
            status, body = self.request_json("/api/live/stop", "POST")
        self.assertEqual(status, 200)
        self.assertFalse(body["running"])

    def test_live_capture_controls_reject_non_loopback_clients(self):
        with patch.object(api_server.CyberGuardHandler, "_is_loopback_client", return_value=False):
            with self.assertRaises(HTTPError) as caught:
                self.request_json("/api/live/start", "POST", {"interface": "test0"})
        self.assertEqual(caught.exception.code, 403)

    def test_threatfox_sync_endpoint_uses_application_service(self):
        expected = {"received": 3, "accepted": 2, "skipped": 1,
                    "indicators": [], "inserted": 2, "updated": 0, "total_processed": 2}
        with patch.object(self.application, "sync_threatfox", return_value=expected) as sync:
            status, body = self.request_json("/api/threat-intel/sync", "POST", {"days": 2})
        self.assertEqual(status, 200)
        self.assertEqual(body, expected)
        sync.assert_called_once_with(2)

    def test_threatfox_sync_endpoint_validates_days(self):
        with patch.object(self.application, "sync_threatfox", side_effect=ValueError("days must be an integer from 1 to 7")):
            with self.assertRaises(HTTPError) as caught:
                self.request_json("/api/threat-intel/sync", "POST", {"days": 99})
        self.assertEqual(caught.exception.code, 400)

    def test_threatfox_sync_endpoint_rejects_non_loopback_clients(self):
        with patch.object(api_server.CyberGuardHandler, "_is_loopback_client", return_value=False):
            with self.assertRaises(HTTPError) as caught:
                self.request_json("/api/threat-intel/sync", "POST", {"days": 1})
        self.assertEqual(caught.exception.code, 403)

    def test_threat_intel_import_and_incident_enrichment_and_notes(self):
        detection = {"type": "port_scan", "source_ip": "203.0.113.88",
                     "destination_ip": "10.0.0.10", "evidence": {"hostname": "ioc.example"}}
        _, created = self.request_json("/api/detections", "POST", detection)
        incident_id = created["incident"]["id"]
        with patch.object(api_server.CyberGuardHandler, "_is_loopback_client", return_value=True):
            status, imported = self.request_json("/api/threat-intel/import", "POST", {
                "indicators": [{"type": "ip", "value": "203.0.113.88", "source": "test-feed", "confidence": 90},
                               {"type": "domain", "value": "ioc.example", "source": "test-feed"}]
            })
            self.assertEqual(imported["inserted"], 2)
            status, filtered = self.request_json("/api/threat-intel?type=domain&q=ioc.example")
            self.assertEqual(status, 200)
            self.assertEqual([item["value"] for item in filtered["indicators"]], ["ioc.example"])
            status, no_match = self.request_json("/api/threat-intel?q=not-present")
            self.assertEqual(status, 200)
            self.assertEqual(no_match["indicators"], [])
            status, note = self.request_json("/api/incidents/" + incident_id + "/notes", "POST",
                                             {"note": "Matched a local test feed", "author": "tester"})
        self.assertEqual(status, 201)
        self.assertEqual(note["note"]["author"], "tester")
        status, detail = self.request_json("/api/incidents/" + incident_id)
        self.assertEqual(status, 200)
        self.assertEqual(len(detail["incident"]["threat_intel_matches"]), 2)
        self.assertEqual(len(detail["incident"]["analyst_notes"]), 1)

    def test_threat_intel_search_rejects_oversized_queries(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/threat-intel?q=" + "a" * 201)
        self.assertEqual(caught.exception.code, 400)

    def test_threat_intel_writes_reject_non_loopback_clients(self):
        with patch.object(api_server.CyberGuardHandler, "_is_loopback_client", return_value=False):
            with self.assertRaises(HTTPError) as caught:
                self.request_json("/api/threat-intel/import", "POST", {
                    "indicators": [{"type": "ip", "value": "203.0.113.1"}]
                })
        self.assertEqual(caught.exception.code, 403)

    def test_all_api_routes_reject_non_loopback_clients(self):
        with patch.object(api_server.CyberGuardHandler, "_is_loopback_client", return_value=False):
            for path, method, payload in (
                ("/api/health", "GET", None),
                ("/api/detections", "POST", {"type": "port_scan", "source_ip": "10.0.0.1"}),
                ("/api/incidents/CG-NOTREAL/status", "PATCH", {"status": "resolved"}),
            ):
                with self.subTest(path=path):
                    with self.assertRaises(HTTPError) as caught:
                        self.request_json(path, method, payload)
                    self.assertEqual(caught.exception.code, 403)

    def test_non_loopback_api_requires_and_accepts_configured_bearer_token(self):
        with patch.dict("os.environ", {"CYBERGUARD_API_TOKEN": "x" * 40}):
            with patch.object(api_server.CyberGuardHandler, "_is_loopback_client", return_value=False):
                with self.assertRaises(HTTPError) as caught:
                    self.request_json("/api/health")
                self.assertEqual(caught.exception.code, 403)
                status, body = self.request_json(
                    "/api/health",
                    headers={"Authorization": "Bearer " + "x" * 40},
                )
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")

    @unittest.skipUnless(_ML_AVAILABLE, "optional scikit-learn ML dependencies are not installed")
    def test_anomaly_scoring_api_uses_configured_local_model(self):
        import os
        from ml_isolation_forest import FEATURES, save_model, train_model
        rows = [{name: 10 + (index % 5) * 0.2 for name in FEATURES} for index in range(60)]
        model_path = Path(self.temp.name) / "api-model.joblib"
        save_model(train_model(rows), model_path)
        with patch.dict(os.environ, {"CYBERGUARD_ANOMALY_MODEL": str(model_path)}):
            status, body = self.request_json("/api/anomaly/score", "POST",
                                             {"features": {name: 10.2 for name in FEATURES}})
        self.assertEqual(status, 200)
        self.assertEqual(body["result"]["algorithm"], "IsolationForest")
        status, history = self.request_json("/api/anomaly/history")
        self.assertEqual(status, 200)
        self.assertEqual(history["total"], 1)
        self.assertEqual(history["entries"][0]["result"], body["result"])

    def test_anomaly_history_validates_limit_and_returns_persisted_results(self):
        self.application.incidents.record_anomaly_score({
            "anomalous": False,
            "score": 3.2,
            "algorithm": "IsolationForest",
            "reasons": [],
        })
        status, history = self.request_json("/api/anomaly/history?limit=1")
        self.assertEqual(status, 200)
        self.assertEqual(history["total"], 1)
        self.assertFalse(history["entries"][0]["result"]["anomalous"])
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/anomaly/history?limit=0")
        self.assertEqual(caught.exception.code, 400)

    def test_anomaly_scoring_api_requires_configured_model(self):
        import os
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(HTTPError) as caught:
                self.request_json("/api/anomaly/score", "POST", {"features": {}})
        self.assertEqual(caught.exception.code, 503)

        def test_anomaly_status_reports_configuration_and_feature_schema(self):
            import os
            with patch.dict(os.environ, {}, clear=True):
                status, body = self.request_json("/api/anomaly/status")
            self.assertEqual(status, 200)
            self.assertFalse(body["configured"])
            self.assertEqual(body["algorithm"], "IsolationForest")
            self.assertEqual(body["feature_schema_version"], 1)
            self.assertIn("packet_rate", body["features"])
            self.assertIn("dependencies_available", body)

    def test_anomaly_dataset_api_uploads_and_lists_validated_csv(self):
        from application import DEMO_DATASET_PATH
        content = DEMO_DATASET_PATH.read_bytes()
        status, uploaded = self.request_csv("/api/anomaly/datasets", "flows from user.csv", content)
        self.assertEqual(status, 201)
        self.assertEqual(uploaded["rows"], 144)
        status, listing = self.request_json("/api/anomaly/datasets")
        self.assertEqual(status, 200)
        self.assertEqual([dataset["id"] for dataset in listing["datasets"]], ["demo", uploaded["id"]])

    def test_anomaly_dataset_api_rejects_invalid_csv_and_non_loopback_upload(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_csv("/api/anomaly/datasets", "bad.csv", b"wrong,columns\n1,2\n")
        self.assertEqual(caught.exception.code, 400)
        with patch.object(api_server.CyberGuardHandler, "_is_loopback_client", return_value=False):
            with self.assertRaises(HTTPError) as caught:
                self.request_csv("/api/anomaly/datasets", "flows.csv", b"some data")
        self.assertEqual(caught.exception.code, 403)

    def test_analyst_explanation_endpoint_returns_local_model_result(self):
        incident, _ = self.application.incidents.ingest({
            "type": "port_scan", "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20", "evidence": {"distinct_ports": 12},
        })
        expected = {"model": "llama3.2:3b", "explanation": "A scan-like pattern was observed."}
        with patch.object(self.application, "explain_incident", return_value=expected) as explain:
            status, body = self.request_json("/api/analyst/explain", "POST",
                                             {"incident_id": incident["id"]})
        self.assertEqual(status, 200)
        self.assertEqual(body, expected)
        explain.assert_called_once_with(incident["id"])

    def test_analyst_endpoint_reports_missing_incident(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/analyst/explain", "POST", {"incident_id": "CG-MISSING"})
        self.assertEqual(caught.exception.code, 404)

    def test_analyst_endpoint_requires_incident_id(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/analyst/explain", "POST", {})
        self.assertEqual(caught.exception.code, 400)

    def test_analyst_endpoint_rejects_non_loopback_clients(self):
        with patch.object(api_server.CyberGuardHandler, "_is_loopback_client", return_value=False):
            with self.assertRaises(HTTPError) as caught:
                self.request_json("/api/analyst/explain", "POST", {"incident_id": "CG-1"})
        self.assertEqual(caught.exception.code, 403)

    def test_invalid_detection_returns_client_error(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/detections", "POST", {"type": "not-a-rule"})
        self.assertEqual(caught.exception.code, 400)


    def test_server_refuses_non_loopback_bind_addresses(self):
        with patch.dict("os.environ", {"CYBERGUARD_API_TOKEN": ""}):
            for host in ("0.0.0.0", "192.168.1.10", "8.8.8.8", "localhost"):
                with self.subTest(host=host):
                    with self.assertRaises(ValueError):
                        api_server.create_server(host=host, port=0, application=self.application)

        with patch.dict("os.environ", {"CYBERGUARD_API_TOKEN": "x" * 40}):
            server = api_server.create_server("0.0.0.0", 0, self.application)
            server.server_close()

    def test_static_server_exposes_only_dashboard_assets(self):
        for path in ("/README.md", "/backend/server.py", "/.git/config", "/docs/architecture.md",
                     "/%2e%2e/README.md"):
            with self.subTest(path=path):
                with self.assertRaises(HTTPError) as caught:
                    self.request_json(path)
                self.assertEqual(caught.exception.code, 404)

    def test_static_dashboard_response_has_security_headers(self):
        with urlopen(self.base + "/", timeout=3) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(response.headers.get("Referrer-Policy"), "no-referrer")
            policy = response.headers.get("Content-Security-Policy", "")
            self.assertIn("default-src 'self'", policy)
            self.assertIn("style-src-elem 'self' https://fonts.googleapis.com 'unsafe-inline'", policy)
            self.assertIn("style-src-attr 'unsafe-inline'", policy)

    def test_built_javascript_assets_use_executable_mime_type(self):
        with tempfile.TemporaryDirectory() as directory:
            dist = Path(directory)
            assets = dist / "assets"
            assets.mkdir()
            (assets / "index-test.js").write_text("console.log('test')", encoding="utf-8")
            with patch.object(api_server, "DASHBOARD_DIST", dist):
                with urlopen(self.base + "/assets/index-test.js", timeout=3) as response:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.headers.get("Content-Type"), "text/javascript")

    def test_rag_status_reports_configuration(self):
        status, body = self.request_json("/api/rag/status")
        self.assertEqual(status, 200)
        self.assertIn("configured", body)
        self.assertIn("chunks", body)

    def test_rag_query_requires_question(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/rag/query", "POST", {})
        self.assertEqual(caught.exception.code, 400)

    def test_rag_ingest_rejects_non_list_identifiers(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/rag/ingest", "POST", {"identifiers": "not-a-list"})
        self.assertEqual(caught.exception.code, 400)

    def test_rag_query_returns_grounded_answer(self):
        from unittest.mock import Mock
        query = Mock()
        query.query.return_value = Mock(
            answer="Port scan detection is covered in the guide.",
            citations=["Port Scan Guide (docs/guide.md)"],
            evidence_sufficient=True,
            model="test-model",
        )
        self.application._rag = {"query": query, "store": Mock(), "ingestion": Mock()}
        status, accepted = self.request_json(
            "/api/rag/query", "POST", {"question": "How is port scan detected?"}
        )
        self.assertEqual(status, 202)
        status, body = self.wait_for_rag_query(accepted["query_id"])
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "complete")
        self.assertEqual(body["result"]["answer"], "Port scan detection is covered in the guide.")
        self.assertIn("citations", body["result"])
        self.assertTrue(body["result"]["evidence_sufficient"])
        query.query.assert_called_once()

    def test_rag_query_returns_json_for_unexpected_server_errors(self):
        from unittest.mock import Mock
        query = Mock()
        query.query.side_effect = OSError("test transport failure")
        self.application._rag = {"query": query, "store": Mock(), "ingestion": Mock()}

        status, accepted = self.request_json(
            "/api/rag/query", "POST", {"question": "How is RAG indexed?"}
        )
        self.assertEqual(status, 202)
        with self.assertRaises(HTTPError) as caught:
            self.wait_for_rag_query(accepted["query_id"])

        self.assertEqual(caught.exception.code, 500)
        body = json.loads(caught.exception.read().decode("utf-8"))
        self.assertEqual(body["error"], "RAG query failed; check backend logs")

    def test_rag_query_returns_pending_while_model_work_is_running(self):
        started = threading.Event()
        release = threading.Event()

        def slow_query(question, limit):
            started.set()
            release.wait(timeout=2)
            return {
                "answer": "CyberGuard is a defensive security project.",
                "citations": ["architecture.md"],
                "evidence_sufficient": True,
                "model": "test-model",
            }

        with patch.object(self.application, "rag_query", side_effect=slow_query):
            try:
                status, accepted = self.request_json(
                    "/api/rag/query", "POST", {"question": "What is CyberGuard about?"}
                )
                self.assertEqual(status, 202)
                self.assertTrue(started.wait(timeout=1))
                status, pending = self.request_json(
                    "/api/rag/query/" + accepted["query_id"]
                )
                self.assertEqual(status, 202)
                self.assertEqual(pending["status"], "pending")
                release.set()
                status, completed = self.wait_for_rag_query(accepted["query_id"])
                self.assertEqual(status, 200)
                self.assertEqual(completed["status"], "complete")
                self.assertEqual(
                    completed["result"]["answer"],
                    "CyberGuard is a defensive security project.",
                )
            finally:
                release.set()

    def test_rag_document_upload_persists_and_indexes_text(self):
        from unittest.mock import Mock
        self.application._rag["upload_ingestion"].embeddings.embed = Mock(return_value=[1.0, 0.0])
        content = b"CyberGuard RAG upload integration test."

        status, body = self.request_rag_document("network notes.md", content)

        self.assertEqual(status, 201)
        self.assertEqual(body["document"]["name"], "network-notes.md")
        self.assertEqual(body["documents_indexed"], 1)
        self.assertEqual(body["chunks_total"], 1)
        chunk = self.application._rag["store"].all_chunks()[0]
        self.assertIn("RAG upload integration test", chunk.content)
        self.assertTrue(chunk.source.endswith("/network-notes.md"))
        stored_path = Path(self.temp.name) / "rag_uploads" / body["document"]["id"]
        self.assertEqual(stored_path.read_bytes(), content)

    def test_rag_document_upload_rejects_unsafe_names_and_binary_content(self):
        for filename, content in (
            ("../outside.md", b"text"),
            ("notes.pdf", b"text"),
            ("notes.md", b"\xff\xfe"),
        ):
            with self.subTest(filename=filename):
                with self.assertRaises(HTTPError) as caught:
                    self.request_rag_document(filename, content)
                self.assertEqual(caught.exception.code, 400)

    def test_rag_document_upload_rejects_oversized_content(self):
        request = Request(
            self.base + "/api/rag/documents",
            data=b"x" * (api_server.MAX_RAG_DOCUMENT_BYTES + 1),
            method="POST",
            headers={
                "Content-Type": "text/plain",
                "X-Document-Name": quote("large.md", safe=""),
            },
        )
        with self.assertRaises(HTTPError) as caught:
            urlopen(request, timeout=3)
        self.assertEqual(caught.exception.code, 413)

    def test_graph_analyze_returns_structured_analysis(self):
        status, body = self.request_json("/api/graph/analyze")
        self.assertEqual(status, 200)
        self.assertIn("graph", body)
        self.assertIn("adjacency", body)

    def test_graph_incident_reports_missing(self):
        with self.assertRaises(HTTPError) as caught:
            self.request_json("/api/graph/incidents/CG-NOTREAL")
        self.assertEqual(caught.exception.code, 404)

if __name__ == "__main__":
    unittest.main()
