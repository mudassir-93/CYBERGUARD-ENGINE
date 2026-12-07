import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from application import CyberGuardApplication, create_application
from incidents import IncidentStore
from threat_intel import ThreatIntelStore


class ApplicationCompositionTests(unittest.TestCase):
    def test_injected_services_are_owned_by_application(self):
        with tempfile.TemporaryDirectory() as directory:
            store = IncidentStore(Path(directory) / "incidents.sqlite3")
            intel = ThreatIntelStore(store.database_path)
            live_monitor = Mock()
            runner = Mock(return_value={"detections_received": 0})
            provider = Mock(return_value=[{"name": "loopback", "description": "test"}])
            application = CyberGuardApplication(
                incident_store=store,
                threat_intel=intel,
                live_monitor=live_monitor,
                simulation_runner=runner,
                interface_provider=provider,
            )
            self.assertIs(application.incidents, store)
            self.assertIs(application.threat_intelligence, intel)
            self.assertIs(application.live_monitor, live_monitor)
            self.assertEqual(application.list_interfaces()[0]["name"], "loopback")
            self.assertEqual(application.run_simulation()["detections_received"], 0)
            runner.assert_called_once_with(store=store)
            application.close()
            live_monitor.stop.assert_called_once_with()

    def test_threatfox_sync_persists_normalized_indicators(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            application = create_application(directory)
            feed_result = {
                "indicators": [{"type": "domain", "value": "feed.example", "source": "ThreatFox",
                                "confidence": 90, "severity": "high", "description": "",
                                "tags": [], "first_seen": "2026-11-20T12:00:00+00:00",
                                "last_seen": None, "expires_at": None}],
                "received": 1, "accepted": 1, "skipped": 0,
            }
            with patch("threatfox_feed.ThreatFoxFeed") as feed:
                feed.return_value.fetch.return_value = feed_result
                result = application.sync_threatfox(days=2)
            self.assertEqual((result["inserted"], result["total_processed"]), (1, 1))
            self.assertEqual(application.threat_intelligence.list_indicators()[0]["value"], "feed.example")
            feed.return_value.fetch.assert_called_once_with(days=2)
            application.close()

    def test_live_detection_uses_application_threat_intel_store(self):
        from live_monitor import DetectionWindowEngine

        with tempfile.TemporaryDirectory() as directory:
            application = create_application(directory)
            application.threat_intelligence.import_indicators([{
                "type": "ip", "value": "10.1.1.2", "source": "test-feed",
                "confidence": 95, "severity": "high",
            }])
            application.live_monitor._engine = DetectionWindowEngine(
                lateral_threshold=1, dos_threshold=999
            )
            observation = {
                "source_ip": "10.1.1.2", "destination_ip": "10.1.1.3",
                "protocol": "TCP", "destination_port": 443, "tcp_syn": True,
                "packet_bytes": 64,
            }
            with patch("live_monitor.packet_observation", return_value=observation):
                application.live_monitor._on_packet(object())

            incident = application.incidents.list_incidents()[0]
            matches = incident["evidence"]["observations"][0]["threat_intel_matches"]
            self.assertEqual([item["value"] for item in matches], ["10.1.1.2"])
            application.close()

    def test_factory_creates_isolated_application_database(self):
        with tempfile.TemporaryDirectory() as directory:
            application = create_application(directory)
            self.assertTrue(application.incidents.database_path.exists())
            self.assertEqual(application.incidents.database_path.parent, Path(directory))
            application.close()

    def test_runtime_settings_persist_and_keep_threatfox_secret_masked(self):
        import os

        with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, {"CYBERGUARD_THREATFOX_API_KEY": "environment-key"}
        ):
            application = create_application(directory)
            self.assertTrue(application.settings()["secrets"]["CYBERGUARD_THREATFOX_API_KEY"]["configured"])
            application.update_settings({"CYBERGUARD_THREATFOX_API_KEY": "saved-key"})
            application.update_settings({"CYBERGUARD_OLLAMA_MODEL": "qwen3:8b"})
            public = application.settings()
            self.assertNotIn("CYBERGUARD_THREATFOX_API_KEY", public["settings"])
            self.assertEqual(public["settings"]["CYBERGUARD_OLLAMA_MODEL"], "qwen3:8b")
            application.close()

            restored = create_application(directory)
            self.assertEqual(restored._settings["CYBERGUARD_THREATFOX_API_KEY"], "saved-key")
            restored.update_settings({}, clear_threatfox_api_key=True)
            self.assertFalse(restored.settings()["secrets"]["CYBERGUARD_THREATFOX_API_KEY"]["configured"])
            restored.close()

            cleared = create_application(directory)
            self.assertEqual(cleared._settings["CYBERGUARD_THREATFOX_API_KEY"], "")
            self.assertEqual(cleared._settings["CYBERGUARD_OLLAMA_MODEL"], "qwen3:8b")
            cleared.close()

    def test_relative_data_directory_setting_is_persisted_as_absolute_path(self):
        with tempfile.TemporaryDirectory() as directory:
            application = create_application(directory)
            saved = application.update_settings(
                {"CYBERGUARD_DATA_DIR": "relative-data"}
            )
            expected = str(Path("relative-data").resolve())
            self.assertEqual(
                application._settings["CYBERGUARD_DATA_DIR"], expected
            )
            self.assertEqual(
                saved["settings"]["CYBERGUARD_DATA_DIR"], expected
            )
            application.close()

    def test_runtime_settings_reject_invalid_loopback_and_url_values(self):
        with tempfile.TemporaryDirectory() as directory:
            application = create_application(directory)
            for key, value in (
                ("CYBERGUARD_HOST", "0.0.0.0"),
                ("CYBERGUARD_PORT", "65536"),
                ("CYBERGUARD_OLLAMA_URL", "http://127.0.0.1:not-a-port"),
                ("CYBERGUARD_OLLAMA_URL", "http://[invalid"),
                ("CYBERGUARD_OLLAMA_URL", "http://example.com:11434"),
            ):
                with self.subTest(key=key, value=value):
                    with self.assertRaises(ValueError):
                        application.update_settings({key: value})
            with self.assertRaisesRegex(ValueError, "must be a boolean"):
                application.update_settings(
                    {"CYBERGUARD_OLLAMA_MODEL": "unchanged"},
                    clear_threatfox_api_key="true",
                )
            application.close()

    def test_runtime_service_checks_report_unavailable_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            application = create_application(directory)
            with patch.object(application.analyst, "diagnose", return_value=(False, "Ollama not responding")):
                self.assertEqual(application.check_service("ollama")["message"], "Ollama not responding")
            self.assertFalse(application.check_service("anomaly_model")["healthy"])
            with patch.object(
                application._simulation_bridge,
                "health_check",
                return_value={"healthy": True, "message": "Simulator is ready"},
            ) as check:
                self.assertTrue(application.check_service("simulator")["healthy"])
                check.assert_called_once_with(None)
            with self.assertRaisesRegex(ValueError, "service must be one of"):
                application.check_service("unsupported")
            application.close()

    def test_anomaly_status_reports_feature_schema_without_model(self):
        from unittest.mock import patch
        import os
        with tempfile.TemporaryDirectory() as directory:
            application = create_application(directory)
            with patch.dict(os.environ, {}, clear=True):
                status = application.anomaly_status()
            self.assertFalse(status["configured"])
            self.assertEqual(status["algorithm"], "IsolationForest")
            self.assertEqual(status["feature_schema_version"], 1)
            self.assertIn("packet_rate", status["features"])
            application.close()

    def test_anomaly_score_history_persists_successful_results(self):
        with tempfile.TemporaryDirectory() as directory:
            application = create_application(directory)
            result = {
                "anomalous": True,
                "score": 81.2,
                "algorithm": "IsolationForest",
                "reasons": [{"feature": "packet_rate", "observed": 45}],
            }
            with patch.object(application._anomaly_service, "score", return_value=result):
                self.assertEqual(application.score_anomaly({"packet_rate": 45}), result)
            application.close()

            restored = create_application(directory)
            history = restored.anomaly_score_history()
            self.assertEqual(history["total"], 1)
            self.assertEqual(history["entries"][0]["result"], result)
            self.assertTrue(history["entries"][0]["scored_at"].endswith("+00:00"))
            restored.close()

    def test_anomaly_evaluate_runs_on_synthetic_demo_dataset(self):
        try:
            import sklearn  # noqa: F401
        except ImportError:
            self.skipTest("optional scikit-learn dependencies are not installed")
        with tempfile.TemporaryDirectory() as directory:
            application = create_application(directory)
            report = application.anomaly_evaluate()
            self.assertEqual(report["model"], "IsolationForest")
            self.assertEqual(report["split"]["group_overlap"], 0)
            self.assertIn("false_positive_rate", report["metrics"])
            self.assertIn("precision_malicious", report["metrics"])
            self.assertEqual(report["dataset"]["id"], "demo")
            application.close()

    def test_uploaded_anomaly_dataset_is_validated_and_evaluable(self):
        from application import DEMO_DATASET_PATH
        try:
            import sklearn  # noqa: F401
        except ImportError:
            self.skipTest("optional scikit-learn dependencies are not installed")
        with tempfile.TemporaryDirectory() as directory:
            application = create_application(directory)
            content = DEMO_DATASET_PATH.read_bytes()
            uploaded = application.upload_anomaly_dataset("customer-flows.csv", content)
            self.assertEqual(uploaded["rows"], 144)
            renamed_duplicate = application.upload_anomaly_dataset("same data.csv", content)
            self.assertEqual(renamed_duplicate["id"], uploaded["id"])
            self.assertEqual(renamed_duplicate["rows"], 144)
            report = application.anomaly_evaluate(uploaded["id"])
            self.assertEqual(report["dataset"]["source"], "uploaded")
            self.assertEqual(report["split"]["group_overlap"], 0)
            thresholds = application.anomaly_thresholds(uploaded["id"])
            self.assertEqual(thresholds["dataset"]["id"], uploaded["id"])
            self.assertTrue(thresholds["thresholds"])
            with self.assertRaisesRegex(ValueError, "missing required columns"):
                application.upload_anomaly_dataset("bad.csv", b"wrong,columns\n1,2\n")
            with self.assertRaisesRegex(ValueError, "without path separators"):
                application.upload_anomaly_dataset("../outside.csv", content)
            self.assertEqual(len(application.anomaly_datasets()["datasets"]), 2)
            application.close()


if __name__ == "__main__":
    unittest.main()
