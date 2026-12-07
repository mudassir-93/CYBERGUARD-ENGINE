"""Application composition root for CyberGuard's local services.

The application object owns runtime dependencies and exposes use-case methods.
HTTP handlers receive this object from their server instead of reading module globals.
"""
from __future__ import annotations

import csv
import hashlib
import ipaddress
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from ai_analyst import OllamaAnalyst
from anomaly_service import AnomalyModelService
from incidents import IncidentStore, default_store
from live_monitor import LiveTrafficMonitor, list_capture_interfaces
from runtime_settings import (
    RESTART_REQUIRED_KEYS,
    SECRET_KEYS,
    SETTING_KEYS,
    RuntimeSettingsStore,
    environment_defaults,
    public_settings,
)
from simulation_bridge import SimulationBridge
from network_simulator import NetworkSimulator
from threat_intel import ThreatIntelStore
from rag.factory import build_rag_services
from rag.loaders import TEXT_DOCUMENT_EXTENSIONS
from graph.graph_service import GraphAnalysisService
from knowledge_base import KnowledgeBaseStore

MAX_ANOMALY_DATASET_BYTES = 5 * 1024 * 1024
MAX_ANOMALY_DATASETS = 25
MAX_RAG_DOCUMENT_BYTES = 200_000
DEMO_DATASET_PATH = Path(__file__).resolve().parent.parent / "examples" / "synthetic-flow-demo.csv"


class CyberGuardApplication:
    """Owns and coordinates the services used by one CyberGuard server instance."""

    def __init__(
        self,
        incident_store: IncidentStore | None = None,
        threat_intel: ThreatIntelStore | None = None,
        live_monitor: LiveTrafficMonitor | None = None,
        simulation_runner: Callable[..., dict[str, Any]] | None = None,
        interface_provider: Callable[[], list[dict[str, str]]] | None = None,
        anomaly_model_path: str | None = None,
        analyst: OllamaAnalyst | None = None,
        settings_store: RuntimeSettingsStore | None = None,
        settings_defaults: dict[str, str] | None = None,
        knowledge_store: KnowledgeBaseStore | None = None,
    ) -> None:
        self.incidents = incident_store or default_store()
        self.threat_intelligence = threat_intel or ThreatIntelStore(self.incidents.database_path, incident_store=self.incidents)
        self.knowledge = knowledge_store or KnowledgeBaseStore(self.incidents.database_path)
        self.live_monitor = live_monitor or LiveTrafficMonitor(
            self.incidents,
            indicator_matcher=self.threat_intelligence.match_incident,
        )
        self._settings_store = settings_store or RuntimeSettingsStore(
            self.incidents.database_path.parent / "settings.sqlite3"
        )
        self._settings_defaults = settings_defaults or environment_defaults(
            self.incidents.database_path.parent
        )
        self._settings = self._settings_store.get(self._settings_defaults)
        if anomaly_model_path is not None:
            self._settings["CYBERGUARD_ANOMALY_MODEL"] = anomaly_model_path
        self.analyst = analyst or OllamaAnalyst(
            base_url=self._settings["CYBERGUARD_OLLAMA_URL"],
            model=self._settings["CYBERGUARD_OLLAMA_MODEL"],
        )
        self._manages_analyst = analyst is None
        self._simulation_bridge = SimulationBridge()
        self.network_simulator = NetworkSimulator(self.incidents.database_path)
        self._simulation_runner = simulation_runner
        self._interface_provider = interface_provider or list_capture_interfaces
        self._anomaly_service = AnomalyModelService(
            self._settings["CYBERGUARD_ANOMALY_MODEL"] or None
        )
        self._anomaly_dataset_directory = self.incidents.database_path.parent / "ml_datasets"
        self._anomaly_dataset_lock = threading.Lock()
        self._rag_upload_directory = self.incidents.database_path.parent / "rag_uploads"
        self._rag_upload_lock = threading.Lock()
        self._rag = None
        self._graph_service = GraphAnalysisService()

    def list_interfaces(self) -> list[dict[str, str]]:
        return self._interface_provider()

    def run_simulation(self) -> dict[str, Any]:
        if self._simulation_runner is not None:
            return self._simulation_runner(store=self.incidents)
        return self._simulation_bridge.run(
            executable=self._settings["CYBERGUARD_EXECUTABLE"] or None,
            store=self.incidents,
        )

    def simulator_topology(self) -> dict[str, Any]:
        return self.network_simulator.topology()

    def route_simulator_packet(self, payload: object) -> dict[str, Any]:
        return self.network_simulator.route(payload)

    def simulator_events(self, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        return self.network_simulator.events(limit, offset)

    def report_analytics(self) -> dict[str, Any]:
        """Return persisted incident totals and detection-type aggregates."""
        return {
            "incident_summary": self.incidents.summary(),
            "detection_types": self.incidents.detection_type_summary(),
        }

    def knowledge_evidence(self, query: str | None = None, limit: int = 100) -> dict[str, Any]:
        """Return persisted incident evidence and its append-only analyst notes."""
        if query is not None and (not isinstance(query, str) or len(query) > 200):
            raise ValueError("q must contain no more than 200 characters")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise ValueError("limit must be an integer from 1 to 200")
        incidents = self.incidents.list_incidents(limit=200)
        records = []
        search = (query or "").strip().casefold()
        for incident in incidents:
            notes = self.threat_intelligence.list_notes(incident["id"])
            record = {"incident": incident, "analyst_notes": notes}
            if not search or search in str(record).casefold():
                records.append(record)
        return {"records": records[:limit], "total": len(records)}

    def sync_threatfox(self, days: int = 3) -> dict[str, Any]:
        """Fetch recent public ThreatFox indicators and persist normalized IOCs."""
        from threatfox_feed import ThreatFoxFeed

        result = ThreatFoxFeed(
            api_key=self._settings["CYBERGUARD_THREATFOX_API_KEY"] or None
        ).fetch(days=days)
        imported = (
            self.threat_intelligence.import_indicators(result["indicators"])
            if result["indicators"] else {"inserted": 0, "updated": 0, "total_processed": 0}
        )
        return {**result, **imported}

    def settings(self) -> dict[str, Any]:
        """Return persisted settings with secret values excluded."""
        return public_settings(self._settings)

    @staticmethod
    def _validate_settings(changes: Any) -> dict[str, str]:
        if not isinstance(changes, dict) or not changes:
            raise ValueError("settings must be a non-empty object")
        unknown = set(changes) - set(SETTING_KEYS)
        if unknown:
            raise ValueError("Unknown settings: " + ", ".join(sorted(unknown)))

        normalized: dict[str, str] = {}
        for key, value in changes.items():
            if key in SECRET_KEYS and isinstance(value, str) and not value:
                continue
            if not isinstance(value, (str, int)) or isinstance(value, bool):
                raise ValueError(f"{key} must be a string")
            value = str(value).strip()
            if "\x00" in value or len(value) > 4096:
                raise ValueError(f"{key} contains invalid or oversized text")
            normalized[key] = value

        if "CYBERGUARD_PORT" in normalized:
            try:
                port = int(normalized["CYBERGUARD_PORT"])
            except ValueError as error:
                raise ValueError("CYBERGUARD_PORT must be an integer from 1 to 65535") from error
            if not 1 <= port <= 65535:
                raise ValueError("CYBERGUARD_PORT must be an integer from 1 to 65535")
            normalized["CYBERGUARD_PORT"] = str(port)

        if "CYBERGUARD_HOST" in normalized:
            try:
                host = ipaddress.ip_address(normalized["CYBERGUARD_HOST"])
            except ValueError as error:
                raise ValueError("CYBERGUARD_HOST must be a numeric IP address") from error
            api_token = os.environ.get("CYBERGUARD_API_TOKEN", "")
            if not host.is_loopback and len(api_token) < 32:
                raise ValueError(
                    "CYBERGUARD_HOST may bind outside loopback only when "
                    "CYBERGUARD_API_TOKEN is at least 32 characters"
                )

        if "CYBERGUARD_DATA_DIR" in normalized:
            if not normalized["CYBERGUARD_DATA_DIR"]:
                raise ValueError("CYBERGUARD_DATA_DIR cannot be empty")
            normalized["CYBERGUARD_DATA_DIR"] = str(
                Path(normalized["CYBERGUARD_DATA_DIR"]).expanduser().resolve()
            )

        if "CYBERGUARD_OLLAMA_URL" in normalized:
            try:
                parsed = urlsplit(normalized["CYBERGUARD_OLLAMA_URL"])
                hostname = parsed.hostname
                port = parsed.port
            except ValueError as error:
                raise ValueError("CYBERGUARD_OLLAMA_URL must be a valid HTTP loopback URL") from error
            if (
                parsed.scheme != "http"
                or hostname not in {"localhost", "127.0.0.1", "::1"}
                or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                or (port is not None and not 1 <= port <= 65535)
            ):
                raise ValueError("CYBERGUARD_OLLAMA_URL must be an HTTP loopback URL")
            normalized["CYBERGUARD_OLLAMA_URL"] = (
                normalized["CYBERGUARD_OLLAMA_URL"].rstrip("/")
            )

        if "CYBERGUARD_OLLAMA_MODEL" in normalized and not normalized["CYBERGUARD_OLLAMA_MODEL"]:
            raise ValueError("CYBERGUARD_OLLAMA_MODEL cannot be empty")
        return normalized

    def update_settings(self, changes: Any, clear_threatfox_api_key: bool = False) -> dict[str, Any]:
        """Persist validated values and reconfigure services that can change live."""
        if not isinstance(clear_threatfox_api_key, bool):
            raise ValueError("clear_threatfox_api_key must be a boolean")
        if clear_threatfox_api_key and changes in (None, {}):
            changes = {"CYBERGUARD_THREATFOX_API_KEY": ""}
        normalized = self._validate_settings(changes)
        clear_keys = ("CYBERGUARD_THREATFOX_API_KEY",) if clear_threatfox_api_key else ()
        self._settings_store.save(normalized, clear_keys=clear_keys)
        self._settings.update(normalized)
        if clear_threatfox_api_key:
            self._settings["CYBERGUARD_THREATFOX_API_KEY"] = ""

        if self._manages_analyst and (
            "CYBERGUARD_OLLAMA_URL" in normalized
            or "CYBERGUARD_OLLAMA_MODEL" in normalized
        ):
            self.analyst = OllamaAnalyst(
                base_url=self._settings["CYBERGUARD_OLLAMA_URL"],
                model=self._settings["CYBERGUARD_OLLAMA_MODEL"],
            )
        if "CYBERGUARD_ANOMALY_MODEL" in normalized:
            self._anomaly_service = AnomalyModelService(
                self._settings["CYBERGUARD_ANOMALY_MODEL"] or None
            )
        if self._rag is not None and (
            "CYBERGUARD_OLLAMA_URL" in normalized
            or "CYBERGUARD_OLLAMA_MODEL" in normalized
        ):
            self._rag = build_rag_services(
                data_directory=self.incidents.database_path.parent,
                ollama_url=self._settings["CYBERGUARD_OLLAMA_URL"],
                llm_model=self._settings["CYBERGUARD_OLLAMA_MODEL"],
            )
        return self.settings()

    def check_service(self, service: Any) -> dict[str, Any]:
        """Run an explicit health probe for a supported local integration."""
        if service == "ollama":
            healthy, message = self.analyst.diagnose()
            return {"service": service, "healthy": healthy, "message": message}
        if service == "threatfox":
            from threatfox_feed import ThreatFoxFeed

            result = ThreatFoxFeed(
                api_key=self._settings["CYBERGUARD_THREATFOX_API_KEY"] or None
            ).fetch(days=1)
            return {
                "service": service,
                "healthy": True,
                "message": "ThreatFox responded successfully",
                "indicators_received": len(result["indicators"]),
            }
        if service == "anomaly_model":
            configured = self._settings["CYBERGUARD_ANOMALY_MODEL"]
            if not configured:
                return {
                    "service": service, "healthy": False,
                    "message": "No anomaly model artifact is configured",
                }
            model_path = Path(configured).expanduser()
            if not model_path.is_file():
                return {
                    "service": service, "healthy": False,
                    "message": "Configured anomaly model artifact was not found",
                }
            return {
                "service": service, "healthy": True,
                "message": "Model artifact exists; it was not loaded or executed",
            }
        if service == "simulator":
            result = self._simulation_bridge.health_check(
                self._settings["CYBERGUARD_EXECUTABLE"] or None
            )
            return {"service": service, **result}
        raise ValueError("service must be one of: ollama, threatfox, anomaly_model, simulator")

    def explain_incident(self, incident_id: str) -> dict[str, str]:
        """Generate a read-only local AI explanation for a persisted incident."""
        incident = self.incidents.get_incident(incident_id)
        if incident is None:
            raise KeyError("Incident not found")
        incident["threat_intel_matches"] = self.threat_intelligence.match_incident(incident)
        incident["analyst_notes"] = self.threat_intelligence.list_notes(incident_id)
        return self.analyst.explain(incident)

    def rag_query(self, question: str, limit: int = 5) -> dict[str, Any]:
        """Answer a question using the local RAG knowledge engine."""
        if self._rag is None:
            raise RuntimeError("RAG knowledge engine is not configured")
        answer = self._rag["query"].query(question, limit=limit)
        return {
            "answer": answer.answer,
            "citations": answer.citations,
            "evidence_sufficient": answer.evidence_sufficient,
            "model": answer.model,
        }

    def rag_ingest(self, identifiers: list[str] | None = None) -> dict[str, Any]:
        """Index knowledge base documents into the RAG store."""
        if self._rag is None:
            raise RuntimeError("RAG knowledge engine is not configured")
        return self._rag["ingestion"].ingest(identifiers)

    def upload_rag_document(self, filename: str, content: bytes) -> dict[str, Any]:
        """Store and index one bounded, UTF-8 text document for RAG."""
        if self._rag is None:
            raise RuntimeError("RAG knowledge engine is not configured")
        if (
            not isinstance(filename, str)
            or not filename
            or len(filename) > 255
            or "/" in filename
            or "\\" in filename
            or "\x00" in filename
        ):
            raise ValueError("filename must be a supported document name without path separators")

        extension = Path(filename).suffix.lower()
        if extension not in TEXT_DOCUMENT_EXTENSIONS:
            supported = ", ".join(sorted(TEXT_DOCUMENT_EXTENSIONS))
            raise ValueError(f"document type is not supported; use one of: {supported}")
        if not isinstance(content, bytes) or not content:
            raise ValueError("document must not be empty")
        if len(content) > MAX_RAG_DOCUMENT_BYTES:
            raise ValueError("document must be 200 KB or smaller")
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise ValueError("document must be valid UTF-8 text") from error
        if not text.strip() or "\x00" in text:
            raise ValueError("document must contain plain text")

        safe_stem = re.sub(r"[^A-Za-z0-9._-]", "-", Path(filename).stem).strip(".-_")[:64]
        if not safe_stem:
            safe_stem = "document"
        safe_name = f"{safe_stem}{extension}"
        normalized_content = text.encode("utf-8")
        document_id = hashlib.sha256(normalized_content).hexdigest()
        identifier = f"{document_id}/{safe_name}"
        directory = self._rag_upload_directory / document_id
        destination = directory / safe_name

        with self._rag_upload_lock:
            directory.mkdir(parents=True, exist_ok=True)
            temporary_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(dir=directory, suffix=extension, delete=False) as handle:
                    temporary_path = Path(handle.name)
                    handle.write(normalized_content)
                temporary_path.replace(destination)
            finally:
                if temporary_path is not None:
                    temporary_path.unlink(missing_ok=True)

        result = self._rag["upload_ingestion"].ingest([identifier])
        return {
            "document": {"id": identifier, "name": safe_name},
            "documents_indexed": result["documents_indexed"],
            "chunks_total": result["chunks_total"],
        }

    def graph_analyze(self) -> dict[str, Any]:
        """Analyze all incidents with graph and discrete structures."""
        return self._graph_service.analyze(self.incidents.list_incidents(limit=200))

    def graph_incident(self, incident_id: str) -> dict[str, Any]:
        """Analyze a single incident with evidence tree and policy."""
        incident = self.incidents.get_incident(incident_id)
        if incident is None:
            raise KeyError("Incident not found")
        return self._graph_service.incident_analysis(incident)

    def rag_status(self) -> dict[str, Any]:
        """Return RAG store status."""
        if self._rag is None:
            return {"configured": False, "chunks": 0}
        return {"configured": True, "chunks": self._rag["store"].count()}

    def score_anomaly(self, features: Any) -> dict[str, Any]:
        """Score telemetry locally and persist the successful model result."""
        result = self._anomaly_service.score(features)
        self.incidents.record_anomaly_score(result)
        return result

    def anomaly_score_history(self, limit: int = 20) -> dict[str, Any]:
        """Return persisted anomaly scores, newest first."""
        return self.incidents.list_anomaly_scores(limit)

    def anomaly_status(self) -> dict[str, Any]:
        """Report anomaly-model configuration and feature schema for the dashboard."""
        return self._anomaly_service.status()

    def anomaly_datasets(self) -> dict[str, Any]:
        """List the built-in demo and validated local CSV evaluation datasets."""
        datasets = [{
            "id": "demo",
            "name": "Synthetic demo dataset",
            "source": "synthetic_demo",
            "size_bytes": DEMO_DATASET_PATH.stat().st_size,
        }]
        if self._anomaly_dataset_directory.is_dir():
            for path in sorted(self._anomaly_dataset_directory.glob("*.csv")):
                if path.is_file() and not path.is_symlink() and re.fullmatch(r"[a-f0-9]{64}--[A-Za-z0-9._-]{1,64}\.csv", path.name):
                    dataset_id, safe_name = path.name.split("--", 1)
                    datasets.append({
                        "id": dataset_id,
                        "name": safe_name[:-4],
                        "source": "uploaded",
                        "size_bytes": path.stat().st_size,
                    })
        return {"datasets": datasets}

    def upload_anomaly_dataset(self, filename: str, content: bytes) -> dict[str, Any]:
        """Validate and atomically store a small labeled CSV outside the repository."""
        from ml_evaluate import load_labeled_rows

        if (
            not isinstance(filename, str)
            or len(filename) > 255
            or "/" in filename
            or "\\" in filename
            or not filename.lower().endswith(".csv")
        ):
            raise ValueError("filename must be a .csv filename without path separators")
        if not isinstance(content, bytes) or not content:
            raise ValueError("CSV file must not be empty")
        if len(content) > MAX_ANOMALY_DATASET_BYTES:
            raise ValueError("CSV file must be 5 MB or smaller")

        dataset_id = hashlib.sha256(content).hexdigest()
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "-", filename[:-4]).strip(".-_")[:64]
        if not safe_name:
            safe_name = "dataset"
        self._anomaly_dataset_directory.mkdir(parents=True, exist_ok=True)
        with self._anomaly_dataset_lock:
            existing = next(self._anomaly_dataset_directory.glob(f"{dataset_id}--*.csv"), None)
            if existing and existing.is_file() and not existing.is_symlink():
                existing_rows = load_labeled_rows(existing, "label", "capture_id", "benign")
                return {
                    "id": dataset_id,
                    "name": existing.name.split("--", 1)[1][:-4],
                    "rows": len(existing_rows),
                    "size_bytes": existing.stat().st_size,
                }

            existing_count = sum(
                1 for path in self._anomaly_dataset_directory.glob("*.csv")
                if path.is_file() and not path.is_symlink()
            )
            if existing_count >= MAX_ANOMALY_DATASETS:
                raise ValueError(f"At most {MAX_ANOMALY_DATASETS} uploaded datasets can be stored")

            destination = self._anomaly_dataset_directory / f"{dataset_id}--{safe_name}.csv"
            temporary_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(dir=self._anomaly_dataset_directory, suffix=".csv", delete=False) as handle:
                    temporary_path = Path(handle.name)
                    handle.write(content)
                try:
                    rows = load_labeled_rows(temporary_path, "label", "capture_id", "benign")
                except UnicodeDecodeError as error:
                    raise ValueError("CSV must be valid UTF-8 text") from error
                except csv.Error as error:
                    raise ValueError(f"CSV could not be parsed: {error}") from error
                temporary_path.replace(destination)
            finally:
                if temporary_path is not None:
                    temporary_path.unlink(missing_ok=True)
        return {"id": dataset_id, "name": safe_name, "rows": len(rows), "size_bytes": len(content)}

    def _anomaly_dataset_path(self, dataset_id: str | None) -> Path:
        if dataset_id is None or dataset_id == "demo":
            return DEMO_DATASET_PATH
        if not isinstance(dataset_id, str) or not re.fullmatch(r"[a-f0-9]{64}", dataset_id):
            raise ValueError("dataset must be demo or a valid uploaded dataset id")
        matches = [
            path for path in self._anomaly_dataset_directory.glob(f"{dataset_id}--*.csv")
            if path.is_file() and not path.is_symlink()
        ]
        if len(matches) != 1:
            raise ValueError("Selected ML dataset was not found")
        return matches[0]

    def anomaly_evaluate(self, dataset_id: str | None = None) -> dict[str, Any]:
        """Run the leakage-aware Isolation Forest evaluation on a labeled flow CSV.

        Defaults to the repository's synthetic demo dataset so the dashboard can
        show evaluation metrics without requiring a user-supplied dataset. The
        report is read-only and never claims production readiness.
        """
        from ml_evaluate import evaluate_rows, load_labeled_rows

        dataset_path = self._anomaly_dataset_path(dataset_id)
        rows = load_labeled_rows(dataset_path, "label", "capture_id", "benign")
        report = evaluate_rows(rows, seed=42)
        report["dataset"] = next(
            dataset for dataset in self.anomaly_datasets()["datasets"]
            if dataset["id"] == ("demo" if dataset_path == DEMO_DATASET_PATH else dataset_id)
        )
        return report

    def anomaly_thresholds(self, dataset_id: str | None = None) -> dict[str, Any]:
        """Run a threshold sweep over the Isolation Forest decision function.

        Returns per-threshold false-positive and false-negative rates so an
        analyst can tune sensitivity. Uses the synthetic demo dataset by default.
        """
        from ml_evaluate import load_labeled_rows, threshold_sweep

        dataset_path = self._anomaly_dataset_path(dataset_id)
        rows = load_labeled_rows(dataset_path, "label", "capture_id", "benign")
        report = threshold_sweep(rows, seed=42)
        report["dataset"] = next(
            dataset for dataset in self.anomaly_datasets()["datasets"]
            if dataset["id"] == ("demo" if dataset_path == DEMO_DATASET_PATH else dataset_id)
        )
        return report

    def close(self) -> None:
        """Stop long-running local resources owned by this application."""
        self.live_monitor.stop()


def create_application(data_directory: str | Path | None = None) -> CyberGuardApplication:
    """Build a fully wired application, optionally using an isolated data directory."""
    if data_directory is None:
        defaults = environment_defaults()
        settings_directory = Path(defaults["CYBERGUARD_DATA_DIR"])
        settings_store = RuntimeSettingsStore(settings_directory / "settings.sqlite3")
        initial_settings = settings_store.get(defaults)
        store = IncidentStore(
            Path(initial_settings["CYBERGUARD_DATA_DIR"]) / "incidents.sqlite3"
        )
    else:
        data_path = Path(data_directory)
        defaults = environment_defaults(data_path)
        settings_store = RuntimeSettingsStore(data_path / "settings.sqlite3")
        store = IncidentStore(data_path / "incidents.sqlite3")
    intel = ThreatIntelStore(store.database_path, incident_store=store)
    application = CyberGuardApplication(
        incident_store=store,
        threat_intel=intel,
        settings_store=settings_store,
        settings_defaults=defaults,
    )
    application._rag = build_rag_services(
        data_directory=store.database_path.parent,
        ollama_url=application._settings["CYBERGUARD_OLLAMA_URL"],
        llm_model=application._settings["CYBERGUARD_OLLAMA_MODEL"],
    )
    return application
