"""Application composition root for CyberGuard's local services.

The application object owns runtime dependencies and exposes use-case methods.
HTTP handlers receive this object from their server instead of reading module globals.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from ai_analyst import OllamaAnalyst
from anomaly_service import AnomalyModelService
from incidents import IncidentStore, default_store
from live_monitor import LiveTrafficMonitor, list_capture_interfaces
from simulation_bridge import SimulationBridge
from threat_intel import ThreatIntelStore
from rag.factory import build_rag_services
from graph.graph_service import GraphAnalysisService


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
    ) -> None:
        self.incidents = incident_store or default_store()
        self.threat_intelligence = threat_intel or ThreatIntelStore(self.incidents.database_path, incident_store=self.incidents)
        self.live_monitor = live_monitor or LiveTrafficMonitor(self.incidents)
        self.analyst = analyst or OllamaAnalyst()
        self._simulation_bridge = SimulationBridge()
        self._simulation_runner = simulation_runner
        self._interface_provider = interface_provider or list_capture_interfaces
        self._anomaly_service = AnomalyModelService(anomaly_model_path)
        self._rag = None
        self._graph_service = GraphAnalysisService()

    def list_interfaces(self) -> list[dict[str, str]]:
        return self._interface_provider()

    def run_simulation(self) -> dict[str, Any]:
        if self._simulation_runner is not None:
            return self._simulation_runner(store=self.incidents)
        return self._simulation_bridge.run(store=self.incidents)

    def sync_threatfox(self, days: int = 3) -> dict[str, Any]:
        """Fetch recent public ThreatFox indicators and persist normalized IOCs."""
        from threatfox_feed import ThreatFoxFeed

        result = ThreatFoxFeed().fetch(days=days)
        imported = (
            self.threat_intelligence.import_indicators(result["indicators"])
            if result["indicators"] else {"inserted": 0, "updated": 0, "total_processed": 0}
        )
        return {**result, **imported}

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
        """Score a telemetry sample through the local anomaly-model service."""
        return self._anomaly_service.score(features)

    def anomaly_status(self) -> dict[str, Any]:
        """Report anomaly-model configuration and feature schema for the dashboard."""
        return self._anomaly_service.status()

    def anomaly_evaluate(self, dataset_path: str | Path | None = None) -> dict[str, Any]:
        """Run the leakage-aware Isolation Forest evaluation on a labeled flow CSV.

        Defaults to the repository's synthetic demo dataset so the dashboard can
        show evaluation metrics without requiring a user-supplied dataset. The
        report is read-only and never claims production readiness.
        """
        from ml_evaluate import evaluate_rows, load_labeled_rows

        if dataset_path is None:
            dataset_path = Path(__file__).resolve().parent.parent / "examples" / "synthetic-flow-demo.csv"
        rows = load_labeled_rows(dataset_path, "label", "capture_id", "benign")
        return evaluate_rows(rows, seed=42)

    def anomaly_thresholds(self, dataset_path: str | Path | None = None) -> dict[str, Any]:
        """Run a threshold sweep over the Isolation Forest decision function.

        Returns per-threshold false-positive and false-negative rates so an
        analyst can tune sensitivity. Uses the synthetic demo dataset by default.
        """
        from ml_evaluate import load_labeled_rows, threshold_sweep

        if dataset_path is None:
            dataset_path = Path(__file__).resolve().parent.parent / "examples" / "synthetic-flow-demo.csv"
        rows = load_labeled_rows(dataset_path, "label", "capture_id", "benign")
        return threshold_sweep(rows, seed=42)

    def close(self) -> None:
        """Stop long-running local resources owned by this application."""
        self.live_monitor.stop()


def create_application(data_directory: str | Path | None = None) -> CyberGuardApplication:
    """Build a fully wired application, optionally using an isolated data directory."""
    if data_directory is None:
        store = default_store()
    else:
        store = IncidentStore(Path(data_directory) / "incidents.sqlite3")
    intel = ThreatIntelStore(store.database_path, incident_store=store)
    application = CyberGuardApplication(incident_store=store, threat_intel=intel)
    application._rag = build_rag_services(data_directory=store.database_path.parent)
    return application
