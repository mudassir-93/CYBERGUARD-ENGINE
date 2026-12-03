"""Local anomaly-model service with lazy loading, caching, and thread safety.

The service owns the lifecycle of an optional Isolation Forest model artifact:
path resolution, lazy load, cache invalidation, and error recovery. It is a
strategy-style service so the application composition root does not inline
model-library and threading details.
"""
from __future__ import annotations

import os
import threading
from typing import Any


class AnomalyModelService:
    """Loads and scores a local Isolation Forest artifact on demand."""

    def __init__(self, model_path: str | None = None) -> None:
        self._explicit_model_path = model_path
        self._analyzer = None
        self._model_loaded = False
        self._loaded_model_path: str | None = None
        self._lock = threading.Lock()

    def _resolve_model_path(self) -> str:
        model_path = self._explicit_model_path or os.environ.get("CYBERGUARD_ANOMALY_MODEL")
        if not model_path:
            raise RuntimeError(
                "Set CYBERGUARD_ANOMALY_MODEL to a trusted local Isolation Forest artifact"
            )
        return model_path

    def status(self) -> dict[str, Any]:
            """Report anomaly-model configuration without forcing a model load.

            Returns the feature schema, whether a model path is configured, and the
            optional-dependency availability. This is a read-only diagnostic used by
            the dashboard's Machine Learning screen; it never loads or scores a model.
            """
            from ml_anomaly import FEATURES, FEATURE_SCHEMA_VERSION
            model_path = self._explicit_model_path or os.environ.get("CYBERGUARD_ANOMALY_MODEL")
            configured = bool(model_path)
            try:
                import sklearn  # noqa: F401
                dependencies_available = True
            except ImportError:
                dependencies_available = False
            return {
                "configured": configured,
                "model_path": model_path if configured else None,
                "algorithm": "IsolationForest",
                "feature_schema_version": FEATURE_SCHEMA_VERSION,
                "features": list(FEATURES),
                "dependencies_available": dependencies_available,
                "loaded": self._model_loaded,
                "training_samples": getattr(self._analyzer, "training_samples", None) if self._analyzer is not None else None,
            }

    def _load_analyzer(self, model_path: str) -> Any:
        try:
            from ml_isolation_forest import IsolationForestAnalyzer
        except ImportError as error:
            raise ImportError(
                "Install optional ML dependencies from requirements-ml.txt"
            ) from error
        return IsolationForestAnalyzer.from_file(model_path)

    def score(self, features: Any) -> dict[str, Any]:
        """Score a telemetry sample, loading the configured model on first use."""
        model_path = self._resolve_model_path()
        try:
            with self._lock:
                if not self._model_loaded or self._loaded_model_path != model_path:
                    self._analyzer = self._load_analyzer(model_path)
                    self._loaded_model_path = model_path
                    self._model_loaded = True
                analyzer = self._analyzer
            return analyzer.score(features)
        except (ValueError, TypeError):
            raise
        except Exception as error:
            with self._lock:
                self._analyzer = None
                self._model_loaded = False
                self._loaded_model_path = None
            raise RuntimeError(
                "Unable to load or score with the configured anomaly model; verify the trusted local artifact and restart the server"
            ) from error