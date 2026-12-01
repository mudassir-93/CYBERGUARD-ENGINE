import os
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from anomaly_service import AnomalyModelService


class AnomalyModelServiceTests(unittest.TestCase):
    def test_requires_configured_model_path(self):
        service = AnomalyModelService()
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                service.score({"packet_rate": 1})

    def test_loads_and_scores_with_explicit_path(self):
        analyzer = Mock()
        analyzer.score.return_value = {"anomalous": False}
        service = AnomalyModelService(model_path="trusted.joblib")
        with patch("anomaly_service.AnomalyModelService._load_analyzer", return_value=analyzer) as loader:
            result = service.score({"packet_rate": 1})
        self.assertEqual(result, {"anomalous": False})
        loader.assert_called_once_with("trusted.joblib")

    def test_caches_loaded_model_across_scores(self):
        analyzer = Mock()
        analyzer.score.return_value = {"anomalous": False}
        service = AnomalyModelService(model_path="trusted.joblib")
        with patch("anomaly_service.AnomalyModelService._load_analyzer", return_value=analyzer) as loader:
            service.score({"packet_rate": 1})
            service.score({"packet_rate": 2})
        loader.assert_called_once_with("trusted.joblib")

    def test_reloads_when_model_path_changes(self):
        analyzer = Mock()
        analyzer.score.return_value = {"anomalous": False}
        service = AnomalyModelService()
        with patch("anomaly_service.AnomalyModelService._load_analyzer", return_value=analyzer) as loader:
            with patch.dict(os.environ, {"CYBERGUARD_ANOMALY_MODEL": "first.joblib"}):
                service.score({"packet_rate": 1})
            with patch.dict(os.environ, {"CYBERGUARD_ANOMALY_MODEL": "second.joblib"}):
                service.score({"packet_rate": 2})
        self.assertEqual(loader.call_count, 2)

    def test_resets_cache_on_load_failure(self):
        service = AnomalyModelService(model_path="broken.joblib")
        with patch("anomaly_service.AnomalyModelService._load_analyzer", side_effect=RuntimeError("bad artifact")):
            with self.assertRaises(RuntimeError):
                service.score({"packet_rate": 1})
        self.assertIsNone(service._analyzer)
        self.assertFalse(service._model_loaded)


if __name__ == "__main__":
    unittest.main()
