import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from graph.fsm import FiniteStateMachine, incident_fsm, validate_transition
from graph.graph_analysis import HostGraph
from graph.graph_service import GraphAnalysisService
from graph.logic import DetectionRule, RuleEngine, evaluate_policy, risk_above_rule, severity_rule, type_rule
from graph.set_ops import correlate_by_fingerprint, deduplicate, group_by_host, group_by_port, host_port_pairs, match_iocs
from graph.trees import TreeNode, build_evidence_tree, build_knowledge_hierarchy


def make_incident(incident_id, source, destination, port=None, severity="medium", risk=50, incident_type="port_scan", status="new"):
    return {
        "id": incident_id, "source_ip": source, "destination_ip": destination,
        "destination_port": port, "severity": severity, "risk_score": risk,
        "type": incident_type, "status": status, "fingerprint": f"fp-{incident_id}",
        "evidence": {"observations": [{"distinct_ports": 5}]},
    }


class HostGraphTests(unittest.TestCase):
    def test_builds_graph_and_detects_fan_out(self):
        graph = HostGraph()
        graph.add_incident(make_incident("1", "10.0.0.20", "10.0.0.10", 80))
        graph.add_incident(make_incident("2", "10.0.0.20", "10.0.0.11", 80))
        graph.add_incident(make_incident("3", "10.0.0.20", "10.0.0.12", 80))
        self.assertEqual(graph.nodes(), ["10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.20"])
        fan_out = graph.detect_fan_out(threshold=3)
        self.assertEqual(fan_out[0]["host"], "10.0.0.20")
        self.assertEqual(fan_out[0]["fan_out"], 3)

    def test_detects_fan_in(self):
        graph = HostGraph()
        graph.add_incident(make_incident("1", "10.0.0.20", "10.0.0.10"))
        graph.add_incident(make_incident("2", "10.0.0.21", "10.0.0.10"))
        graph.add_incident(make_incident("3", "10.0.0.22", "10.0.0.10"))
        fan_in = graph.detect_fan_in(threshold=3)
        self.assertEqual(fan_in[0]["host"], "10.0.0.10")
        self.assertEqual(fan_in[0]["fan_in"], 3)

    def test_adjacency_and_summary(self):
        graph = HostGraph()
        graph.add_incident(make_incident("1", "10.0.0.20", "10.0.0.10"))
        self.assertEqual(graph.to_adjacency()["10.0.0.20"], ["10.0.0.10"])
        self.assertEqual(graph.summary()["nodes"], 2)
        self.assertEqual(graph.summary()["edges"], 1)


class SetOpsTests(unittest.TestCase):
    def test_deduplicate_preserves_order(self):
        self.assertEqual(deduplicate([1, 2, 1, 3, 2]), [1, 2, 3])

    def test_group_by_host_and_port(self):
        incidents = [
            make_incident("1", "10.0.0.20", "10.0.0.10", 80),
            make_incident("2", "10.0.0.20", "10.0.0.10", 443),
            make_incident("3", "10.0.0.21", "10.0.0.10", 80),
        ]
        self.assertEqual(len(group_by_host(incidents)["10.0.0.20"]), 2)
        self.assertEqual(len(group_by_port(incidents)[80]), 2)

    def test_match_iocs(self):
        incident = make_incident("1", "203.0.113.9", "10.0.0.10")
        iocs = [{"type": "ip", "value": "203.0.113.9"}, {"type": "ip", "value": "8.8.8.8"}]
        matches = match_iocs(incident, iocs)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["value"], "203.0.113.9")

    def test_host_port_pairs(self):
        incidents = [
            make_incident("1", "10.0.0.20", "10.0.0.10", 80),
            make_incident("2", "10.0.0.20", "10.0.0.10", 80),
            make_incident("3", "10.0.0.20", "10.0.0.10", 443),
        ]
        self.assertEqual(host_port_pairs(incidents), [("10.0.0.20", 80), ("10.0.0.20", 443)])

    def test_correlate_by_fingerprint(self):
        incidents = [
            make_incident("1", "10.0.0.20", "10.0.0.10"),
            make_incident("2", "10.0.0.20", "10.0.0.10"),
        ]
        incidents[1]["fingerprint"] = incidents[0]["fingerprint"]
        correlated = correlate_by_fingerprint(incidents)
        self.assertEqual(len(correlated[incidents[0]["fingerprint"]]), 2)


class FsmTests(unittest.TestCase):
    def test_incident_lifecycle_transitions(self):
        fsm = incident_fsm()
        self.assertEqual(fsm.state(), "new")
        fsm.transition("acknowledged")
        self.assertEqual(fsm.state(), "acknowledged")
        fsm.transition("investigating")
        fsm.transition("resolved")
        self.assertEqual(fsm.state(), "resolved")

    def test_invalid_transition_rejected(self):
        fsm = incident_fsm()
        fsm.transition("resolved")  # new -> resolved is allowed
        with self.assertRaises(ValueError):
            fsm.transition("acknowledged")  # resolved -> acknowledged not allowed

    def test_validate_transition(self):
        self.assertTrue(validate_transition("new", "acknowledged"))
        self.assertFalse(validate_transition("resolved", "acknowledged"))


class TreeTests(unittest.TestCase):
    def test_evidence_tree(self):
        incident = make_incident("1", "10.0.0.20", "10.0.0.10")
        tree = build_evidence_tree(incident)
        self.assertEqual(tree.value["kind"], "incident")
        self.assertGreaterEqual(tree.count(), 2)

    def test_knowledge_hierarchy(self):
        tree = build_knowledge_hierarchy([("Detection", "Port scan"), ("Detection", "Brute force"), ("Config", "Firewall")])
        self.assertEqual(tree.count(), 6)  # root + 2 categories + 3 topics
        self.assertEqual(tree.depth(), 3)


class LogicTests(unittest.TestCase):
    def test_rule_engine_explains_matches(self):
        incident = make_incident("1", "10.0.0.20", "10.0.0.10", severity="critical", risk=90)
        engine = RuleEngine([severity_rule("critical"), risk_above_rule(80), type_rule("dos")])
        matches = engine.evaluate(incident)
        self.assertEqual(len(matches), 2)  # severity + risk match, type does not

    def test_evaluate_policy(self):
        incident = make_incident("1", "10.0.0.20", "10.0.0.10", severity="critical", risk=90)
        verdict = evaluate_policy(incident, [severity_rule("critical"), risk_above_rule(80)])
        self.assertEqual(verdict["policy_decision"], "flagged")
        self.assertEqual(verdict["matched_count"], 2)


class GraphServiceTests(unittest.TestCase):
    def test_analyze_produces_structured_result(self):
        service = GraphAnalysisService()
        incidents = [
            make_incident("1", "10.0.0.20", "10.0.0.10", 80),
            make_incident("2", "10.0.0.20", "10.0.0.11", 80),
            make_incident("3", "10.0.0.21", "10.0.0.10", 443),
        ]
        result = service.analyze(incidents)
        self.assertIn("graph", result)
        self.assertIn("adjacency", result)
        self.assertIn("by_host", result)
        self.assertIn("policy", result)

    def test_incident_analysis(self):
        service = GraphAnalysisService()
        incident = make_incident("1", "10.0.0.20", "10.0.0.10", severity="critical", risk=90)
        result = service.incident_analysis(incident)
        self.assertIn("evidence_tree", result)
        self.assertIn("policy_matches", result)
        self.assertIn("valid_transitions", result)


if __name__ == "__main__":
    unittest.main()
