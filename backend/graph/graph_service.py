"""Unified graph and discrete-structure analysis service."""
from __future__ import annotations

from typing import Any

from .fsm import incident_fsm, validate_transition
from .graph_analysis import HostGraph
from .logic import DetectionRule, RuleEngine, risk_above_rule, severity_rule, type_rule
from .set_ops import correlate_by_fingerprint, group_by_host, group_by_port, host_port_pairs, match_iocs
from .trees import build_evidence_tree, build_knowledge_hierarchy


class GraphAnalysisService:
    """Analyzes incidents using graph, set, FSM, tree, and logic structures."""

    def __init__(self) -> None:
        self._policy_rules = [
            severity_rule("critical"),
            risk_above_rule(80),
            type_rule("dos"),
        ]

    def analyze(self, incidents: list[dict[str, Any]]) -> dict[str, Any]:
        """Produce a structured analysis of a set of incidents."""
        graph = HostGraph()
        for incident in incidents:
            graph.add_incident(incident)

        engine = RuleEngine(self._policy_rules)
        policy_results = [engine.evaluate(incident) for incident in incidents]

        return {
            "graph": graph.summary(),
            "adjacency": graph.to_adjacency(),
            "by_host": group_by_host(incidents),
            "by_port": group_by_port(incidents),
            "host_port_pairs": host_port_pairs(incidents),
            "correlated": correlate_by_fingerprint(incidents),
            "policy": policy_results,
        }

    def incident_analysis(self, incident: dict[str, Any]) -> dict[str, Any]:
        """Analyze a single incident with evidence tree and policy evaluation."""
        evidence_tree = build_evidence_tree(incident)
        engine = RuleEngine(self._policy_rules)
        return {
            "evidence_tree": evidence_tree.to_dict(),
            "policy_matches": engine.evaluate(incident),
            "valid_transitions": {
                target: validate_transition(incident.get("status", "new"), target)
                for target in ("acknowledged", "investigating", "resolved", "false_positive")
            },
        }

    def knowledge_hierarchy(self, topics: list[tuple[str, str]]) -> dict[str, Any]:
        """Build a knowledge hierarchy tree from (category, topic) pairs."""
        return build_knowledge_hierarchy(topics).to_dict()
