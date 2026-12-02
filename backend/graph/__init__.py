"""Discrete structures and graph analysis for CyberGuard."""
from .fsm import FiniteStateMachine, incident_fsm, validate_transition
from .graph_analysis import HostGraph
from .logic import DetectionRule, RuleEngine, evaluate_policy, risk_above_rule, severity_rule, type_rule
from .set_ops import (
    correlate_by_fingerprint,
    deduplicate,
    group_by,
    group_by_host,
    group_by_port,
    host_port_pairs,
    match_iocs,
)
from .trees import TreeNode, build_evidence_tree, build_knowledge_hierarchy

__all__ = [
    "DetectionRule",
    "FiniteStateMachine",
    "HostGraph",
    "RuleEngine",
    "TreeNode",
    "build_evidence_tree",
    "build_knowledge_hierarchy",
    "correlate_by_fingerprint",
    "deduplicate",
    "evaluate_policy",
    "group_by",
    "group_by_host",
    "group_by_port",
    "host_port_pairs",
    "incident_fsm",
    "match_iocs",
    "risk_above_rule",
    "severity_rule",
    "type_rule",
    "validate_transition",
]
