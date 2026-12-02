"""Logic and predicates for explainable detection rules and policy evaluation."""
from __future__ import annotations

from typing import Any, Callable


class DetectionRule:
    """An explainable detection rule with a predicate and a human-readable reason."""

    def __init__(self, name: str, predicate: Callable[[dict[str, Any]], bool], reason: str) -> None:
        self.name = name
        self.predicate = predicate
        self.reason = reason

    def evaluate(self, incident: dict[str, Any]) -> tuple[bool, str]:
        """Return (matched, explanation) for one incident."""
        matched = self.predicate(incident)
        return matched, self.reason if matched else ""


class RuleEngine:
    """Evaluates a set of detection rules and explains which matched."""

    def __init__(self, rules: list[DetectionRule] | None = None) -> None:
        self.rules = rules or []

    def add_rule(self, rule: DetectionRule) -> None:
        self.rules.append(rule)

    def evaluate(self, incident: dict[str, Any]) -> list[dict[str, Any]]:
        """Return the rules that matched, with their explanations."""
        return [
            {"rule": rule.name, "reason": rule.reason}
            for rule in self.rules
            if rule.evaluate(incident)[0]
        ]


def severity_rule(severity: str) -> DetectionRule:
    """A rule that matches incidents of a given severity."""
    return DetectionRule(
        name=f"severity:{severity}",
        predicate=lambda incident: incident.get("severity") == severity,
        reason=f"Incident severity is {severity}",
    )


def type_rule(incident_type: str) -> DetectionRule:
    """A rule that matches incidents of a given type."""
    return DetectionRule(
        name=f"type:{incident_type}",
        predicate=lambda incident: incident.get("type") == incident_type,
        reason=f"Incident type is {incident_type}",
    )


def risk_above_rule(threshold: int) -> DetectionRule:
    """A rule that matches incidents with risk score above a threshold."""
    return DetectionRule(
        name=f"risk_above:{threshold}",
        predicate=lambda incident: int(incident.get("risk_score", 0)) > threshold,
        reason=f"Incident risk score exceeds {threshold}",
    )


def evaluate_policy(incident: dict[str, Any], rules: list[DetectionRule]) -> dict[str, Any]:
    """Evaluate an incident against a policy and return a structured verdict."""
    engine = RuleEngine(rules)
    matches = engine.evaluate(incident)
    return {
        "incident_id": incident.get("id"),
        "matched_rules": matches,
        "matched_count": len(matches),
        "policy_decision": "flagged" if matches else "no_match",
    }
