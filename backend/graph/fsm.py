"""Finite-state machine for the incident lifecycle."""
from __future__ import annotations

from typing import Any


class FiniteStateMachine:
    """A simple deterministic finite-state machine."""

    def __init__(self, states: set[str], transitions: dict[str, set[str]], initial: str) -> None:
        if initial not in states:
            raise ValueError("initial state must be in states")
        for source, targets in transitions.items():
            if source not in states:
                raise ValueError(f"transition source {source} not in states")
            if not targets.issubset(states):
                raise ValueError(f"transition targets for {source} not in states")
        self.states = states
        self.transitions = transitions
        self.initial = initial
        self.current = initial

    def reset(self) -> None:
        self.current = self.initial

    def can_transition(self, target: str) -> bool:
        return target in self.transitions.get(self.current, set())

    def transition(self, target: str) -> str:
        if not self.can_transition(target):
            raise ValueError(f"Cannot transition from {self.current} to {target}")
        self.current = target
        return self.current

    def state(self) -> str:
        return self.current


# Incident lifecycle states and transitions (mirrors backend/incidents.py).
INCIDENT_STATES = {"new", "acknowledged", "investigating", "resolved", "false_positive"}
INCIDENT_TRANSITIONS = {
    "new": {"acknowledged", "investigating", "resolved", "false_positive"},
    "acknowledged": {"investigating", "resolved", "false_positive"},
    "investigating": {"acknowledged", "resolved", "false_positive"},
    "resolved": {"new"},
    "false_positive": {"new"},
}


def incident_fsm() -> FiniteStateMachine:
    """Return an FSM for the incident lifecycle."""
    return FiniteStateMachine(INCIDENT_STATES, INCIDENT_TRANSITIONS, "new")


def validate_transition(current: str, target: str) -> bool:
    """Return whether an incident status transition is valid."""
    return target in INCIDENT_TRANSITIONS.get(current, set())
