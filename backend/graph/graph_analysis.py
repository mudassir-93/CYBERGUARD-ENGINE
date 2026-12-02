"""Graph-theoretic analysis of host communication from incident data."""
from __future__ import annotations

from collections import defaultdict
from typing import Any


class HostGraph:
    """Builds a directed host communication graph from incidents.

    Nodes are hosts (IP addresses). A directed edge source -> destination
    represents observed communication. Edge weight is the number of incidents
    between the pair.
    """

    def __init__(self) -> None:
        self._out_edges: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._in_edges: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

    def add_communication(self, source: str, destination: str) -> None:
        if not source or not destination:
            return
        self._out_edges[source][destination] += 1
        self._in_edges[destination][source] += 1

    def add_incident(self, incident: dict[str, Any]) -> None:
        source = incident.get("source_ip")
        destination = incident.get("destination_ip")
        if source and destination:
            self.add_communication(source, destination)

    def nodes(self) -> list[str]:
        return sorted(set(self._out_edges) | set(self._in_edges))

    def out_degree(self, host: str) -> int:
        return len(self._out_edges.get(host, {}))

    def in_degree(self, host: str) -> int:
        return len(self._in_edges.get(host, {}))

    def neighbors(self, host: str) -> list[str]:
        return sorted(self._out_edges.get(host, {}))

    def fan_out(self, host: str) -> int:
        """Number of distinct destinations a host communicated with."""
        return self.out_degree(host)

    def fan_in(self, host: str) -> int:
        """Number of distinct sources that communicated with a host."""
        return self.in_degree(host)

    def detect_fan_out(self, threshold: int = 3) -> list[dict[str, Any]]:
        """Return hosts whose fan-out exceeds the threshold (host sweep)."""
        return [
            {"host": host, "fan_out": self.fan_out(host), "destinations": self.neighbors(host)}
            for host in self.nodes()
            if self.fan_out(host) >= threshold
        ]

    def detect_fan_in(self, threshold: int = 3) -> list[dict[str, Any]]:
        """Return hosts receiving from many distinct sources (potential target)."""
        result = []
        for host in self.nodes():
            sources = sorted(self._in_edges.get(host, {}))
            if len(sources) >= threshold:
                result.append({"host": host, "fan_in": len(sources), "sources": sources})
        return result

    def to_adjacency(self) -> dict[str, list[str]]:
        """Return an adjacency-list representation for visualization."""
        return {host: self.neighbors(host) for host in self.nodes()}

    def edge_count(self) -> int:
        return sum(len(edges) for edges in self._out_edges.values())

    def summary(self) -> dict[str, Any]:
        return {
            "nodes": len(self.nodes()),
            "edges": self.edge_count(),
            "fan_out_hosts": self.detect_fan_out(),
            "fan_in_hosts": self.detect_fan_in(),
        }
