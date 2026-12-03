"""Object-oriented packet routing over a directed, SQLite-backed network graph."""
from __future__ import annotations

from collections import deque
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import TypeAlias
from uuid import uuid4


@dataclass(frozen=True)
class Host:
    id: str
    address: str


@dataclass(frozen=True)
class Switch:
    id: str


@dataclass(frozen=True)
class Router:
    id: str
    is_firewall: bool = False


Device: TypeAlias = Host | Switch | Router


@dataclass(frozen=True)
class Link:
    source: str
    destination: str
    latency_ms: int = 1


@dataclass(frozen=True)
class Packet:
    source: str
    destination: str
    protocol: str
    destination_port: int


@dataclass(frozen=True)
class FirewallRule:
    id: str
    action: str
    protocol: str | None = None
    destination_ports: frozenset[int] | None = None
    source_hosts: frozenset[str] | None = None
    destination_hosts: frozenset[str] | None = None

    def matches(self, packet: Packet) -> bool:
        return (
            (self.protocol is None or self.protocol == packet.protocol)
            and (
                self.destination_ports is None
                or packet.destination_port in self.destination_ports
            )
            and (self.source_hosts is None or packet.source in self.source_hosts)
            and (
                self.destination_hosts is None
                or packet.destination in self.destination_hosts
            )
        )


class NetworkGraph:
    """Owns device/link membership and deterministic minimum-hop traversal."""

    def __init__(self) -> None:
        self.devices: dict[str, Device] = {}
        self.links: list[Link] = []
        self.adjacency: dict[str, list[str]] = {}

    def add_device(self, device: Device) -> None:
        if device.id in self.devices:
            raise ValueError(f"Duplicate device: {device.id}")
        self.devices[device.id] = device
        self.adjacency[device.id] = []

    def connect(self, source: str, destination: str, latency_ms: int = 1) -> None:
        if source not in self.devices or destination not in self.devices:
            raise ValueError("Links must connect devices in the topology")
        if latency_ms < 0:
            raise ValueError("Link latency cannot be negative")
        self.links.append(Link(source, destination, latency_ms))
        self.adjacency[source].append(destination)

    def shortest_path(self, source: str, destination: str) -> list[str] | None:
        if source not in self.devices or destination not in self.devices:
            return None
        pending = deque([source])
        previous: dict[str, str | None] = {source: None}
        while pending:
            current = pending.popleft()
            if current == destination:
                path: list[str] = []
                cursor: str | None = current
                while cursor is not None:
                    path.append(cursor)
                    cursor = previous[cursor]
                return list(reversed(path))
            for neighbor in self.adjacency[current]:
                if neighbor not in previous:
                    previous[neighbor] = current
                    pending.append(neighbor)
        return None

    def describe(self) -> dict[str, object]:
        nodes = []
        for device in self.devices.values():
            if isinstance(device, Host):
                kind = "host"
                address = device.address
            elif isinstance(device, Router):
                kind = "firewall" if device.is_firewall else "router"
                address = None
            else:
                kind = "switch"
                address = None
            nodes.append({"id": device.id, "kind": kind, "address": address})
        return {
            "nodes": nodes,
            "links": [
                {
                    "source": link.source,
                    "destination": link.destination,
                    "latency_ms": link.latency_ms,
                }
                for link in self.links
            ],
        }


class DetectionEngine:
    """Applies ordered firewall rules only at firewall devices on the route."""

    def __init__(self, firewall_rules: list[FirewallRule]) -> None:
        self.firewall_rules = tuple(firewall_rules)

    def evaluate(self, packet: Packet, path: list[str], graph: NetworkGraph) -> dict[str, object]:
        evaluations: list[dict[str, object]] = []
        blocked = False
        for device_id in path:
            device = graph.devices[device_id]
            if not isinstance(device, Router) or not device.is_firewall:
                continue
            matched_rule = next(
                (rule for rule in self.firewall_rules if rule.matches(packet)),
                None,
            )
            evaluations.append(
                {
                    "device": device_id,
                    "matched_rule": matched_rule.id if matched_rule else None,
                    "action": matched_rule.action if matched_rule else "allow",
                }
            )
            if matched_rule is not None and matched_rule.action == "block":
                blocked = True
        return {"blocked": blocked, "evaluations": evaluations}


def default_topology() -> NetworkGraph:
    graph = NetworkGraph()
    for host_id, address in (
        ("PC-01", "10.0.0.20"),
        ("PC-02", "10.0.0.21"),
        ("PC-03", "10.0.0.22"),
        ("PC-04", "10.0.0.23"),
        ("PC-05", "10.0.0.24"),
        ("Server", "10.0.0.10"),
    ):
        graph.add_device(Host(host_id, address))
    graph.add_device(Switch("SW-01"))
    graph.add_device(Switch("SW-02"))
    graph.add_device(Router("FW-01", is_firewall=True))

    for host_id in ("PC-01", "PC-02", "PC-03"):
        graph.connect(host_id, "SW-01")
        graph.connect("SW-01", host_id)
    graph.connect("SW-01", "FW-01")
    graph.connect("FW-01", "SW-01")
    graph.connect("FW-01", "SW-02")
    graph.connect("SW-02", "FW-01")
    for host_id in ("PC-04", "PC-05", "Server"):
        graph.connect(host_id, "SW-02")
        graph.connect("SW-02", host_id)
    return graph


class NetworkSimulator:
    """Routes packets, evaluates firewall rules, and persists the resulting event."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path)
        self.graph = default_topology()
        self.detection_engine = DetectionEngine(
            [
                FirewallRule(
                    id="block-telnet",
                    action="block",
                    protocol="TCP",
                    destination_ports=frozenset({23}),
                )
            ]
        )
        self._initialize()

    def _initialize(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.database_path, timeout=10)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS simulation_events (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    event_json TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_simulation_events_created
                ON simulation_events(created_at DESC, id DESC)
            """)

    def topology(self) -> dict[str, object]:
        result = self.graph.describe()
        result["firewall_rules"] = [
            {
                "id": rule.id,
                "action": rule.action,
                "protocol": rule.protocol,
                "destination_ports": sorted(rule.destination_ports or ()),
            }
            for rule in self.detection_engine.firewall_rules
        ]
        return result

    def route(self, payload: object) -> dict[str, object]:
        if not isinstance(payload, dict):
            raise ValueError("Request body must be a JSON object")
        source = payload.get("source")
        destination = payload.get("destination")
        protocol = payload.get("protocol")
        port = payload.get("destination_port")
        if not isinstance(source, str) or not isinstance(self.graph.devices.get(source), Host):
            raise ValueError("source must identify a host in the topology")
        if not isinstance(destination, str) or not isinstance(
            self.graph.devices.get(destination), Host
        ):
            raise ValueError("destination must identify a host in the topology")
        if source == destination:
            raise ValueError("source and destination must be different hosts")
        if not isinstance(protocol, str) or protocol not in {"TCP", "UDP", "ICMP"}:
            raise ValueError("protocol must be TCP, UDP, or ICMP")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("destination_port must be an integer from 1 to 65535")

        packet = Packet(source, destination, protocol, port)
        path = self.graph.shortest_path(source, destination)
        if path is None:
            raise ValueError(f"No route from {source} to {destination}")
        evaluation = self.detection_engine.evaluate(packet, path, self.graph)
        blocked = bool(evaluation["blocked"])
        event: dict[str, object] = {
            "id": str(uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "source": source,
            "destination": destination,
            "protocol": protocol,
            "destination_port": port,
            "status": "blocked" if blocked else "delivered",
            "path": path,
            "hops": len(path) - 1,
            "rule_evaluations": evaluation["evaluations"],
            "message": (
                "Packet blocked by firewall rule"
                if blocked
                else "Packet delivered along the shortest available route"
            ),
        }
        with closing(sqlite3.connect(self.database_path, timeout=10)) as db, db:
            db.execute(
                "INSERT INTO simulation_events (id, created_at, event_json) VALUES (?, ?, ?)",
                (event["id"], event["created_at"], json.dumps(event)),
            )
        return event

    def events(self, limit: int = 50, offset: int = 0) -> dict[str, object]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise ValueError("limit must be an integer from 1 to 200")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        with closing(sqlite3.connect(self.database_path, timeout=10)) as db, db:
            total = db.execute("SELECT COUNT(*) FROM simulation_events").fetchone()[0]
            rows = db.execute(
                """
                SELECT event_json FROM simulation_events
                ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return {"events": [json.loads(row[0]) for row in rows], "total": total}
