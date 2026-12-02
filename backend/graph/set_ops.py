"""Set-theoretic operations for IOC matching, grouping, and correlation."""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable


def deduplicate(items: Iterable[Any]) -> list[Any]:
    """Return unique items preserving first-seen order."""
    seen: set[Any] = set()
    result: list[Any] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def group_by(incidents: list[dict[str, Any]], key: str) -> dict[Any, list[dict[str, Any]]]:
    """Group incidents by a field value."""
    groups: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for incident in incidents:
        groups[incident.get(key)].append(incident)
    return dict(groups)


def group_by_port(incidents: list[dict[str, Any]]) -> dict[int, list[dict[str, Any]]]:
    """Group incidents by destination port, ignoring None."""
    groups: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for incident in incidents:
        port = incident.get("destination_port")
        if port is not None:
            groups[port].append(incident)
    return dict(groups)


def group_by_host(incidents: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group incidents by source host."""
    return group_by(incidents, "source_ip")


def match_iocs(incident: dict[str, Any], iocs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return IOCs that exactly match the incident's source or destination IP."""
    source = incident.get("source_ip")
    destination = incident.get("destination_ip")
    candidates = {source, destination}
    return [
        ioc for ioc in iocs
        if ioc.get("type") == "ip" and ioc.get("value") in candidates
    ]


def correlate_by_fingerprint(incidents: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group incidents by their fingerprint (deduplication key)."""
    return group_by(incidents, "fingerprint")


def host_port_pairs(incidents: list[dict[str, Any]]) -> list[tuple[str, int]]:
    """Return distinct (source_host, destination_port) pairs."""
    pairs: set[tuple[str, int]] = set()
    for incident in incidents:
        source = incident.get("source_ip")
        port = incident.get("destination_port")
        if source and port is not None:
            pairs.add((source, port))
    return sorted(pairs)
