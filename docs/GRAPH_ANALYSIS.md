# CyberGuard Discrete Structures and Graph Analysis

CyberGuard applies practical discrete mathematics to real security functionality
in `backend/graph/`. This is useful analysis, not an academic demonstration.

## Graph theory

`HostGraph` models hosts and their communication relationships as a directed
graph. Nodes are hosts (IP addresses); a directed edge source -> destination
represents observed communication.

- `detect_fan_out` identifies hosts that contacted many distinct destinations
  (possible sweep-like behavior).
- `detect_fan_in` identifies hosts receiving from many distinct sources
  (potential targets).
- `to_adjacency` returns an adjacency-list representation for topology
  visualization.

Fan-in and fan-out count **distinct neighboring hosts**, not incidents or
packets. The detector methods default to a threshold of `3` and include
degrees greater than or equal to that threshold (`>= 3`). The graph also tracks
incident counts as edge weights, but those weights do not change fan-in or
fan-out.

These are graph-shape heuristics, not a verdict that a host performed a scan,
lateral movement, or other malicious activity.

## Set theory

`set_ops.py` provides set-theoretic operations:

- `deduplicate` — unique items preserving first-seen order.
- `group_by_host` / `group_by_port` — host and port grouping.
- `match_iocs` — IOC matching against incident source/destination IPs.
- `correlate_by_fingerprint` — event correlation by deduplication key.
- `host_port_pairs` — distinct (host, port) pairs.

## Finite-state machines

`fsm.py` provides a generic `FiniteStateMachine` and the incident lifecycle FSM
(`new` -> `acknowledged` -> `investigating` -> `resolved`/`false_positive`),
mirroring the incident status transitions in `backend/incidents.py`.

## Trees

`trees.py` provides a generic `TreeNode` and builders for:

- `build_evidence_tree` — incident evidence hierarchy (incident -> observations
  -> fields).
- `build_knowledge_hierarchy` — knowledge base category/topic hierarchy.

## Logic and predicates

`logic.py` provides explainable detection rules:

- `DetectionRule` — a named predicate with a human-readable reason.
- `RuleEngine` — evaluates rules and explains which matched.
- `severity_rule`, `type_rule`, `risk_above_rule` — common rule factories.
- `evaluate_policy` — evaluates an incident against a policy and returns a
  structured verdict.

## API

The loopback-only API exposes:

```http
GET /api/graph/analyze
GET /api/graph/incidents/{id}
```

`GET /api/graph/analyze` returns the host graph summary, adjacency list, host/port
grouping, correlation, and policy evaluation for all incidents.

`GET /api/graph/incidents/{id}` returns the evidence tree, policy matches, and
valid status transitions for one incident.

## Dashboard

The Network Topology screen displays the host communication graph, fan-out and
fan-in hosts, and the adjacency list, all from the real graph analysis API.

For the mathematical definitions, examples, algorithm complexity, and
implementation boundaries, see [Discrete structures in CyberGuard](academic/discrete-structures.md).
