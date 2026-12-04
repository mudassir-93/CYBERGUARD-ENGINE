---
title: Discrete structures in CyberGuard
---

# Discrete structures in CyberGuard

This chapter connects mathematical objects to the code that consumes them.
Examples are grounded in `backend/graph/` and
`backend/network_simulator.py`. The structures organize observations and
simulated routes; they do not prove malicious intent.

## Learning map

| Concept | Mathematical object | Implementation |
| --- | --- | --- |
| Graph theory | Directed graph and adjacency relation | `HostGraph`, `NetworkGraph` |
| Counting | In-degree, out-degree, weights | `HostGraph` |
| Set theory | Membership, uniqueness, grouping | `set_ops.py` |
| Relations and functions | Incident-to-host relation, key-to-group map | Graph and grouping APIs |
| Propositional logic | Conjunctions of optional match conditions | `FirewallRule.matches` |
| Predicate logic | Named predicates over incidents | `DetectionRule`, `RuleEngine` |
| State machines | Finite states and allowed transitions | `FiniteStateMachine` |
| Trees | Parent-child evidence and topic structure | `TreeNode` |
| Algorithm analysis | Search, grouping, and traversal costs | BFS and graph helpers |

## 1. Sets, membership, and relations

A **set** is an unordered collection of distinct elements. For a list of
incidents `I`, the set of observed hosts is the union of each non-empty source
and destination IP:

```text
H = {source_ip(i) | source_ip(i) is non-empty}
    union {destination_ip(i) | destination_ip(i) is non-empty}
```

`HostGraph.nodes()` implements this union and sorts the result for stable
display.

The communication relation is ordered: `R` is a subset of `H x H`, and `(u,
v)` belongs to `R` when source host `u` communicated with destination host
`v`. Pair order matters: `(u, v)` and `(v, u)` are different directed edges.

`set_ops.py` demonstrates several uses of set semantics:

- `deduplicate(items)` preserves the first occurrence of each **hashable**
  value. It uses a set for membership and a list for output order.
- `host_port_pairs(incidents)` returns sorted unique `(source_ip, port)` pairs
  and skips missing source or port values.
- `match_iocs(incident, iocs)` uses exact set membership against the incident's
  source and destination and accepts only records whose type is `ip`.
- `correlate_by_fingerprint` groups incidents by fingerprint; it groups keys
  and does not itself establish that two observations are the same attack.

Example:

```python
from graph.set_ops import deduplicate, host_port_pairs

deduplicate(["a", "b", "a"])  # ["a", "b"]
host_port_pairs([
    {"source_ip": "10.0.0.8", "destination_port": 443},
    {"source_ip": "10.0.0.8", "destination_port": 443},
    {"source_ip": "10.0.0.8", "destination_port": 22},
])
# [("10.0.0.8", 22), ("10.0.0.8", 443)]
```

The pair set removes repeated observations, while the incident collection
itself retains them.

## 2. Two graph models

CyberGuard contains two different graph types. Their vertices and edge
semantics must not be conflated.

### Host communication graph

`HostGraph` is a directed weighted graph `G_H = (V, E, w)`:

- `V` is the set of non-empty source and destination IP addresses.
- `(u, v)` belongs to `E` when at least one incident has source `u` and
  destination `v`.
- `w(u, v)` counts incident observations for that ordered pair.

The implementation stores the weight in `_out_edges` and `_in_edges`.
However, `edge_count()` counts distinct ordered host pairs, not the sum of
weights, and `to_adjacency()` returns neighbors without weights.

```mermaid
graph LR
  A["10.0.0.20"] --> B["10.0.0.10"]
  A --> C["10.0.0.11"]
  D["10.0.0.21"] --> B
```

For a directed graph, out-degree is the number of distinct outgoing neighbors
and in-degree is the number of distinct incoming neighbors:

```text
out_degree(u) = |{ v : (u, v) belongs to E }|
in_degree(v)  = |{ u : (u, v) belongs to E }|
```
`fan_out(u)` equals the number of **distinct destinations**, and `fan_in(v)`
equals the number of **distinct sources**. They are not packet counts. The
default detection methods include hosts whose degree is greater than or equal
to the default threshold of 3.

Implementation details:

- empty source/destination values are ignored by `add_communication`;
- repeated observations increment edge weight but not distinct degree;
- `nodes()` returns the sorted union of keys from outgoing and incoming maps;
- a self-edge is not explicitly rejected;
- output is an adjacency list suitable for the topology screen.

### Directed topology graph

The Python simulator's `NetworkGraph` models devices and directed links. A
`Link` records source, destination, and non-negative latency metadata. The
adjacency list stores the directed traversal choices; connecting `u` to `v`
does not automatically add \(v\) to \(u\).

```mermaid
graph LR
  H1["PC-01"] --> S1["SW-01"]
  S1 --> FW["FW-01"]
  FW --> S2["SW-02"]
  S2 --> H2["Server"]
  S1 --> H1
  FW --> S1
  S2 --> FW
  H2 --> S2
```

The default topology adds reverse links explicitly. The simulator chooses a
minimum-**hop** path. Link latency is not used as a weight.

## 3. Breadth-first search and path reconstruction

`NetworkGraph.shortest_path(source, destination)` uses breadth-first search
(BFS), implemented with `collections.deque`:

1. Put the source in a FIFO queue and mark it visited in `previous`.
2. Remove the next device from the queue.
3. If it is the destination, follow predecessor links backward to reconstruct
   the route.
4. Otherwise, add each not-yet-visited outgoing neighbor.
5. Return `None` if the queue empties without reaching the destination.

BFS finds a path with the fewest edges in an unweighted graph. Its time
complexity is `O(|V| + |E|)` and its auxiliary space is `O(|V|)`, assuming
adjacency-list traversal. For equal-hop routes, the selected path follows
neighbor insertion order; it is deterministic for a fixed topology insertion
order, not a latency-optimal route.

```python
path = graph.shortest_path("PC-01", "Server")
# A list of device IDs, or None if either device is unknown or unreachable.
```

The route API additionally rejects identical source and destination hosts
before calling BFS. `shortest_path(source, source)` itself returns a one-node
path when the source exists.

## 4. Counting, grouping, and correlation

Grouping maps each key to the incidents that have that value:
`group_k(x) = { incident in I | incident[key] == x }`.
`group_by_host` groups by `source_ip`; `group_by_port` groups by
`destination_port` and skips `None`. `group_by` is a dictionary-of-lists
implementation and, on average, processes `n` incidents in `O(n)` time.

Fingerprint correlation uses the fingerprint as a dictionary key. It is a
grouping operation, not a graph path or cryptographic proof. The project keeps
these operations separate so their semantics are visible.

## 5. Propositional logic in firewall matching

Each optional `FirewallRule` field constrains the packet when present.
The rule matches only if all specified tests are true:
`matches(packet, rule) = protocol_match AND port_match AND source_match AND destination_match`.

where each term means either “the rule has no constraint for this field” or
“the packet value equals the configured value.” In the topology simulator the
conditions are protocol, destination port, source host, and destination host.
The native C++ firewall has optional source IP, destination IP, protocol, and
port fields.

At each firewall device on the selected Python route, `DetectionEngine`
chooses the **first matching rule** in configured order; if none match, that
firewall's result is `allow`. A block match marks the overall route blocked.
This is ordered rule evaluation, not a global Boolean policy language.

## 6. Predicate logic and explainable rules

A predicate is a Boolean-valued function over an object. For an incident `x`:

- `S_c(x)`: severity equals `c`;
- `T_t(x)`: incident type equals `t`;
- `R_k(x)`: integer risk score is strictly greater than `k`.

`DetectionRule` stores the predicate together with a rule name and a human
explanation. `RuleEngine.evaluate` evaluates every rule and returns all
matches. `evaluate_policy` returns `flagged` when at least one rule matched;
this is an OR over the set of rule results, not a calibrated risk model.

The default `GraphAnalysisService` rules flag critical severity, risk score
above 80, or type `dos`. A risk value exactly equal to 80 does **not** satisfy
the `risk_above_rule(80)` predicate.

## 7. Finite-state transition system

An incident lifecycle is represented by a finite set of states `Q` and an
allowed transition relation `delta`, a subset of `Q x Q`. The implemented
states are:

```text
new, acknowledged, investigating, resolved, false_positive
```

```mermaid
stateDiagram-v2
  [*] --> new
  new --> acknowledged
  new --> investigating
  new --> resolved
  new --> false_positive
  acknowledged --> investigating
  acknowledged --> resolved
  acknowledged --> false_positive
  investigating --> acknowledged
  investigating --> resolved
  investigating --> false_positive
  resolved --> new: explicit reopen
  false_positive --> new: explicit reopen
```

`FiniteStateMachine.transition(target)` rejects a target not listed for the
current state with `ValueError`. Resolved and false-positive incidents can
return to `new` only through the explicit reopen edge.

Mathematically, the implementation is a deterministic transition system. It
does not define a separate input alphabet or accepting-state set, so it is not
being used as a language recognizer. The incident repository also validates
status changes; the FSM helper models and tests the allowed relation.

## 8. Trees for evidence and knowledge

A rooted tree organizes each node under one parent. CyberGuard's
`build_evidence_tree` creates:

```text
incident
└── observation[0]
    ├── field: distinct_ports
    └── field: window_seconds
```

Each observation dictionary becomes a set of field leaves. Non-dictionary
observations still produce an observation node but no field children.
`build_knowledge_hierarchy` creates a root, one node per category, then one
topic node per supplied pair. `TreeNode` provides recursive `count`, `depth`,
depth-first `find`, and `to_dict` operations.

For a tree with `n` nodes, `count`, `to_dict`, and `find` take `O(n)` time;
recursive traversal uses `O(h)` call-stack space for tree height `h`.

## 9. Putting the analysis together

`GraphAnalysisService.analyze(incidents)` builds a fresh `HostGraph`, then
returns a structured result containing:

- graph summary and adjacency list;
- incidents grouped by host and port;
- distinct host/port pairs;
- fingerprint groups;
- per-incident policy matches.

`incident_analysis(incident)` returns the evidence tree, matched policy rules,
and which lifecycle targets are valid from the current status. The API exposes
these through `GET /api/graph/analyze` and
`GET /api/graph/incidents/{id}`.

## 10. Tests and limits

`backend/tests/test_graph.py` checks graph construction, fan-in/fan-out,
adjacency, set operations, exact IOC matching, valid/invalid transitions,
tree counts/depth, and explainable policy matches.

These structures summarize the data given to them. They do not infer intent,
validate that an IP address is hostile, discover network devices, or perform
response. Fan-in, fan-out, severity, risk thresholds, and exact IOC matches are
signals that need analyst context. See
[traffic detection](../TRAFFIC_DETECTION.md) and
[threat intelligence](../THREAT_INTELLIGENCE.md) for the broader limitations.
