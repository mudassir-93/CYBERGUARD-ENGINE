---
id: feature-guide
title: Feature guide
---

# Feature guide

CyberGuard is a local-first educational project with a native simulator, Python
application services, browser interfaces, and optional analysis adapters. These
parts are related but are not one shared packet-processing engine.

## System map

```mermaid
flowchart LR
  subgraph UI["Browser interfaces"]
    React["React dashboard<br/>12 screens"]
    Legacy["Legacy root dashboard<br/>fallback"]
  end
  subgraph Python["Python local service"]
    API["HTTP API and application"]
    SQLite[("Local SQLite")]
    Sensor["Optional passive sensor"]
    Topology["Directed topology simulator"]
    RAG["RAG and knowledge tools"]
    ML["Anomaly analysis"]
  end
  Native["C++20 simulator"]
  Ollama["Local Ollama"]
  React --> API
  Legacy --> API
  API --> SQLite
  API --> Sensor
  API --> Topology
  API --> RAG
  API --> ML
  RAG --> Ollama
  Native -. "explicit local process bridge" .-> API
```

The Python server prefers the built `dashboard/dist/` React application. If
that folder is absent, it serves the root static dashboard. The development
React app runs through Vite and proxies `/api` to the Python service.

## React dashboard

The modern dashboard has these screens in `dashboard/src/App.tsx`:

| Screen | Purpose |
| --- | --- |
| Overview | Summarizes incident and service state. |
| Network Topology | Presents the host communication graph and graph analysis. |
| Network Simulator | Routes modeled packets through the Python directed topology and shows persisted events. |
| Live Monitoring | Lets an operator select an interface and explicitly start or stop passive capture. |
| Incidents | Filters, inspects, and updates the local incident lifecycle and evidence. |
| Threat Intelligence | Imports and searches indicators and supports an explicit ThreatFox sync. |
| Machine Learning | Lists datasets, evaluates an optional model workflow, and scores telemetry when configured. |
| AI Analyst | Queries the local RAG knowledge engine and requests advisory incident explanations. |
| Knowledge Base | Manages local reference entries and browses read-only incident evidence. |
| Reports | Displays counts and detection-occurrence summaries derived from local incident data. |
| System Health | Shows backend and optional-service readiness. |
| Settings | Persists supported runtime settings and runs user-triggered service checks. |

For hosted production builds, the React application checks a separate
authentication session on non-loopback hosts. This is distinct from the local
Python server, which is not a multi-user identity system. Do not infer remote
deployment readiness from the presence of the hosted login UI.

## Dashboard screenshots

These captures show the dashboard screens running against the Instabox demo
workspace. The incidents and evaluation data are illustrative UI examples, not
evidence of activity in a real network. Threat-intelligence matches still need
independent validation.
The Settings screen is intentionally omitted because it can expose runtime
configuration; see [runtime settings](SETTINGS.md) for its controls.

<div className="cg-screenshot-grid">
  <figure>
    <img src="/img/screenshots/dashboard-overview.png" alt="CyberGuard overview with incident totals and API status" />
    <figcaption>Overview: incident summary, capture status, API health, and recent incidents.</figcaption>
  </figure>
  <figure>
    <img src="/img/screenshots/dashboard-topology.png" alt="CyberGuard host communication graph and fan-in/fan-out analysis" />
    <figcaption>Network Topology: host communication edges and fan-in/fan-out analysis.</figcaption>
  </figure>
  <figure>
    <img src="/img/screenshots/dashboard-simulator.png" alt="CyberGuard network simulator showing a modeled route and firewall policy" />
    <figcaption>Network Simulator: modeled packet routing, topology, firewall policy, and event history.</figcaption>
  </figure>
  <figure>
    <img src="/img/screenshots/dashboard-live-monitoring.png" alt="CyberGuard passive packet metadata capture controls and status" />
    <figcaption>Live Monitoring: operator-controlled passive capture and metadata-only status.</figcaption>
  </figure>
  <figure>
    <img src="/img/screenshots/dashboard-incidents.png" alt="CyberGuard incident list with severity, risk, and evidence actions" />
    <figcaption>Incidents: severity, risk summaries, lifecycle state, and evidence actions.</figcaption>
  </figure>
  <figure>
    <img src="/img/screenshots/dashboard-threat-intelligence.png" alt="CyberGuard local indicator catalog and explicit ThreatFox sync controls" />
    <figcaption>Threat Intelligence: local indicator search, import, and explicit feed sync controls.</figcaption>
  </figure>
  <figure>
    <img src="/img/screenshots/dashboard-machine-learning.png" alt="CyberGuard anomaly model status, evaluation dataset, and telemetry scoring" />
    <figcaption>Machine Learning: model readiness, dataset evaluation, threshold tuning, and telemetry scoring.</figcaption>
  </figure>
  <figure>
    <img src="/img/screenshots/dashboard-ai-analyst.png" alt="CyberGuard AI Analyst showing 286 indexed documentation chunks" />
    <figcaption>AI Analyst: first-use documentation indexing, manual re-indexing, and read-only RAG queries.</figcaption>
  </figure>
  <figure>
    <img src="/img/screenshots/dashboard-knowledge-base.png" alt="CyberGuard knowledge entries and incident evidence list" />
    <figcaption>Knowledge Base: editable local reference entries and separate incident evidence.</figcaption>
  </figure>
  <figure>
    <img src="/img/screenshots/dashboard-reports.png" alt="CyberGuard report summary and synthetic evaluation metrics" />
    <figcaption>Reports: local incident analytics and explicitly labeled synthetic evaluation results.</figcaption>
  </figure>
  <figure>
    <img src="/img/screenshots/dashboard-system-health.png" alt="CyberGuard local API and optional capture service health" />
    <figcaption>System Health: local API and optional capture dependency readiness.</figcaption>
  </figure>
</div>

## Python application services

`backend/server.py` exposes the local HTTP API and delegates use cases to the
`CyberGuardApplication` composition root in `backend/application.py`. SQLite
repositories persist incidents, evidence, indicators, notes, simulator events,
knowledge entries, and related local data.

The API is grouped around:

- incident listing, detail, status transitions, evidence, and analyst notes;
- explicit C++ simulation execution and Python topology simulation;
- graph analysis and reports;
- threat-intelligence import, lookup, and manual feed sync;
- optional live-monitor status, interface listing, start, and stop;
- anomaly-model status, scoring, dataset management, and evaluation;
- local AI analyst and RAG status, query, and ingestion;
- runtime settings and health checks.

See the feature-specific API contracts in
[incident management](INCIDENT_MANAGEMENT.md),
[graph analysis](GRAPH_ANALYSIS.md),
[threat intelligence](THREAT_INTELLIGENCE.md),
[live monitoring](LIVE_MONITORING.md),
[ML evaluation](ML_EVALUATION.md),
[RAG](AI_ANALYST_RAG.md), and [settings](SETTINGS.md).

## Two packet simulators and one optional sensor

### Native C++ engine

`include/` and `src/` define `Packet`, abstract `NetworkDevice` subclasses,
`Network`, `FlowManager`, scenario generation, and deterministic flow-based
heuristics. The engine is in-memory. `backend/simulation_bridge.py` can run the
native executable explicitly and ingest its JSONL detections into the local
incident store.

### Python topology simulator

`backend/network_simulator.py` defines hosts, switches, routers, directed
links, firewall rules, and a breadth-first minimum-hop route. It persists each
route event in SQLite. Link latency is topology metadata; it is not the route
cost. The React Network Simulator screen uses this API, not the C++ network
object.

### Passive sensor

The optional Scapy adapter observes packet metadata from an operator-selected
interface and applies bounded rolling-window heuristics. It does not inspect
payloads, prove login failures, or block traffic. It is a different data path
from both simulators.

## Analysis and integration modules

- **Incident workspace:** validated local detections, correlation of active
  incidents, status history, bounded evidence, and append-only analyst notes.
- **Graph and discrete structures:** host communication graph, fan-in/fan-out,
  grouping, fingerprint correlation, IOC matching, evidence trees, policy
  predicates, and transition validation.
- **Threat intelligence:** explicit local imports and manual ThreatFox
  community-feed requests; exact-match enrichment does not trigger response.
- **Anomaly analysis:** dependency-free median/MAD baseline and optional
  Isolation Forest. A score is not a calibrated probability. Evaluation uses
  group-disjoint capture/session splits.
- **RAG and local AI:** local SQLite-backed document vectors, lexical/vector
  retrieval, citations, sufficiency checks, and optional loopback Ollama
  generation. Generated text is advisory.
- **Knowledge Base:** local reference entries and evidence views for analyst
  workflows.
- **CLI and health checks:** readiness reporting, incident workflows,
  simulation, local explanation, and explicit local dashboard launch.

## Technologies and tools

| Layer | Technologies evidenced in the repository |
| --- | --- |
| Native simulator | C++20, CMake, GoogleTest |
| Backend | Python 3.10+, standard-library HTTP server, SQLite, `unittest` |
| Modern dashboard | React 19, TypeScript, Vite, Tailwind CSS, Radix UI, Lucide |
| Legacy dashboard | HTML, CSS, and JavaScript |
| Optional capture | Scapy with Npcap or libpcap supplied by the host |
| Optional ML | scikit-learn and joblib |
| Optional local language models | Ollama over loopback HTTP |
| CI and packaging | GitHub Actions on Ubuntu and Windows; Windows evaluation ZIP script |
| Documentation site | Docusaurus with Mermaid diagrams; source Markdown remains in `docs/` |

## Trust and capability boundaries

- Simulator packets are modeled values, not network packets.
- Live capture is optional, passive, metadata-only, and explicitly started.
- Rule matches and IOC matches are signals, not proof of compromise.
- ML output is experimental and not calibrated as a probability.
- Ollama explanations can be incomplete or wrong and cannot perform response
  actions.
- The local API is not a public multi-tenant service. Follow
  [runtime settings](SETTINGS.md) and [release readiness](RELEASE_READINESS.md)
  before considering any deployment.
