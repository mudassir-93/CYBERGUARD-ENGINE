# CyberGuard Project Baseline

**Audited ref:** `master` at `01c5a60cdb27cd9c310436ef07f70b6b69edf2e5`
**Audit branch:** `orchestrator/phase0-audit`
**Audit type:** Static source and repository inspection plus local Python test run.
**Date:** 2026-12-01

This is the Phase 0 full repository audit. It records the current architecture, working
and broken features, missing features, technical debt, dependency map, and the
prioritized implementation backlog. It does not rewrite the project.

## 1. Repository inventory

The repository contains:

- **C++20/CMake native simulator** (`include/`, `src/`, `tests/`, `CMakeLists.txt`).
- **Python backend** (`backend/`) with application composition, repositories, services,
  live sensor, anomaly analysis, Ollama adapter, guided CLI, and loopback HTTP server.
- **Browser dashboard** (`index.html`, `app.js`, `dashboard.css`) with feature controllers.
- **Legacy web assets** (`web/`) retained for reference, not the main route.
- **Documentation** (`docs/`).
- **Windows helpers** (`scripts/verify-windows.ps1`, `scripts/package-windows.ps1`).
- **Synthetic demo dataset** (`examples/synthetic-flow-demo.csv`).
- **CI workflow** (`.github/workflows/ci.yml`).

## 2. Current architecture

### Data flow (target pipeline)

```text
C++ Simulator (src/main.cpp --jsonl)
    |  JSON Lines detections on stdout
    v
SimulationBridge (backend/simulation_bridge.py)
    |  ingest_jsonl -> IncidentStore.ingest
    v
Detection Engine (C++ ThreatDetector / Python DetectionWindowEngine)
    v
SQLite Database (backend/incidents.py IncidentStore)
    v
Python API (backend/server.py, loopback-only)
    v
Dashboard (index.html + app.js feature controllers)
```

### Components

| Component | Location | Status |
| --- | --- | --- |
| C++ network simulator | `src/`, `include/` | Working |
| C++ detection heuristics | `src/core/ThreatDetector.cpp`, `PortScanDetector.cpp` | Working (starter heuristics) |
| Flow aggregation | `src/core/FlowManager.cpp` | Working |
| Traffic scenarios | `src/core/TrafficScenarioGenerator.cpp` | Working |
| SQLite incident store | `backend/incidents.py` | Working |
| Simulation bridge | `backend/simulation_bridge.py` | Working |
| HTTP API (loopback) | `backend/server.py` | Working |
| Guided CLI | `backend/cli.py` | Working |
| Live packet sensor (Scapy) | `backend/live_monitor.py` | Optional; requires Scapy |
| Threat intel / ThreatFox | `backend/threat_intel.py`, `threatfox_feed.py` | Working |
| ML anomaly / Isolation Forest | `backend/ml_anomaly.py`, `ml_isolation_forest.py` | Optional; requires sklearn |
| ML evaluation | `backend/ml_evaluate.py` | Working with labeled CSV |
| Ollama analyst | `backend/ai_analyst.py` | Optional; requires Ollama |
| Browser dashboard | `index.html`, `app.js`, `dashboard.css` | Working |

## 3. Working functionality

- C++20 simulator builds and runs normal, port-scan, brute-force, DoS-like, and
  internal host-sweep scenarios.
- C++ detection heuristics emit JSON Lines detections.
- `run_simulation.py` and the dashboard "Run C++ simulation" action import native
  detections into SQLite.
- SQLite incident lifecycle (create, correlate, status transitions, evidence, notes).
- Loopback-only HTTP API with static-asset allowlist and security headers.
- Guided CLI (`doctor`, `summary`, `incidents`, `show`, `status`, `simulate`,
  `explain`, `dashboard`).
- Threat-intel import and manual ThreatFox sync with expiry and attribution.
- Leakage-aware ML evaluation with precision/recall/F1/FPR/FNR/confusion matrix.
- Optional Ollama incident explanations (read-only, advisory).
- Cross-platform CI (Ubuntu + Windows) and portable Windows ZIP packaging.

## 4. Broken / incomplete functionality

- **Optional-dependency tests error instead of skipping.** `LivePacketAdapterTests`
  in `backend/tests/test_live_monitor.py` imports Scapy directly in test methods with
  no skip guard. With Scapy absent, the local suite reports **8 errors** instead of
  skipping those tests. CI installs `requirements-live.txt` so it does not catch this.
- **Dashboard shows no meaningful activity on first load.** The browser simulator
  starts with all-zero counters and an empty event stream; the incident list is empty
  until the user runs the C++ simulation or generates demo incidents. There is no
  auto-seeded demo and no clear "no data yet" guidance beyond a single empty-state line.
- **CMake is not installed on the current machine**, so the native build and CTest
  cannot be run locally here. The C++ build is verified only by hosted CI.
- **Optional dependencies (Scapy, scikit-learn, Ollama model) are not installed**
  locally, matching the owner's reported portable setup.

## 5. Missing features (relative to the product vision)

- Production-grade network telemetry and calibrated detections.
- Analyst authentication/authorization and multi-tenant operations.
- Calibrated ML risk scoring against representative labeled traffic.
- Automated response or blocking (explicitly out of scope for the local release).
- SFML interface, Docker deployment, autonomous AI investigation.
- Local RAG knowledge engine (Phase 4).
- Graph-based network analysis (Phase 5).
- Modern shadcn/ui dashboard (Phase 3).

## 6. Technical debt

- `LivePacketAdapterTests` lacks Scapy skip guards (causes 8 local errors).
- `.gitignore` may not cover all Python caches, local databases, model artifacts, and
  datasets (partially addressed; verify).
- CMake fetches GoogleTest 1.14.0 via `FetchContent` URL without a content hash.
- Dashboard imports Google Fonts from an external host; should degrade offline.
- No LICENSE file (owner decision required before public redistribution).
- Browser simulator and native C++ simulator are separate state domains by design.

## 7. Dependency map

| Dependency | Required? | Used by |
| --- | --- | --- |
| Python 3 stdlib | Required | Entire backend |
| CMake 3.20+ | Required (build) | C++ build |
| C++20 compiler | Required (build) | C++ build |
| GoogleTest 1.14.0 | Required (tests) | C++ tests |
| Node.js | Required (JS syntax check) | CI |
| Scapy | Optional | Live packet capture |
| scikit-learn | Optional | Isolation Forest |
| Ollama + model | Optional | AI analyst |
| Npcap/libpcap | Optional | Live capture driver |

## 8. Prioritized implementation backlog

1. **Phase 1a (immediate):** Add Scapy skip guards to `LivePacketAdapterTests` so the
   core suite passes cleanly without optional dependencies.
2. **Phase 1:** Fix the dashboard end-to-end pipeline and make first-load activity
   visible (auto-seed demo, clear empty states, visible errors).
3. **Phase 2:** OOP and architecture improvements.
4. **Phase 3:** Modern shadcn/ui dashboard.
5. **Phase 4:** Local RAG knowledge engine.
6. **Phase 5:** Discrete structures and graph analysis.
7. **Phase 6:** Machine learning improvements.
8. **Phase 7:** Security and reliability review.
9. **Phase 8:** Windows experience.
10. **Phase 9:** Release validation.

## 9. Test baseline (local, 2026-12-01)

- Python backend: **100 tests ran, 8 errors (Scapy missing), 6 skipped.**
- C++ build/tests: not run locally (CMake not installed); verified by hosted CI.
- Dashboard JS syntax: not run locally (Node available; run `node --check app.js`).
- C++ to SQLite integration: not run locally (native executable not built).

## 10. Safety and scope

All changes preserve existing functionality. No destructive operations are
performed. No automatic blocking or network modification is introduced. The API
remains loopback-only.