# CyberGuard Project Status

**Updated:** 2026-12-01
**Branch:** `orchestrator/phase0-audit` (based on `master` at `01c5a60`)

This document tracks the current status of the CyberGuard Engine across the
implementation roadmap. It is updated as work progresses.

## Phase status

| Phase | Title | Status | Notes |
| --- | --- | --- | --- |
| Phase 0 | Full repository audit | Done | Baseline documented in `docs/PROJECT_BASELINE.md` |
| Phase 1 | Fix the dashboard end-to-end pipeline | In progress | Auto-seed demo incidents on first load; pipeline verified |
| Phase 1a | Make optional-dependency tests skip cleanly | Done | 9 optional-dependency errors now skip cleanly |
| Phase 2 | OOP and architecture | Done | ThreatIntelStore DI; AnomalyModelService extracted |
| Phase 3 | Modern dashboard (shadcn/ui) | Done | React SOC dashboard built and served; 12 screens |
| Phase 4 | Local RAG knowledge engine | Done | RAG engine built; AI Analyst integrated |
| Phase 5 | Discrete structures and graph analysis | Done | Graph, set, FSM, tree, logic modules built |
| Phase 6 | Machine learning | In progress | Model status + evaluation + threshold tuning endpoints; feature schema versioning; ML dashboard with metrics and FPR/FNR analysis |
| Phase 7 | Security and reliability | Not started | |
| Phase 8 | Windows experience | Not started | |
| Phase 9 | Release validation | Not started | |

## Current working functionality

- C++20 network simulator and detection heuristics.
- SQLite incident lifecycle and evidence.
- Loopback-only HTTP API with static-asset allowlist.
- Guided CLI (`doctor`, `summary`, `incidents`, `show`, `status`, `simulate`,
  `explain`, `dashboard`).
- Threat-intel import and manual ThreatFox sync.
- Leakage-aware ML evaluation.
- Optional Ollama incident explanations.
- Cross-platform CI and portable Windows ZIP packaging.

## Current blockers

- **CMake not installed** on the current machine; native build/CTest cannot run
  locally here (verified only by hosted CI).
- **Optional dependencies not installed** (Scapy, scikit-learn, Ollama model),
  matching the owner's reported portable setup. Optional-dependency tests now
  skip cleanly instead of erroring.

## Owner-side evidence still required

- Run `scripts/verify-windows.ps1` on the target Windows PC.
- Verify a physical adapter can start/stop capture (Npcap + Scapy).
- Install Ollama, pull the configured model, and test an actual explanation.
- Supply a representative labeled network-flow dataset for ML validation.
- Capture genuine dashboard screenshots.
- Choose and add a software license.

## Next actions

1. Complete Phase 1 dashboard verification (native C++ build on a machine with
   CMake; confirm the full simulator-to-dashboard flow).
2. Proceed to Phase 2 (OOP and architecture).
3. Continue through the roadmap phases in dependency order.