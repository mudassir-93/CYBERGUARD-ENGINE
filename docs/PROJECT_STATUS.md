# CyberGuard Project Status

**Updated:** 2026-12-03
**Branch:** `orchestrator/phase0-audit` (based on `master` at `01c5a60`)

> Historical status snapshot. Phase labels, branch references, and pending
> checks below describe the project when this page was last updated; they are
> not live CI, deployment, or repository status. Use the current source,
> [getting started](getting-started.md), and
> [release readiness](RELEASE_READINESS.md) guidance when making decisions.

This document records one point-in-time view of the CyberGuard Engine roadmap.

## Phase status

| Phase | Title | Status | Notes |
| --- | --- | --- | --- |
| Phase 0 | Full repository audit | Done | Baseline documented in `docs/PROJECT_BASELINE.md` |
| Phase 1 | Fix the dashboard end-to-end pipeline | In progress | Dashboard API/live-data wiring is implemented; incidents are not auto-seeded. Native simulator build and full simulator-to-dashboard flow still need verification. |
| Phase 1a | Make optional-dependency tests skip cleanly | Done | 9 optional-dependency errors now skip cleanly |
| Phase 2 | OOP and architecture | Done | ThreatIntelStore DI; AnomalyModelService extracted |
| Phase 3 | Modern dashboard (shadcn/ui) | Done | React SOC dashboard built and served; 12 screens |
| Phase 4 | Local RAG knowledge engine | Done | RAG engine built; AI Analyst integrated |
| Phase 5 | Discrete structures and graph analysis | Done | Graph, set, FSM, tree, logic modules built |
| Phase 6 | Machine learning | Done | Dataset listing/upload and selection, leakage-aware evaluation, threshold tuning, and ML dashboard verified on port 8000; synthetic results are illustrative only |
| Phase 7 | Security and reliability | Not started | |
| Phase 8 | Windows experience | Not started | |
| Phase 9 | Release validation | Not started | |

## Current working functionality

- C++20 network simulator and detection heuristics.
- SQLite incident lifecycle and evidence.
- HTTP API with a loopback-only default, bearer-token protection for non-loopback API clients, and a static-asset allowlist.
- Guided CLI (`doctor`, `summary`, `incidents`, `show`, `status`, `simulate`,
  `explain`, `dashboard`).
- Threat-intel import and manual ThreatFox sync, with SQLite-backed text/type
  filtering and a tabular indicator catalog.
- Leakage-aware ML evaluation, dataset upload/selection, and threshold tuning.
- Reports read incident/status/severity totals and detection-occurrence counts from SQLite, and display metrics from the selected dataset's model evaluation endpoint.
- Knowledge Base entries for detection rules, configuration guides, security procedures, and threat notes support SQLite-backed search, category filtering, create/edit, archive/restore, and deletion; incident evidence is read-only and analyst notes remain append-only.
- The network simulator routes over directed links using a deterministic minimum-hop path; link latency is topology metadata and does not influence route selection.
- Optional Ollama incident explanations.
- Cross-platform CI and portable Windows ZIP packaging.

## Current blockers

- **CMake not installed** on the current machine; native build/CTest cannot run
  locally here (verified only by hosted CI).
- **Live adapter capture is not validated**: Scapy is installed in the local
  verification environment, but no libpcap/Npcap provider is available there.
  The API reports capture support as available but stopped; a physical adapter
  still needs owner-side verification with Npcap and suitable permissions.

## Owner-side evidence still required

- Run `scripts/verify-windows.ps1` on the target Windows PC.
- Verify a physical adapter can start/stop capture (Npcap + Scapy).
- Install Ollama, pull the configured model, and test an actual explanation.
- Supply a representative labeled network-flow dataset for ML validation;
  the perfect synthetic-demo metrics do not establish real-world quality.
- Capture genuine dashboard screenshots.
- Choose and add a software license.

## Next actions

1. Complete Phase 1 dashboard verification (native C++ build on a machine with
   CMake; confirm the full simulator-to-dashboard flow).
2. Proceed to Phase 7 (security and reliability).
3. Validate ML detection with representative, properly licensed labeled data
   before making operational or production-readiness claims.
