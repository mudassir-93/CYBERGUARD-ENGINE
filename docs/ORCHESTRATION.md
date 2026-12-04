# CyberGuard Orchestration

This document records an engineering orchestration workflow used for the
CyberGuard Engine repository at the time it was written.

> Historical workflow snapshot. Branch names, phase dependencies, role
> assignments, and task-board references describe an earlier coordination
> point, not the current repository workflow or live task state.

## Working branch

- **Base:** `master` at `01c5a60cdb27cd9c310436ef07f70b6b69edf2e5`
- **Working branch:** `orchestrator/phase0-audit`
- **Remote:** `https://github.com/mudassir-93/CYBERGUARD-ENGINE.git`

All implementation work is performed on focused feature branches created from `master`.
No changes are merged into `master` without owner authorization.

## Task board

The central task board is tracked in the session database (`todos` table). The phases
and their dependencies are:

| Phase | Title | Depends on |
| --- | --- | --- |
| Phase 0 | Full repository audit | — |
| Phase 1 | Fix the dashboard end-to-end pipeline | Phase 0 |
| Phase 1a | Make optional-dependency tests skip cleanly | Phase 0 |
| Phase 2 | OOP and architecture | Phase 1 |
| Phase 3 | Modern dashboard (shadcn/ui) | Phase 2 |
| Phase 4 | Local RAG knowledge engine | Phase 2 |
| Phase 5 | Discrete structures and graph analysis | Phase 2 |
| Phase 6 | Machine learning | Phase 2 |
| Phase 7 | Security and reliability | Phase 4 |
| Phase 8 | Windows experience | Phase 3 |
| Phase 9 | Release validation | Phase 8 |

## Engineering roles

- **Repository Auditor** — Phase 0 inventory and risk assessment.
- **Software Architect** — Phase 2 module boundaries and dependency direction.
- **Backend Engineer** — Python backend, APIs, services, error handling.
- **C++ Engineer** — C++20 engine, simulation, detection, performance.
- **Frontend Engineer** — Dashboard modernization (Phase 3).
- **AI and RAG Engineer** — Local RAG knowledge engine (Phase 4).
- **Machine Learning Engineer** — Anomaly detection and evaluation (Phase 6).
- **Security Engineer** — Application security review (Phase 7).
- **QA and Testing Engineer** — Unit, integration, API, frontend, regression tests.
- **Documentation and Release Engineer** — README, architecture, release notes.

## Working method

For every task:

1. Understand the requirement.
2. Inspect affected code.
3. Identify dependencies.
4. Define acceptance criteria.
5. Implement.
6. Review the implementation.
7. Run relevant tests.
8. Fix failures.
9. Update documentation.
10. Update the task board.
11. Commit focused changes.
12. Continue to the next task.

## Safety rules

- Never run `git reset --hard`, `git clean -fd`, force-push, or delete branches.
- Never overwrite user changes or delete databases/migrations.
- Never merge into `master` without explicit owner authorization.
- Preserve all existing functionality and data.