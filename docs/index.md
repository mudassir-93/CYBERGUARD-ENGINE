---
id: index
title: Documentation overview
slug: /
---

# CyberGuard documentation

This site documents the implementation in the repository: its C++20 simulator,
Python local services, browser interfaces, optional integrations, tests, and
known limits. The guides link to the original project documentation so there
is one canonical copy of each technical reference.

## Start here

- [Getting started](getting-started.md) — prerequisites and the first local run.
- [Feature guide](feature-guide.md) — scope, modules, and implementation map.
- [Developer workflows](developer-workflows.md) — build, tests, and dashboard commands.
- [Architecture](architecture.md) — components, boundaries, and data flow.

## Computer science

- [Object-oriented design](oop.md) — real C++ and Python class relationships.
- [Graph analysis API](GRAPH_ANALYSIS.md) — graph-analysis outputs and endpoints.
- [Discrete structures and algorithms](academic/discrete-structures.md) — graphs,
  sets, logic, state machines, trees, and their concrete implementations.

## Operating limits

The C++ and browser simulators do not send packets. The Python topology simulator
routes modeled packets through a directed graph. Live capture is a separate,
optional passive metadata sensor. No component automatically blocks network
traffic. Machine-learning scores and local AI text are advisory, not calibrated
security verdicts.

Some repository pages are dated audits, milestone reports, or historical plans.
Their timestamps describe the state recorded at writing; they are not live CI or
deployment status.
