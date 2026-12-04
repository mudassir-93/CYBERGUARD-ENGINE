---
id: developer-workflows
title: Developer workflows
---

# Developer workflows

This page gathers the commands for the checked-in development workflows. Run
commands from the repository root unless a step changes directories.

## Start the app locally

Terminal 1 — Python API and static dashboard:

```powershell
python .\backend\server.py
```

Terminal 2 — React/Vite dashboard:

```powershell
Set-Location .\dashboard
npm install
npm run dev
```

Open the URL Vite prints. The `/api` proxy targets `127.0.0.1:8000` by default.
See [getting started](getting-started.md) for the production React build path.

## Check Python services

```powershell
python .\backend\cli.py doctor
python -m py_compile .\backend\*.py
python -m unittest discover -s .\backend\tests -v
```

The doctor command reports missing optional tools without disabling core
functionality. A passing readiness check does not validate real packet capture,
real-world ML quality, or remote deployment.

## Build and test C++

```powershell
cmake -S . -B build -DCYBERGUARD_BUILD_TESTS=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The test-enabled configuration fetches GoogleTest when it is not already
available. Use a fresh build directory if switching CMake generators.

## Build and check the dashboard

```powershell
Set-Location .\dashboard
npm install
npm run lint
npm run test:auth
npm run build
```

The legacy root dashboard can be syntax-checked with `node --check .\app.js`.
Build output in `dashboard/dist/` is generated and should not be committed.

## Run the complete Windows verification helper

From the repository root:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\verify-windows.ps1
```

The script builds the native code, runs CTest and Python tests, performs the
simulator-to-SQLite integration in temporary data, checks dashboard syntax
when Node is available, and runs the local doctor report. It does not install
Npcap, Ollama, or optional ML packages.

## Work with optional features

- For capture, install `requirements-live.txt`, configure the host's capture
  provider, and follow [live monitoring](LIVE_MONITORING.md).
- For Isolation Forest training and evaluation, install
  `requirements-ml.txt` and follow [ML evaluation](ML_EVALUATION.md).
- For local RAG, configure loopback Ollama with both chat and embedding
  models, then use [the RAG guide](AI_ANALYST_RAG.md).
- ThreatFox synchronization is an explicit operator action. Store its
  credential locally via the supported settings path; never commit it.

## Build the documentation website

```powershell
Set-Location .\docs-site
npm install
npm run build
```

Use `npm run start` for local preview during editing. The Docusaurus site uses
the canonical Markdown under `..\docs`; it does not require the Python API.
For publishing at a different origin, update the local-only `url` and
`baseUrl` values in `docusaurus.config.js` and configure hosting separately.

## CI

`.github/workflows/ci.yml` builds and tests the C++ project on Ubuntu and
Windows, validates Python syntax, runs Python backend tests, checks the legacy
JavaScript entry, builds the React dashboard on Ubuntu, runs the
C++-to-SQLite integration, and builds the Windows evaluation package.
The Docusaurus production build is a local workflow and is not currently a CI
job.

## Safe operating defaults

Do not bind the unauthenticated local dashboard to an untrusted interface.
Do not use synthetic rows as model benchmarks, untrusted model artifacts, or
live capture without the required permissions. The simulator never changes a
real firewall or sends traffic.
