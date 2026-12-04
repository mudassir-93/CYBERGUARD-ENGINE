---
id: getting-started
title: Getting started
---

# Getting started

CyberGuard has three distinct ways to explore its behavior: a Python local
service and browser dashboard, a native C++ simulator, and optional local
integrations. Start with the Python service; it does not require the C++
toolchain for its incident workspace.

## Requirements

| Capability | Required tools |
| --- | --- |
| Python backend and basic dashboard | Python 3.10 or newer |
| Native simulator and native tests | CMake 3.20 or newer and a C++20 compiler |
| React dashboard development/build | Node.js and npm |
| Passive capture | Optional Scapy, Npcap on Windows or libpcap on Linux, and capture permissions |
| ML training/evaluation | Optional packages in `requirements-ml.txt` |
| Local RAG/incident explanations | Ollama plus local chat and embedding models |

The Python application core uses the standard library, including SQLite.
Optional packages are not required to use the simulator or incident workspace.

## Start the local service

From the repository root in PowerShell:

```powershell
python .\backend\server.py
```

Open `http://127.0.0.1:8000/`. The service creates its SQLite data under the
CyberGuard data directory. When `dashboard/dist` exists, the server serves the
built React application; without it, the root legacy browser dashboard is the
fallback.

The local API is intended for local use. Keep the default loopback binding and
do not expose the unauthenticated dashboard to a public or untrusted network.
See [runtime settings](SETTINGS.md) for bind and token behavior.

## Run the React dashboard in development

Keep the Python backend running in one terminal. In a second PowerShell
terminal:

```powershell
Set-Location .\dashboard
npm install
npm run dev
```

Open the Vite URL printed in the terminal (normally `http://localhost:5173/`).
The Vite development server proxies `/api` requests to the Python backend at
`127.0.0.1:8000`. `CYBERGUARD_HOST` and `CYBERGUARD_PORT` can change this
proxy target; restart Vite after changing them.

To serve the production React build from the Python server:

```powershell
Set-Location .\dashboard
npm run build
Set-Location ..
python .\backend\server.py
```

The React build is generated in `dashboard/dist/`, which is ignored by Git.

## Build the native C++ simulator

From the repository root:

```powershell
cmake -S . -B build -DCYBERGUARD_BUILD_TESTS=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The initial test-enabled CMake configure may download GoogleTest. The C++
simulator models packets in memory; building it does not start live capture or
send network traffic.

For the guided local CLI, run:

```powershell
python .\backend\cli.py doctor
python .\backend\cli.py
```

## Optional capabilities

- [Passive monitoring](LIVE_MONITORING.md) requires Scapy and a host capture
  provider. The operator starts and stops capture explicitly.
- [Threat intelligence](THREAT_INTELLIGENCE.md) supports local indicator
  imports and a manual ThreatFox sync. Never put API keys in source control.
- [ML evaluation](ML_EVALUATION.md) requires labeled flow data and optional
  scikit-learn dependencies. Bundled rows are synthetic examples only.
- [Local AI and RAG](AI_ANALYST_RAG.md) requires local Ollama chat and
  embedding models. Answers are advisory and cite retrieved knowledge.

For the Docusaurus documentation website itself, see
`docs-site/README.md` from the repository root.
