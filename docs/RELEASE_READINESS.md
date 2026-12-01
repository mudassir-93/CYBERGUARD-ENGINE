# CyberGuard Release Readiness

**Current target:** Local-first Windows evaluation build, not a remotely hosted enterprise security product.

## Completed in the repository

- [x] C++20 network simulator and regression tests.
- [x] Python backend, SQLite incident lifecycle, guided CLI, and local dashboard.
- [x] Passive IPv4 and IPv6 metadata capture adapter (Scapy).
- [x] Loopback-only server binding and static asset allowlist.
- [x] Browser security headers and bounded JSON request parsing.
- [x] Explicit ThreatFox IOC sync with expiry, attribution, and no automatic blocking.
- [x] Cross-platform CI coverage for Ubuntu and Windows.
- [x] Windows one-command verification script.
- [ ] Portable Windows ZIP packaging: implementation in PR #11; require green Windows CI before merge.

## Owner-side evidence still required

- [ ] Run `scripts/verify-windows.ps1` on the target Windows PC.
- [ ] Install Npcap, install `requirements-live.txt`, and verify a selected physical adapter can start and stop capture. The hosted CI uses a mocked sniffer and cannot verify the owner's driver or adapter.
- [ ] Install Ollama, pull the configured local model, and test an actual incident explanation on the target PC.
- [ ] Supply a properly licensed and representative labelled network-flow dataset with capture/session IDs. The bundled synthetic CSV is only a demo and must not be used to claim real detection quality.
- [ ] Capture genuine dashboard screenshots from the target UI and add them to the repository.

## Owner decision required before public redistribution

- [ ] Choose and add a software license. No LICENSE file exists; do not assume MIT or another license.
- [ ] Decide whether the project is to remain a local single-user evaluation tool or become a remote multi-user service. Remote deployment requires a separate authentication/authorization, tenant isolation, TLS, secrets, audit, and operational design.

## Explicit non-goals for the current local release

- Remote access and multi-user authentication.
- Multi-tenancy.
- Automated blocking or response.
- Production-calibrated threat verdicts.
- Guaranteed VLAN capture or complete IPv6 extension-header coverage.
- A signed MSI installer or production installer.

## Release statement

A green hosted CI run proves the checked build and automated tests passed on GitHub runners. It does not prove physical Npcap capture, local Ollama inference, real-world ML accuracy, or production security. Do not describe CyberGuard as production-ready until the corresponding owner-side evidence and release decisions are complete.
