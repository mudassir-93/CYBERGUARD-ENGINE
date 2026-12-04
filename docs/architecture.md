# CyberGuard Architecture

CyberGuard has three distinct application layers: a C++20 in-memory simulator,
a Python local service, and browser dashboards. The C++ simulator models
packets and devices; it does not open sockets or send network traffic. The
React dashboard uses the Python HTTP API, and its Network Simulator screen
drives the separate Python topology simulator. The native executable is
invoked only through an explicit local process bridge. When a React production
build is present, the Python server serves it; otherwise, the root-level legacy
dashboard is served as a fallback. The optional Python live sensor passively
observes packet metadata on a selected interface and records heuristic
detections in the same SQLite incident store.

## Components

```text
Browser
  +-- React dashboard (dashboard/dist, when built)
  |      +-- HTTP API --> Python local service (backend/server.py)
  |                          +-- CyberGuardApplication composition root
  |                          +-- SQLite repositories and application services
  |                          +-- Python directed topology simulator
  |                          +-- optional passive sensor / ML / RAG adapters
  |                          +-- explicit SimulationBridge --> C++ executable
  |
  +-- legacy root dashboard (served only if dashboard/dist is absent)

Native C++ executable (src/main.cpp)
  +-- CyberGuardCore library
        +-- Packet
        +-- Network
              +-- owns NetworkDevice instances
                    +-- Router
                    +-- Firewall
                    +-- Server
                    +-- Workstation

CyberGuardTests and CyberGuardSmokeTest also link to CyberGuardCore.
Legacy files under web/ are retained as reference assets.
```

`Network` owns devices in a `std::vector<std::unique_ptr<NetworkDevice>>`.
Device identifiers are looked up by name or IP address. Adding a null device
or a device with an identifier already present throws `std::invalid_argument`.
Device IP addresses are validated as IPv4 when a device is constructed.
Removal accepts either identifier, removes the removed device's route from each
router, and refreshes the remaining router entries.

## Native Packet Flow

`Network::routePacket` coordinates one packet through these stages:

1. Increment the network's created-packet counter.
2. Find a source and destination by packet IP address. If either is missing,
   or the source device is offline, mark the packet `DROPPED` and increment
   the dropped counter.
3. Set the packet to `ROUTING`. If a router exists, call its receive and
   forwarding operations. A failed router step drops the packet.
4. If a firewall exists, inspect the packet. A blocked packet increments the
   blocked counter and is not sent to its destination.
5. Ask the destination device to receive the packet. A rejection drops it;
   success marks it `DELIVERED` and increments the delivered counter.

The packet statuses available in `Packet.hpp` are `CREATED`, `ROUTING`,
`ALLOWED`, `BLOCKED`, `DELIVERED`, and `DROPPED`. `ALLOWED` is set by an
accepting firewall; without a firewall, routing can proceed directly to the
destination.

```text
CREATED
  +-- missing source or destination --------------------------> DROPPED
  +-- ROUTING
       +-- router failure ------------------------------------> DROPPED
       +-- firewall block ------------------------------------> BLOCKED
       +-- destination rejects packet ------------------------> DROPPED
       +-- destination accepts packet ------------------------> DELIVERED
```

The C++ network uses the first router and first firewall found in its device list.
When devices are added or removed, `Network` refreshes router entries for
currently registered destinations. Removing a device also removes its stale
route from each router before refreshing the remaining entries. Routing is a
simple in-memory model, not a topology-aware routing protocol; `Network`
separately rejects unknown destinations before consulting the router.

## Device Responsibilities

- `Router` records received, forwarded, and dropped packet counts and forwards
  only when it is online and has a route for the destination IP.
- `Firewall` checks enabled rules in insertion order. The first matching rule
  decides; if none match, the packet is allowed. Rules can optionally match
  source IP, destination IP, protocol, and destination port.
- `Server` accepts a packet only when it is online, addressed to its own IP,
  and the destination port is an open simulated service.
- `Workstation` can create packets and accept packets addressed to its IP.

## Packet Data and Validation

`Packet` stores an ID, source/destination IPv4 addresses, source/destination
ports, protocol (`TCP`, `UDP`, or `ICMP`), size, timestamp, and mutable status.
Construction rejects malformed IPv4 addresses (including empty trailing
octets), ports above 65535, and a zero packet size. Device constructors use
the same IPv4 validation. Port zero is representable by the C++ model.

## Boundaries and Limitations

- The C++ simulator and browser demo do not send real network traffic. The optional Python live sensor passively captures packet metadata when explicitly started and supported by the host.
- The modern React dashboard, Python service, Python topology simulator, and
  C++ engine are distinct components. Dashboard requests use the local API;
  only the explicit simulation bridge starts the native executable.
- The legacy root dashboard's simulator keeps its own browser-side state. It is
  not the C++ simulator and does not send modeled packets to it.
- The legacy browser topology is a presentation model. Its Internet symbol is
  not a registered C++ device.
- The project serves `dashboard/dist/` from
  `http://127.0.0.1:8000/` when the React dashboard has been built. If that
  directory is absent, `backend/server.py` serves the allowlisted root
  dashboard files. The legacy `web/` folder remains reference content.
- Detection rules and incident management are implemented as local-first
  foundations; automated response, calibrated ML risk scoring, SFML, Docker,
  and AI automation remain out of scope.

See [oop.md](oop.md) for class design and ownership details, and
[development-process.md](development-process.md) for build, test, and browser
instructions.

## Python Application Object Graph

```text
create_server()
    |
    +-- CyberGuardHandler
    |       |
    |       +-- injected CyberGuardApplication
    |
    +-- CyberGuardApplication
            +-- IncidentStore (SQLite repository)
            +-- ThreatIntelStore (SQLite IOC/notes repository)
                |       +-- injected IncidentStore (explicit cross-repository dependency)
            +-- LiveTrafficMonitor
            |       +-- DetectionWindowEngine
            +-- SimulationBridge
            +-- AnomalyModelService (lazy load, cache, thread-safe scoring)
            +-- optional OllamaAnalyst (read-only incident explanation)
```

The application object is the composition root: it creates or receives dependencies,
owns their lifecycle, and exposes use-case operations to the HTTP layer. The
anomaly lifecycle is delegated to `AnomalyModelService`; the bridge and analyst
are separate collaborators. This keeps the request handler from constructing
repositories or relying on module-level mutable service globals. The native
simulator bridge is an object with injectable process execution, allowing its
orchestration to be tested without launching a real executable.


## Legacy Browser Controller Object Graph

```text
app.js
  +-- NetworkSimulatorController
  +-- IncidentDashboardController
  +-- LiveMonitorController
  |      +-- IncidentDashboardController (injected)
  +-- ThreatIntelController
  |      +-- IncidentDashboardController (injected)
  +-- AnomalyDashboardController
```

The legacy JavaScript controllers own their feature-specific UI state, DOM
references, event handlers, and async API interactions. The live-monitor and
threat-intelligence controllers receive the incident controller as a dependency
when they need to refresh the incident view. The legacy browser simulator
remains an independent presentation simulation; it does not call the native
C++ network engine. The modern React dashboard uses a separate component tree
and typed API client.


## Optional Local AI Analyst

The Python application composition root owns an `OllamaAnalyst` adapter. The
adapter uses Python's standard library to call Ollama's local `/api/chat`
endpoint, with a loopback-only URL guard, bounded incident context, a request
timeout, and a strict advisory system prompt. The CLI and loopback-only HTTP API
invoke the same read-only explanation behavior. It does not become an
authoritative detector, write incident state, run shell commands, or perform
network response. See [LOCAL_AI_ANALYST.md](LOCAL_AI_ANALYST.md).
