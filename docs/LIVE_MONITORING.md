# Live Network Monitoring Foundation

## Scope

Live monitoring is an optional, passive IPv4/IPv6 metadata sensor. It is separate from
the deterministic C++ simulator and does not alter firewall rules, block
traffic, inspect payload contents, or attempt automated response. The existing
incident workspace receives normalized detections in SQLite.

## Enable the optional capture dependency

The application itself uses Python 3 and has no mandatory third-party
runtime dependencies. Install the optional capture dependency:

```powershell
python -m pip install -r requirements-live.txt
```

Packet capture also requires a supported capture driver and permission:

- Windows: install Npcap using its official installer. Use an elevated terminal
  if the selected adapter/driver requires it.
- Linux: install the distribution's libpcap package and grant the process
  suitable capture permissions (for example, a narrowly scoped
  `CAP_NET_RAW`/capture setup). Avoid running the whole application as root
  unless your environment specifically requires it.

If Scapy, Npcap/libpcap, or permissions are unavailable, the rest of CyberGuard
continues to work and the live-monitoring API reports the reason.

## Start

Run `python backend/server.py`, open `http://127.0.0.1:8000`, select a
network interface in **Live network monitoring**, and choose **Start capture**.
Only one capture session can run in this local process. Stop it from the same
panel. Repeating Start on the active interface is idempotent; selecting a
different interface while capture is active is rejected. If Scapy's sniffer
thread fails, status reports capture as stopped and exposes the error instead
of presenting a false running state.

An `Operation not permitted` or `Permission denied` capture error means the
host does not grant packet-capture privileges. The dashboard reports capture
as stopped and explains the host requirements. Hosted Linux sandboxes may
restrict raw packet capture; this Instabox deployment was verified with
libpcap and a narrowly scoped `CAP_NET_RAW` capability. Run the backend on an
authorized machine with the required privileges to capture real traffic.

The Live Monitoring screen also embeds the interactive **Network Simulator**
for demonstrations. Its synthetic route events and event stream are separate
from real capture counters and the live traffic chart; simulated packets are
never presented as captured network traffic. The standalone Network Simulator
screen remains available too.

The API is local and unauthenticated. Live capture start/stop controls also
reject non-loopback clients. Keep the server bound to loopback; do not expose
the dashboard or API to an untrusted network.

## API

- `GET /api/live/status` — capture state, counters, and a rolling 60-second
  `traffic_history` (one-second packet and byte counts) plus packet totals by
  protocol. These measurements include only traffic observed by the active
  capture session and contain no packet addresses or payloads.
- `GET /api/live/interfaces` — interfaces visible to Scapy.
- `POST /api/live/start` — JSON body `{"interface":"<interface name>"}`.
- `POST /api/live/stop` — stop the active capture.

## Detection behavior and limits

The sensor extracts IPv4 or IPv6 source/destination, protocol, TCP/UDP destination port,
TCP SYN flag, and packet length. Internal fan-out considers RFC1918 IPv4, IPv6 unique-local
(fc00::/7), and IPv6 link-local (fe80::/10) addresses. Packet payloads are not persisted.

- Port scan: distinct TCP SYN destination ports from one source to one
  destination in a 60-second rolling window (default threshold 10).
- High packet rate: at least 100 packets from one source to one destination
  in a 10-second rolling window.
- Internal host fan-out: one private source contacting at least 3 distinct
  private destinations in 60 seconds. Evidence lists are capped so a busy sensor
cannot create unbounded incident payloads.

The live rules are implemented in the Python `DetectionWindowEngine`; the existing C++ flow detectors remain connected to the simulator path and are not invoked directly by packet capture. These are explainable starter heuristics, not calibrated detections. A packet
capture cannot establish whether an application login succeeded or failed, so
live brute-force alerts are deliberately not inferred. The existing simulated
brute-force scenario remains simulation-only. NAT, asymmetric routing, packet
offload, interface selection, VLAN decoding, and capture drops can affect
what is observed. A high packet rate is not by itself proof of a DoS attack.

When a live heuristic creates a detection, CyberGuard checks its source and
destination against the local threat-indicator catalog and stores any exact
matches with the detection evidence. This enriches detected activity; it does
not create a standalone alert for every packet that matches an IOC. Imported
indicators can also be stale or produce false positives. ThreatFox freshness
depends on an operator running the sync endpoint; no periodic feed refresh is
currently configured.

The ML scoring API is still a separate workflow and is not invoked by packet
capture. Its current feature schema includes failed authentication attempts,
which passive packet metadata cannot determine; train and validate an
appropriate model on representative, consented telemetry before connecting it
to live events. The local AI analyst explains persisted incidents on demand,
and RAG answers questions from indexed documents; neither is run for every
packet. Incident triage is manual and no firewall block or host quarantine is
performed.

The Live Monitoring dashboard refreshes this rolling traffic data every three
seconds. It shows packets per second, bytes per second, and the protocol mix;
when capture is stopped it explains that live data collection must be started.
No sample traffic is generated for the chart.

Capture sees only traffic visible to the selected host interface. Monitoring a
whole network requires an authorized sensor on that network or traffic mirrored
to it (for example, through a SPAN/TAP); this VM's capture is not a view of
every device on the user's LAN.

This is a development foundation, not a production network sensor or IPS.


## Local server security boundary

The server refuses non-loopback bind addresses, serves only the dashboard entry point and its two static assets, and sends browser security headers including a restrictive Content Security Policy. It does not provide user authentication, multi-user sessions, or remote access. A reverse proxy or LAN binding must not be used as a workaround; remote deployment requires a separate authenticated design.
