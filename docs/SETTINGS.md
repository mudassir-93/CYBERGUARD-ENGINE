# Runtime settings

The local dashboard Settings screen reads configuration from the backend and
saves editable values to the application's SQLite database. Persisted values
override environment defaults on subsequent starts. Environment variables
remain useful for first-run setup and deployments.

For the Vite development dashboard, the `/api` proxy reads
`CYBERGUARD_HOST` and `CYBERGUARD_PORT` from the environment in which Vite is
started. It defaults to `127.0.0.1:8000`; restart Vite after changing either
value so its proxy target matches the backend.

## Supported keys

| Key | Purpose | When changes apply |
| --- | --- | --- |
| `CYBERGUARD_PORT` | Local API port | After backend restart |
| `CYBERGUARD_HOST` | API bind address; non-loopback binds require a strong API token | After backend restart |
| `CYBERGUARD_EXECUTABLE` | Native simulator executable path | Immediately |
| `CYBERGUARD_DATA_DIR` | SQLite and application data directory | After backend restart; existing data is not migrated |
| `CYBERGUARD_OLLAMA_URL` | Loopback Ollama HTTP endpoint | Immediately |
| `CYBERGUARD_OLLAMA_MODEL` | Ollama chat model tag | Immediately |
| `CYBERGUARD_ANOMALY_MODEL` | Local anomaly model artifact path | Immediately |
| `CYBERGUARD_THREATFOX_API_KEY` | Optional ThreatFox API key | Immediately |

Ollama accepts HTTP URLs on `localhost`, `127.0.0.1`, or `::1` only. Credentials,
paths, query strings, and fragments are not accepted. The key is never returned
by the settings API: clients receive only whether a key is configured. Leaving
the key field blank preserves the stored key; use the explicit clear action to
remove it.

## Health checks and limitations

Each check is initiated by the user. Ollama checks connectivity and model
availability; ThreatFox makes a bounded recent-IOC request without saving its
results; the anomaly check verifies that the configured artifact exists but
does not load or execute it; and the simulator check invokes its configured
binary with `--health`. Check errors are reported by the backend rather than
treated as success.

The standard local setup binds to loopback and permits local API requests
without a token. For a non-loopback bind, configure `CYBERGUARD_API_TOKEN`
with at least 32 characters before starting the backend; every non-loopback
`/api/*` request must then provide that token as a bearer credential. The
`/healthz` endpoint is intentionally unauthenticated for hosting health probes.
For internet-facing deployments, keep the backend behind HTTPS and a trusted
hosting platform or reverse proxy, and do not expose it without the bearer
token and appropriate deployment controls.
