// Thin typed client for the CyberGuard loopback API.
// All requests go to the same origin; in development Vite proxies /api to the
// Python backend on 127.0.0.1:8000.

export interface Incident {
  id: string
  type: string
  title: string
  summary: string
  severity: string
  risk_score: number
  status: string
  source_ip: string
  destination_ip: string | null
  destination_port: number | null
  protocol: string
  first_seen: string
  last_seen: string
  occurrence_count: number
  evidence: Record<string, unknown>
  resolution_note: string | null
  timeline?: Array<Record<string, unknown>>
  threat_intel_matches?: Array<Record<string, unknown>>
  analyst_notes?: Array<Record<string, unknown>>
}

export interface IncidentSummary {
  total: number
  open: number
  critical: number
  high: number
  by_status: Record<string, number>
}

export interface IncidentsResponse {
  incidents: Incident[]
  summary: IncidentSummary
}

export interface Indicator {
  id: number
  type: string
  value: string
  confidence: number
  severity: string
  source: string
  description: string
  tags: string[]
  first_seen: string
  last_seen: string | null
  expires_at: string | null
}

export interface LiveStatus {
  available: boolean
  running: boolean
  interface: string | null
  packets_seen: number
  detections_created: number
  ingest_errors: number
  last_error: string | null
  started_at: string | null
}

export interface LiveInterface {
  name: string
  description: string
}

export interface Health {
  status: string
  service: string
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...init,
  })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) {
    const message = (body as { error?: string }).error || `Request failed (${response.status})`
    throw new Error(message)
  }
  return body as T
}

export const api = {
  health: () => request<Health>("/api/health"),
  incidents: (status?: string) =>
    request<IncidentsResponse>("/api/incidents" + (status ? `?status=${encodeURIComponent(status)}` : "")),
  incident: (id: string) => request<{ incident: Incident }>(`/api/incidents/${encodeURIComponent(id)}`),
  updateStatus: (id: string, status: string, note?: string) =>
    request<{ incident: Incident }>(`/api/incidents/${encodeURIComponent(id)}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status, resolution_note: note }),
    }),
  addNote: (id: string, note: string, author?: string) =>
    request<{ note: Record<string, unknown> }>(`/api/incidents/${encodeURIComponent(id)}/notes`, {
      method: "POST",
      body: JSON.stringify({ note, author }),
    }),
  ingestDetection: (payload: Record<string, unknown>) =>
    request<{ incident: Incident; correlated: boolean }>("/api/detections", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  simulate: () => request<Record<string, unknown>>("/api/simulate", { method: "POST" }),
  liveStatus: () => request<LiveStatus>("/api/live/status"),
  liveInterfaces: () => request<{ available: boolean; interfaces: LiveInterface[] }>("/api/live/interfaces"),
  liveStart: (interfaceName: string) =>
    request<LiveStatus>("/api/live/start", { method: "POST", body: JSON.stringify({ interface: interfaceName }) }),
  liveStop: () => request<LiveStatus>("/api/live/stop", { method: "POST" }),
  indicators: (type?: string) =>
    request<{ indicators: Indicator[] }>("/api/threat-intel" + (type ? `?type=${encodeURIComponent(type)}` : "")),
  importIndicators: (indicators: unknown[]) =>
    request<{ inserted: number; updated: number }>("/api/threat-intel/import", {
      method: "POST",
      body: JSON.stringify({ indicators }),
    }),
  syncThreatFox: (days: number) =>
    request<Record<string, unknown>>("/api/threat-intel/sync", { method: "POST", body: JSON.stringify({ days }) }),
  scoreAnomaly: (features: Record<string, unknown>) =>
    request<{ result: Record<string, unknown> }>("/api/anomaly/score", {
      method: "POST",
      body: JSON.stringify({ features }),
    }),
    anomalyStatus: () =>
      request<{
        configured: boolean
        model_path: string | null
        algorithm: string
        feature_schema_version: number
        features: string[]
        dependencies_available: boolean
        loaded: boolean
        training_samples: number | null
      }>("/api/anomaly/status"),
      anomalyEvaluate: () =>
      request<{
        model: string
        split: {
          method: string
          seed: number
          train_groups: number
          test_groups: number
          group_overlap: number
          train_rows: number
          test_rows: number
        }
        metrics: {
          accuracy: number
          precision_malicious: number
          recall_malicious: number
          f1_malicious: number
          specificity_benign: number
          false_positive_rate: number
          false_negative_rate: number
          balanced_accuracy: number
        }
        inference_latency_ms: {
          mean_per_observation: number
          p95_per_observation: number
        }
      }>("/api/anomaly/evaluate"),
  anomalyThresholds: () =>
    request<{
      model: string
      thresholds: Array<{
        threshold: number
        false_positive_rate: number
        false_negative_rate: number
        recall_malicious: number
        precision_malicious: number
        accuracy: number
      }>
      split: {
        train_groups: number
        test_groups: number
        group_overlap: number
        train_rows: number
        test_rows: number
      }
    }>("/api/anomaly/thresholds"),
  graphAnalyze: () => request<Record<string, unknown>>("/api/graph/analyze"),
  graphIncident: (id: string) => request<Record<string, unknown>>(`/api/graph/incidents/${encodeURIComponent(id)}`),
  ragStatus: () => request<{ configured: boolean; chunks: number }>("/api/rag/status"),
  ragQuery: (question: string, limit?: number) =>
    request<{ answer: string; citations: string[]; evidence_sufficient: boolean; model: string }>("/api/rag/query", {
      method: "POST",
      body: JSON.stringify({ question, limit }),
    }),
  ragIngest: (identifiers?: string[]) =>
    request<{ documents_indexed: number; chunks_total: number }>("/api/rag/ingest", {
      method: "POST",
      body: JSON.stringify({ identifiers }),
    }),
  explainIncident: (incidentId: string) =>
    request<{ model: string; explanation: string }>("/api/analyst/explain", {
      method: "POST",
      body: JSON.stringify({ incident_id: incidentId }),
    }),
}
