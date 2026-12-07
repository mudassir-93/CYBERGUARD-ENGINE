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

export interface ReportAnalytics {
  incident_summary: IncidentSummary
  detection_types: Record<string, { incidents: number; detections: number }>
}

export type KnowledgeCategory =
  | "detection_rule"
  | "configuration_guide"
  | "security_procedure"
  | "threat_note"

export interface KnowledgeEntry {
  id: string
  category: KnowledgeCategory
  title: string
  content: string
  tags: string[]
  archived: boolean
  created_at: string
  updated_at: string
}

export interface KnowledgeEvidenceRecord {
  incident: Incident
  analyst_notes: Array<{
    id: number
    incident_id: string
    note: string
    author: string
    created_at: string
  }>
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
  traffic_history: LiveTrafficSample[]
  protocols: Record<string, number>
}

export interface RagQueryResult {
  answer: string
  citations: string[]
  evidence_sufficient: boolean
  model: string
}

export interface LiveTrafficSample {
  timestamp: number
  packets: number
  bytes: number
}

export interface LiveInterface {
  name: string
  description: string
}

export interface SimulatorNode {
  id: string
  kind: "host" | "switch" | "router" | "firewall"
  address: string | null
}

export interface SimulatorEvent {
  id: string
  created_at: string
  source: string
  destination: string
  protocol: "TCP" | "UDP" | "ICMP"
  destination_port: number
  status: "blocked" | "delivered"
  path: string[]
  hops: number
  rule_evaluations: Array<{
    device: string
    matched_rule: string | null
    action: "allow" | "block"
  }>
  message: string
}

export interface SimulatorTopology {
  nodes: SimulatorNode[]
  links: Array<{ source: string; destination: string; latency_ms: number }>
  firewall_rules: Array<{
    id: string
    action: "allow" | "block"
    protocol: string | null
    destination_ports: number[]
  }>
}

export interface Health {
  status: string
  service: string
}

export interface AnomalyDataset {
  id: string
  name: string
  source: "synthetic_demo" | "uploaded"
  size_bytes: number
}

export interface AnomalyScoreResult {
  anomalous: boolean
  score: number
  decision_function: number
  algorithm: string
  training_samples: number
  threshold: number
  reasons: Array<{
    feature: string
    observed: number
    baseline_median: number
    robust_deviation: number
  }>
  disclaimer: string
}

export interface AnomalyScoreHistory {
  entries: Array<{
    id: number
    scored_at: string
    result: AnomalyScoreResult
  }>
  total: number
}

export interface RuntimeSettings {
  CYBERGUARD_PORT: string
  CYBERGUARD_HOST: string
  CYBERGUARD_EXECUTABLE: string
  CYBERGUARD_DATA_DIR: string
  CYBERGUARD_OLLAMA_URL: string
  CYBERGUARD_OLLAMA_MODEL: string
  CYBERGUARD_ANOMALY_MODEL: string
}

export interface RuntimeSettingsResponse {
  settings: RuntimeSettings
  secrets: { CYBERGUARD_THREATFOX_API_KEY: { configured: boolean } }
  restart_required: string[]
}

export interface ServiceCheck {
  service: string
  healthy: boolean
  message: string
  indicators_received?: number
  executable?: string
}

export const MAX_RAG_DOCUMENT_BYTES = 200_000

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...init,
  })
  const responseText = await response.text()
  let body: unknown
  try {
    body = JSON.parse(responseText)
  } catch {
    if (!response.ok) {
      const status = response.statusText
        ? `${response.status} ${response.statusText}`
        : String(response.status)
      throw new Error(
        `Request failed (${status}): the server returned a non-JSON response. Check backend and proxy logs.`,
      )
    }
    throw new Error(`Invalid JSON response (${response.status})`)
  }
  if (!response.ok) {
    const error = typeof body === "object" && body !== null && "error" in body
      ? body.error
      : undefined
    const message = typeof error === "string" && error
      ? error
      : `Request failed (${response.status})`
    throw new Error(message)
  }
  return body as T
}

export const api = {
  authSession: () => request<{ authenticated: boolean }>("/api/auth/session"),
  authLogin: (password: string) =>
    request<{ authenticated: boolean }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ password }),
    }),
  authLogout: () =>
    request<{ authenticated: boolean }>("/api/auth/logout", { method: "POST" }),
  health: () => request<Health>("/api/health"),
  settings: () => request<RuntimeSettingsResponse>("/api/settings"),
  updateSettings: (
    settings: Partial<RuntimeSettings> & { CYBERGUARD_THREATFOX_API_KEY?: string },
    clearThreatfoxApiKey = false,
  ) => request<RuntimeSettingsResponse>("/api/settings", {
    method: "PUT",
    body: JSON.stringify({
      settings,
      clear_threatfox_api_key: clearThreatfoxApiKey,
    }),
  }),
  checkService: (service: string) =>
    request<ServiceCheck>("/api/settings/check", {
      method: "POST",
      body: JSON.stringify({ service }),
    }),
  incidents: (status?: string) =>
    request<IncidentsResponse>("/api/incidents" + (status ? `?status=${encodeURIComponent(status)}` : "")),
  reports: () => request<ReportAnalytics>("/api/reports"),
  knowledge: (filters: {
    category?: KnowledgeCategory
    query?: string
    includeArchived?: boolean
    limit?: number
    offset?: number
  } = {}) => {
    const params = new URLSearchParams()
    if (filters.category) params.set("category", filters.category)
    if (filters.query) params.set("q", filters.query)
    if (filters.includeArchived) params.set("include_archived", "true")
    if (filters.limit !== undefined) params.set("limit", String(filters.limit))
    if (filters.offset !== undefined) params.set("offset", String(filters.offset))
    const query = params.toString()
    return request<{ entries: KnowledgeEntry[]; total: number }>(
      "/api/knowledge" + (query ? `?${query}` : "")
    )
  },
  knowledgeEvidence: (query?: string) =>
    request<{ records: KnowledgeEvidenceRecord[]; total: number }>(
      "/api/knowledge/evidence" + (query ? `?q=${encodeURIComponent(query)}` : "")
    ),
  createKnowledgeEntry: (entry: Pick<KnowledgeEntry, "category" | "title" | "content" | "tags">) =>
    request<{ entry: KnowledgeEntry }>("/api/knowledge", {
      method: "POST",
      body: JSON.stringify(entry),
    }),
  updateKnowledgeEntry: (id: string, changes: Partial<KnowledgeEntry>) =>
    request<{ entry: KnowledgeEntry }>(`/api/knowledge/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(changes),
    }),
  deleteKnowledgeEntry: (id: string) =>
    request<{ deleted: boolean }>(`/api/knowledge/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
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
  simulatorTopology: () => request<SimulatorTopology>("/api/simulator/topology"),
  routeSimulatorPacket: (packet: {
    source: string
    destination: string
    protocol: "TCP" | "UDP" | "ICMP"
    destination_port: number
  }) => request<{ event: SimulatorEvent }>("/api/simulator/route", {
    method: "POST",
    body: JSON.stringify(packet),
  }),
  simulatorEvents: (limit = 50, offset = 0) =>
    request<{ events: SimulatorEvent[]; total: number }>(
      `/api/simulator/events?limit=${limit}&offset=${offset}`
    ),
  liveStatus: () => request<LiveStatus>("/api/live/status"),
  liveInterfaces: () => request<{ available: boolean; interfaces: LiveInterface[] }>("/api/live/interfaces"),
  liveStart: (interfaceName: string) =>
    request<LiveStatus>("/api/live/start", { method: "POST", body: JSON.stringify({ interface: interfaceName }) }),
  liveStop: () => request<LiveStatus>("/api/live/stop", { method: "POST" }),
  indicators: (type?: string, query?: string) => {
    const params = new URLSearchParams()
    if (type) params.set("type", type)
    if (query?.trim()) params.set("q", query.trim())
    const search = params.size ? `?${params.toString()}` : ""
    return request<{ indicators: Indicator[] }>("/api/threat-intel" + search)
  },
  importIndicators: (indicators: unknown[]) =>
    request<{ inserted: number; updated: number }>("/api/threat-intel/import", {
      method: "POST",
      body: JSON.stringify({ indicators }),
    }),
  syncThreatFox: (days: number) =>
    request<Record<string, unknown>>("/api/threat-intel/sync", { method: "POST", body: JSON.stringify({ days }) }),
  scoreAnomaly: (features: Record<string, unknown>) =>
    request<{ result: AnomalyScoreResult }>("/api/anomaly/score", {
      method: "POST",
      body: JSON.stringify({ features }),
    }),
  anomalyScoreHistory: (limit = 20) =>
    request<AnomalyScoreHistory>(`/api/anomaly/history?limit=${limit}`),
  anomalyDatasets: () =>
    request<{ datasets: AnomalyDataset[] }>("/api/anomaly/datasets"),
  uploadAnomalyDataset: (file: File) =>
    request<{ id: string; name: string; rows: number; size_bytes: number }>("/api/anomaly/datasets", {
      method: "POST",
      headers: { "Content-Type": "text/csv", "X-Dataset-Name": encodeURIComponent(file.name) },
      body: file,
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
      anomalyEvaluate: (datasetId = "demo") =>
      request<{
        model: string
        dataset: AnomalyDataset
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
          confusion_matrix: {
            labels: string[]
            rows_actual_columns_predicted: number[][]
          }
        }
        inference_latency_ms: {
          mean_per_observation: number
          p95_per_observation: number
        }
      }>(`/api/anomaly/evaluate?dataset=${encodeURIComponent(datasetId)}`),
  anomalyThresholds: (datasetId = "demo") =>
    request<{
      model: string
      dataset: AnomalyDataset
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
    }>(`/api/anomaly/thresholds?dataset=${encodeURIComponent(datasetId)}`),
  graphAnalyze: () => request<Record<string, unknown>>("/api/graph/analyze"),
  graphIncident: (id: string) => request<Record<string, unknown>>(`/api/graph/incidents/${encodeURIComponent(id)}`),
  ragStatus: () => request<{ configured: boolean; chunks: number }>("/api/rag/status"),
  ragQuery: (question: string, limit?: number) =>
    request<{ query_id: string; status: "pending" }>("/api/rag/query", {
      method: "POST",
      body: JSON.stringify({ question, limit }),
    }),
  ragQueryStatus: (queryId: string) =>
    request<
      | { status: "pending" }
      | { status: "complete"; result: RagQueryResult }
    >(`/api/rag/query/${encodeURIComponent(queryId)}`),
  ragIngest: (identifiers?: string[]) =>
    request<{ documents_indexed: number; chunks_total: number }>("/api/rag/ingest", {
      method: "POST",
      body: JSON.stringify({ identifiers }),
    }),
  ragUploadDocument: async (file: File) =>
    request<{
      document: { id: string; name: string }
      documents_indexed: number
      chunks_total: number
    }>("/api/rag/documents", {
      method: "POST",
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "X-Document-Name": encodeURIComponent(file.name),
      },
      body: await file.arrayBuffer(),
    }),
  explainIncident: (incidentId: string) =>
    request<{ model: string; explanation: string }>("/api/analyst/explain", {
      method: "POST",
      body: JSON.stringify({ incident_id: incidentId }),
    }),
}
