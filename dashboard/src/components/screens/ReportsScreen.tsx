import { useEffect, useRef, useState } from "react"
import { Activity, AlertTriangle, FileText, RefreshCw } from "lucide-react"
import { api, type AnomalyDataset, type ReportAnalytics } from "@/lib/api/client"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"

type EvaluationReport = Awaited<ReturnType<typeof api.anomalyEvaluate>>

const DETECTION_LABELS: Record<string, string> = {
  port_scan: "Port scan",
  brute_force: "Brute-force",
  dos: "Denial of service",
  lateral_movement: "Lateral movement",
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value)
}

function isReportAnalytics(value: unknown): value is ReportAnalytics {
  if (!isRecord(value) || !isRecord(value.incident_summary) || !isRecord(value.detection_types)) {
    return false
  }
  const summary = value.incident_summary
  return ["total", "open", "critical", "high"].every((key) => isFiniteNumber(summary[key])) &&
    isRecord(summary.by_status) &&
    Object.values(summary.by_status).every(isFiniteNumber) &&
    Object.values(value.detection_types).every((item) =>
      isRecord(item) && isFiniteNumber(item.incidents) && isFiniteNumber(item.detections)
    )
}

function isDatasetList(value: unknown): value is { datasets: AnomalyDataset[] } {
  return isRecord(value) && Array.isArray(value.datasets) &&
    value.datasets.every((dataset) =>
      isRecord(dataset) &&
      typeof dataset.id === "string" &&
      typeof dataset.name === "string" &&
      (dataset.source === "synthetic_demo" || dataset.source === "uploaded") &&
      isFiniteNumber(dataset.size_bytes)
    )
}

function isEvaluationReport(value: unknown): value is EvaluationReport {
  if (!isRecord(value) || typeof value.model !== "string" || !isRecord(value.dataset) ||
    !isRecord(value.metrics) || !isRecord(value.split) ||
    !isRecord(value.metrics.confusion_matrix)) {
    return false
  }
  const metrics = value.metrics
  const matrix = value.metrics.confusion_matrix
  return typeof value.dataset.name === "string" &&
    ["precision_malicious", "recall_malicious", "f1_malicious"].every((key) =>
      isFiniteNumber(metrics[key])
    ) &&
    Array.isArray(matrix.labels) &&
    matrix.labels.every((label) => typeof label === "string") &&
    Array.isArray(matrix.rows_actual_columns_predicted) &&
    matrix.rows_actual_columns_predicted.every((row) =>
      Array.isArray(row) && row.every(isFiniteNumber)
    )
}

function displayLabel(value: string) {
  return DETECTION_LABELS[value] ?? value.replaceAll("_", " ")
}

export function ReportsScreen() {
  const [analytics, setAnalytics] = useState<ReportAnalytics | null>(null)
  const [analyticsError, setAnalyticsError] = useState<string | null>(null)
  const [analyticsLoading, setAnalyticsLoading] = useState(true)
  const [datasets, setDatasets] = useState<AnomalyDataset[]>([])
  const [datasetsLoading, setDatasetsLoading] = useState(true)
  const [datasetError, setDatasetError] = useState<string | null>(null)
  const [selectedDataset, setSelectedDataset] = useState("")
  const selectedDatasetRef = useRef("")
  const [evaluation, setEvaluation] = useState<EvaluationReport | null>(null)
  const [evaluationError, setEvaluationError] = useState<string | null>(null)
  const [evaluationLoading, setEvaluationLoading] = useState(true)
  const [refreshKey, setRefreshKey] = useState(0)

  useEffect(() => {
    let cancelled = false
    api.reports()
      .then((response) => {
        if (!isReportAnalytics(response)) throw new Error("Reports API returned an incompatible response.")
        if (!cancelled) setAnalytics(response)
      })
      .catch((error: unknown) => {
        if (!cancelled) setAnalyticsError(error instanceof Error ? error.message : "Unable to load incident analytics.")
      })
      .finally(() => {
        if (!cancelled) setAnalyticsLoading(false)
      })

    api.anomalyDatasets()
      .then((response) => {
        if (!isDatasetList(response)) throw new Error("Dataset API returned an incompatible response.")
        if (!cancelled) setDatasets(response.datasets)
        if (!cancelled) {
          const currentDataset = selectedDatasetRef.current
          const datasetId = response.datasets.some((dataset) => dataset.id === currentDataset)
            ? currentDataset
            : response.datasets.find((dataset) => dataset.source === "uploaded")?.id ??
              response.datasets[0]?.id ??
              ""
          selectedDatasetRef.current = datasetId
          setSelectedDataset(datasetId)
          setEvaluationLoading(Boolean(datasetId))
          if (!datasetId) {
            setEvaluation(null)
            setEvaluationError(null)
          }
        }
      })
      .catch((error: unknown) => {
        if (!cancelled) setDatasetError(error instanceof Error ? error.message : "Unable to load evaluation datasets.")
      })
      .finally(() => {
        if (!cancelled) setDatasetsLoading(false)
      })

    return () => {
      cancelled = true
    }
  }, [refreshKey])

  useEffect(() => {
    let cancelled = false
    if (!selectedDataset) return () => { cancelled = true }

    api.anomalyEvaluate(selectedDataset)
      .then((response) => {
        if (!isEvaluationReport(response)) throw new Error("Evaluation API returned an incompatible response.")
        if (!cancelled) setEvaluation(response)
      })
      .catch((error: unknown) => {
        if (!cancelled) setEvaluationError(error instanceof Error ? error.message : "Unable to load model evaluation.")
      })
      .finally(() => {
        if (!cancelled) setEvaluationLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [refreshKey, selectedDataset])

  const detectionRows = analytics
    ? Object.entries(analytics.detection_types).sort(([left], [right]) =>
      displayLabel(left).localeCompare(displayLabel(right))
    )
    : []
  const maxDetections = Math.max(1, ...detectionRows.map(([, counts]) => counts.detections))
  const summary = analytics?.incident_summary
  const confusion = evaluation?.metrics.confusion_matrix

  function refreshReports() {
    setAnalyticsLoading(true)
    setAnalyticsError(null)
    setDatasetsLoading(true)
    setDatasetError(null)
    setEvaluationLoading(Boolean(selectedDataset))
    setEvaluationError(null)
    setRefreshKey((key) => key + 1)
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold">Reports</h1>
          <p className="text-sm text-muted-foreground">
            Incident activity from SQLite and model evaluation from the selected labeled dataset. Refresh reloads
            incident analytics, anomaly datasets, and that evaluation.
          </p>
        </div>
        <Button
          variant="outline"
          onClick={refreshReports}
          disabled={analyticsLoading || evaluationLoading}
          aria-label="Refresh reports"
        >
          <RefreshCw className="h-4 w-4" />
          Refresh reports
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Incident summary</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {analyticsError ? (
            <p role="alert" className="rounded-md border p-3 text-sm text-destructive">{analyticsError}</p>
          ) : analyticsLoading && !summary ? (
            <p role="status" aria-busy="true" className="text-sm text-muted-foreground">Loading saved incident analytics…</p>
          ) : summary ? (
            <>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                {[
                  { label: "Total incidents", value: summary.total, icon: FileText },
                  { label: "Open incidents", value: summary.open, icon: Activity },
                  { label: "Critical severity", value: summary.critical, icon: AlertTriangle },
                  { label: "High severity", value: summary.high, icon: AlertTriangle },
                ].map(({ label, value, icon: Icon }) => (
                  <div key={label} className="rounded-md border p-4">
                    <div className="flex items-center justify-between text-sm text-muted-foreground">
                      {label}<Icon className="h-4 w-4" aria-hidden="true" />
                    </div>
                    <p className="mt-2 text-2xl font-semibold tabular-nums">{value.toLocaleString()}</p>
                  </div>
                ))}
              </div>
              <div>
                <h3 className="mb-2 text-sm font-medium">Incidents by status</h3>
                <dl className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
                  {Object.entries(summary.by_status).map(([status, count]) => (
                    <div key={status} className="flex justify-between gap-3 rounded-md bg-muted/50 px-3 py-2 text-sm">
                      <dt className="capitalize">{status.replaceAll("_", " ")}</dt>
                      <dd className="font-medium tabular-nums">{count.toLocaleString()}</dd>
                    </div>
                  ))}
                </dl>
              </div>
            </>
          ) : (
            <p role="status" className="text-sm text-muted-foreground">No incident summary is available.</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Detection types</CardTitle>
        </CardHeader>
        <CardContent>
          {analyticsError ? (
            <p className="text-sm text-muted-foreground">Detection counts are unavailable until incident analytics load.</p>
          ) : detectionRows.length ? (
            <ul className="space-y-4" aria-label="Persisted detection counts by type">
              {detectionRows.map(([type, counts]) => (
                <li key={type} className="space-y-1">
                  <div className="flex flex-wrap justify-between gap-x-4 text-sm">
                    <span className="font-medium">{displayLabel(type)}</span>
                    <span className="text-muted-foreground">
                      {counts.detections.toLocaleString()} detections · {counts.incidents.toLocaleString()} incidents
                    </span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-sm bg-muted" aria-hidden="true">
                    <div
                      className="h-full rounded-sm bg-primary"
                      style={{ width: `${(counts.detections / maxDetections) * 100}%` }}
                    />
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p role="status" className="text-sm text-muted-foreground">
              {analyticsLoading ? "Loading detection counts…" : "No detections have been stored yet."}
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>ML evaluation</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="max-w-md space-y-1">
            <label htmlFor="reports-dataset" className="text-sm font-medium">Labeled evaluation dataset</label>
            <select
              id="reports-dataset"
              value={selectedDataset}
              onChange={(event) => {
                selectedDatasetRef.current = event.target.value
                setEvaluation(null)
                setEvaluationLoading(true)
                setEvaluationError(null)
                setSelectedDataset(event.target.value)
              }}
              className="w-full rounded-md border bg-background px-3 py-2 text-sm"
            >
              <option value="" disabled>Select a labeled dataset</option>
              {datasets.map((dataset) => (
                <option key={dataset.id} value={dataset.id}>{dataset.name}</option>
              ))}
            </select>
            {datasetError && <p role="alert" className="text-sm text-destructive">{datasetError}</p>}
            {datasetsLoading && <p role="status" className="text-sm text-muted-foreground">Loading evaluation datasets…</p>}
          </div>

          {evaluationError ? (
            <p role="alert" className="rounded-md border p-3 text-sm text-destructive">
              Evaluation unavailable: {evaluationError}
            </p>
          ) : evaluationLoading ? (
            <p role="status" aria-busy="true" className="text-sm text-muted-foreground">Running model evaluation…</p>
          ) : !selectedDataset && datasetsLoading ? (
            <p role="status" aria-busy="true" className="text-sm text-muted-foreground">Loading evaluation datasets…</p>
          ) : evaluation && confusion ? (
            <>
              <div className="grid gap-3 sm:grid-cols-3">
                {[
                  ["Precision", evaluation.metrics.precision_malicious],
                  ["Recall", evaluation.metrics.recall_malicious],
                  ["F1 score", evaluation.metrics.f1_malicious],
                ].map(([label, value]) => (
                  <div key={label} className="rounded-md border p-3">
                    <p className="text-sm text-muted-foreground">{label}</p>
                    <p className="mt-1 text-xl font-semibold tabular-nums">
                      {(Number(value) * 100).toFixed(1)}%
                    </p>
                  </div>
                ))}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full max-w-xl text-sm">
                  <caption className="mb-2 text-left font-medium">Confusion matrix — actual rows, predicted columns</caption>
                  <thead>
                    <tr className="border-b text-left text-muted-foreground">
                      <th scope="col" className="py-2 pr-3">Actual</th>
                      {confusion.labels.map((label) => <th scope="col" key={label} className="px-3 py-2 capitalize">{label}</th>)}
                    </tr>
                  </thead>
                  <tbody>
                    {confusion.labels.map((label, rowIndex) => (
                      <tr key={label} className="border-b">
                        <th scope="row" className="py-2 pr-3 text-left font-medium capitalize">{label}</th>
                        {confusion.rows_actual_columns_predicted[rowIndex]?.map((count, columnIndex) => (
                          <td key={`${rowIndex}-${columnIndex}`} className="px-3 py-2 tabular-nums">
                            {count.toLocaleString()}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="text-xs text-muted-foreground">
                {evaluation.model} · {evaluation.dataset.name} · held-out group evaluation.
                Synthetic results are illustrative and do not establish production readiness.
              </p>
            </>
          ) : (
            <p role="status" className="text-sm text-muted-foreground">
              {selectedDataset
                ? "No evaluation result is available."
                : "No labeled dataset is available. Upload one to run model evaluation."}
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
