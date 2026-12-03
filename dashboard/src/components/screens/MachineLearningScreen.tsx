import { useEffect, useState } from "react"
import { Brain, Database, Gauge, ShieldAlert, Upload } from "lucide-react"
import { api } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"
import type { AnomalyDataset, AnomalyScoreHistory } from "@/lib/api/client"

interface AnomalyStatus {
  configured: boolean
  model_path: string | null
  algorithm: string
  feature_schema_version: number
  features: string[]
  dependencies_available: boolean
  loaded: boolean
  training_samples: number | null
}

interface EvaluationReport {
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
  }
  inference_latency_ms: {
    mean_per_observation: number
    p95_per_observation: number
  }
}

interface ThresholdReport {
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
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null
}

function hasFiniteNumbers(value: unknown, keys: string[]): boolean {
  return isRecord(value) && keys.every((key) =>
    typeof value[key] === "number" && Number.isFinite(value[key])
  )
}

function isAnomalyDataset(value: unknown): value is AnomalyDataset {
  return isRecord(value) &&
    typeof value.id === "string" &&
    typeof value.name === "string" &&
    (value.source === "synthetic_demo" || value.source === "uploaded") &&
    typeof value.size_bytes === "number" &&
    Number.isFinite(value.size_bytes)
}

function isAnomalyStatus(value: unknown): value is AnomalyStatus {
  return isRecord(value) &&
    typeof value.configured === "boolean" &&
    typeof value.algorithm === "string" &&
    typeof value.feature_schema_version === "number" &&
    Array.isArray(value.features) &&
    value.features.every((feature) => typeof feature === "string") &&
    typeof value.dependencies_available === "boolean"
}

function isDatasetList(value: unknown): value is { datasets: AnomalyDataset[] } {
  return isRecord(value) &&
    Array.isArray(value.datasets) &&
    value.datasets.every(isAnomalyDataset)
}

function isAnomalyScoreHistory(value: unknown): value is AnomalyScoreHistory {
  return isRecord(value) &&
    typeof value.total === "number" &&
    Number.isFinite(value.total) &&
    Array.isArray(value.entries) &&
    value.entries.every((entry) =>
      isRecord(entry) &&
      typeof entry.id === "number" &&
      Number.isFinite(entry.id) &&
      typeof entry.scored_at === "string" &&
      isRecord(entry.result) &&
      typeof entry.result.anomalous === "boolean" &&
      typeof entry.result.score === "number" &&
      Number.isFinite(entry.result.score) &&
      Array.isArray(entry.result.reasons) &&
      entry.result.reasons.every((reason) =>
        isRecord(reason) &&
        typeof reason.feature === "string" &&
        typeof reason.robust_deviation === "number" &&
        Number.isFinite(reason.robust_deviation)
      )
    )
}

function isEvaluationReport(value: unknown): value is EvaluationReport {
  return isRecord(value) &&
    typeof value.model === "string" &&
    isAnomalyDataset(value.dataset) &&
    isRecord(value.split) &&
    typeof value.split.method === "string" &&
    hasFiniteNumbers(value.split, ["seed", "train_groups", "test_groups", "group_overlap", "train_rows", "test_rows"]) &&
    hasFiniteNumbers(value.metrics, [
      "accuracy",
      "precision_malicious",
      "recall_malicious",
      "f1_malicious",
      "specificity_benign",
      "false_positive_rate",
      "false_negative_rate",
      "balanced_accuracy",
    ]) &&
    hasFiniteNumbers(value.inference_latency_ms, ["mean_per_observation", "p95_per_observation"])
}

function isThresholdReport(value: unknown): value is ThresholdReport {
  return isRecord(value) &&
    typeof value.model === "string" &&
    isAnomalyDataset(value.dataset) &&
    Array.isArray(value.thresholds) &&
    value.thresholds.every((entry) => hasFiniteNumbers(entry, [
      "threshold",
      "false_positive_rate",
      "false_negative_rate",
      "recall_malicious",
      "precision_malicious",
      "accuracy",
    ])) &&
    hasFiniteNumbers(value.split, ["train_groups", "test_groups", "group_overlap", "train_rows", "test_rows"])
}

const INCOMPATIBLE_ANOMALY_API = "The anomaly API returned an incompatible response. Restart the updated CyberGuard backend on this port."

export function MachineLearningScreen() {
  const [features, setFeatures] = useState(
    '{"packet_rate":12,"distinct_ports":2,"failed_attempts":0,"bytes_per_second":2048,"destination_fanout":1}'
  )
  const [result, setResult] = useState<string | null>(null)
  const [scoreHistory, setScoreHistory] = useState<AnomalyScoreHistory | null>(null)
  const [scoreHistoryError, setScoreHistoryError] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const [status, setStatus] = useState<AnomalyStatus | null>(null)
  const [statusError, setStatusError] = useState<string | null>(null)
  const [evaluation, setEvaluation] = useState<EvaluationReport | null>(null)
  const [evaluationError, setEvaluationError] = useState<string | null>(null)
  const [thresholds, setThresholds] = useState<ThresholdReport | null>(null)
  const [thresholdsError, setThresholdsError] = useState<string | null>(null)
  const [datasets, setDatasets] = useState<AnomalyDataset[]>([])
  const [selectedDataset, setSelectedDataset] = useState("demo")
  const [datasetError, setDatasetError] = useState<string | null>(null)
  const [datasetMessage, setDatasetMessage] = useState<string | null>(null)
  const [uploading, setUploading] = useState(false)

  useEffect(() => {
    let cancelled = false
    api.anomalyStatus()
      .then((value) => {
        if (!isAnomalyStatus(value)) throw new Error(INCOMPATIBLE_ANOMALY_API)
        if (!cancelled) setStatus(value)
      })
      .catch((err) => {
        if (!cancelled) setStatusError(err instanceof Error ? err.message : "Unable to load model status")
      })
    api.anomalyDatasets()
      .then((value) => {
        if (!isDatasetList(value)) throw new Error(INCOMPATIBLE_ANOMALY_API)
        if (!cancelled) setDatasets(value.datasets)
      })
      .catch((err) => {
        if (!cancelled) setDatasetError(err instanceof Error ? err.message : "Unable to load datasets")
      })
    api.anomalyScoreHistory()
      .then((value) => {
        if (!isAnomalyScoreHistory(value)) throw new Error(INCOMPATIBLE_ANOMALY_API)
        if (!cancelled) setScoreHistory(value)
      })
      .catch((err) => {
        if (!cancelled) setScoreHistoryError(err instanceof Error ? err.message : "Unable to load score history")
      })
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    api.anomalyEvaluate(selectedDataset)
      .then((value) => {
        if (!isEvaluationReport(value)) throw new Error(INCOMPATIBLE_ANOMALY_API)
        if (!cancelled) setEvaluation(value)
      })
      .catch((err) => {
        if (!cancelled) setEvaluationError(err instanceof Error ? err.message : "Unable to load evaluation metrics")
      })
    api.anomalyThresholds(selectedDataset)
      .then((value) => {
        if (!isThresholdReport(value)) throw new Error(INCOMPATIBLE_ANOMALY_API)
        if (!cancelled) setThresholds(value)
      })
      .catch((err) => {
        if (!cancelled) setThresholdsError(err instanceof Error ? err.message : "Unable to load threshold tuning")
      })
    return () => {
      cancelled = true
    }
  }, [selectedDataset])

  function selectDataset(datasetId: string) {
    setSelectedDataset(datasetId)
    setEvaluation(null)
    setThresholds(null)
    setEvaluationError(null)
    setThresholdsError(null)
  }

  async function uploadDataset(file: File | undefined) {
    if (!file) return
    setUploading(true)
    setDatasetError(null)
    setDatasetMessage(null)
    try {
      const uploaded = await api.uploadAnomalyDataset(file)
      if (!isRecord(uploaded) ||
        typeof uploaded.id !== "string" ||
        typeof uploaded.name !== "string" ||
        !hasFiniteNumbers(uploaded, ["rows", "size_bytes"])) {
        throw new Error(INCOMPATIBLE_ANOMALY_API)
      }
      const response = await api.anomalyDatasets()
      if (!isDatasetList(response)) throw new Error(INCOMPATIBLE_ANOMALY_API)
      setDatasets(response.datasets)
      selectDataset(uploaded.id)
      setDatasetMessage(`Added ${uploaded.name} (${uploaded.rows} rows).`)
    } catch (err) {
      setDatasetError(err instanceof Error ? err.message : "Unable to upload dataset")
    } finally {
      setUploading(false)
    }
  }

  async function score() {
    try {
      const payload = JSON.parse(features)
      const response = await api.scoreAnomaly(payload)
      setResult(JSON.stringify(response.result, null, 2))
      setMessage(response.result.anomalous ? "Unusual telemetry flagged for analyst review." : "No anomaly flagged by this model.")
      setScoreHistoryError(null)
      api.anomalyScoreHistory()
        .then((history) => {
          if (!isAnomalyScoreHistory(history)) throw new Error(INCOMPATIBLE_ANOMALY_API)
          setScoreHistory(history)
        })
        .catch((err) => setScoreHistoryError(err instanceof Error ? err.message : "Unable to refresh score history"))
    } catch (err) {
      setMessage(err instanceof SyntaxError ? "Enter valid JSON before scoring." : err instanceof Error ? err.message : "Scoring failed")
      setResult("No score available.")
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Machine Learning</h1>
        <p className="text-sm text-muted-foreground">
          Optional Isolation Forest anomaly scoring. An analyst aid, not an automatic incident verdict.
        </p>
      </div>

      {message && <div className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <Card>
        <CardHeader>
          <CardTitle>Evaluation dataset</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
            <div className="space-y-1">
              <label htmlFor="ml-dataset" className="text-sm font-medium">Dataset for evaluation and threshold tuning</label>
              <select
                id="ml-dataset"
                value={selectedDataset}
                onChange={(event) => selectDataset(event.target.value)}
                className="w-full rounded-md border bg-background px-3 py-2 text-sm"
              >
                {datasets.map((dataset) => (
                  <option key={dataset.id} value={dataset.id}>{dataset.name}</option>
                ))}
                {!datasets.some((dataset) => dataset.id === "demo") && (
                  <option value="demo">Synthetic demo dataset</option>
                )}
              </select>
            </div>
            <label className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-md border px-3 py-2 text-sm font-medium hover:bg-muted">
              <Upload className="h-4 w-4" />
              {uploading ? "Uploading…" : "Upload CSV"}
              <input
                type="file"
                accept=".csv,text/csv"
                className="sr-only"
                disabled={uploading}
                onChange={(event) => {
                  void uploadDataset(event.currentTarget.files?.[0])
                  event.currentTarget.value = ""
                }}
              />
            </label>
          </div>
          <p className="text-xs text-muted-foreground">
            CSVs must include the five numeric flow features, <code>label</code>, and <code>capture_id</code>.
            Files are validated and stored locally (5 MB max); evaluation requires enough independent capture groups.
          </p>
          {datasetMessage && <p role="status" className="text-sm text-emerald-700">{datasetMessage}</p>}
          {datasetError && <p role="alert" className="text-sm text-destructive">{datasetError}</p>}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Model status</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {statusError ? (
            <div className="rounded-md border bg-muted p-3 text-sm text-muted-foreground">{statusError}</div>
          ) : status ? (
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="flex items-center gap-2 text-sm">
                <Gauge className="h-4 w-4 text-muted-foreground" />
                <span className="text-muted-foreground">Algorithm</span>
                <span className="font-medium">{status.algorithm}</span>
              </div>
              <div className="flex items-center gap-2 text-sm">
                <Database className="h-4 w-4 text-muted-foreground" />
                <span className="text-muted-foreground">Feature schema</span>
                <span className="font-medium">v{status.feature_schema_version}</span>
              </div>
              <div className="flex items-center gap-2 text-sm">
                <ShieldAlert className="h-4 w-4 text-muted-foreground" />
                <span className="text-muted-foreground">Model</span>
                <span className={status.configured ? "font-medium text-emerald-600" : "font-medium text-amber-600"}>
                  {status.configured ? "Configured" : "Not configured"}
                </span>
              </div>
              <div className="flex items-center gap-2 text-sm">
                <Brain className="h-4 w-4 text-muted-foreground" />
                <span className="text-muted-foreground">Dependencies</span>
                <span className={status.dependencies_available ? "font-medium text-emerald-600" : "font-medium text-amber-600"}>
                  {status.dependencies_available ? "Available" : "Missing"}
                </span>
              </div>
            </div>
          ) : (
            <div className="text-sm text-muted-foreground">Loading model status…</div>
          )}
          {status && status.features.length > 0 && (
            <div className="text-xs text-muted-foreground">
              Features: <code>{status.features.join(", ")}</code>
            </div>
          )}
          {status && status.configured && status.training_samples != null && (
            <div className="text-xs text-muted-foreground">
              Trained on {status.training_samples} observations.
            </div>
          )}
          {status && !status.configured && (
            <p className="text-xs text-muted-foreground">
              Set <code>CYBERGUARD_ANOMALY_MODEL</code> to a trusted local Isolation Forest artifact to enable scoring.
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Evaluation metrics</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {evaluationError ? (
            <div className="rounded-md border bg-muted p-3 text-sm text-muted-foreground">{evaluationError}</div>
          ) : evaluation ? (
            <>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Accuracy</div>
                  <div className="text-lg font-semibold">{(evaluation.metrics.accuracy * 100).toFixed(1)}%</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Precision (malicious)</div>
                  <div className="text-lg font-semibold">{(evaluation.metrics.precision_malicious * 100).toFixed(1)}%</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Recall (malicious)</div>
                  <div className="text-lg font-semibold">{(evaluation.metrics.recall_malicious * 100).toFixed(1)}%</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">F1 (malicious)</div>
                  <div className="text-lg font-semibold">{(evaluation.metrics.f1_malicious * 100).toFixed(1)}%</div>
                </div>
              </div>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">False positive rate</div>
                  <div className="text-lg font-semibold">{(evaluation.metrics.false_positive_rate * 100).toFixed(1)}%</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">False negative rate</div>
                  <div className="text-lg font-semibold">{(evaluation.metrics.false_negative_rate * 100).toFixed(1)}%</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Mean latency</div>
                  <div className="text-lg font-semibold">{evaluation.inference_latency_ms.mean_per_observation.toFixed(1)}ms</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">p95 latency</div>
                  <div className="text-lg font-semibold">{evaluation.inference_latency_ms.p95_per_observation.toFixed(1)}ms</div>
                </div>
              </div>
              <div className="text-xs text-muted-foreground">
                Split: {evaluation.split.train_groups} train groups / {evaluation.split.test_groups} test groups ·{" "}
                {evaluation.split.train_rows} train rows / {evaluation.split.test_rows} test rows ·{" "}
                group overlap {evaluation.split.group_overlap}
              </div>
              <p className="text-xs text-muted-foreground">
                Dataset: <strong>{evaluation.dataset.name}</strong>. Results use a leakage-aware group holdout.
                Synthetic demo data is illustrative only; any uploaded dataset must be representative and properly licensed.
                Metrics do not establish production readiness.
              </p>
            </>
          ) : (
            <div className="text-sm text-muted-foreground">Loading evaluation metrics…</div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Threshold tuning</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {thresholdsError ? (
            <div className="rounded-md border bg-muted p-3 text-sm text-muted-foreground">{thresholdsError}</div>
          ) : thresholds ? (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b text-left text-xs text-muted-foreground">
                      <th className="py-2 pr-3">Threshold</th>
                      <th className="py-2 pr-3">False positive</th>
                      <th className="py-2 pr-3">False negative</th>
                      <th className="py-2 pr-3">Recall</th>
                      <th className="py-2 pr-3">Precision</th>
                      <th className="py-2">Accuracy</th>
                    </tr>
                  </thead>
                  <tbody>
                    {thresholds.thresholds.map((entry) => (
                      <tr key={entry.threshold} className="border-b">
                        <td className="py-2 pr-3 font-medium">{entry.threshold.toFixed(1)}</td>
                        <td className="py-2 pr-3">{(entry.false_positive_rate * 100).toFixed(0)}%</td>
                        <td className="py-2 pr-3">{(entry.false_negative_rate * 100).toFixed(0)}%</td>
                        <td className="py-2 pr-3">{(entry.recall_malicious * 100).toFixed(0)}%</td>
                        <td className="py-2 pr-3">{(entry.precision_malicious * 100).toFixed(0)}%</td>
                        <td className="py-2">{(entry.accuracy * 100).toFixed(0)}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="text-xs text-muted-foreground">
                A higher threshold flags more observations as anomalous (higher recall, higher false-positive rate).
                Choose a threshold on a separate validation set, then evaluate once on untouched test data.
              </p>
            </>
          ) : (
            <div className="text-sm text-muted-foreground">Loading threshold tuning…</div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Telemetry anomaly scoring</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <Textarea value={features} onChange={(e) => setFeatures(e.target.value)} rows={5} />
          <Button onClick={score} disabled={status ? !status.configured : false}>
            <Brain className="h-4 w-4" /> Score telemetry
          </Button>
          {result && (
            <pre className="overflow-x-auto rounded-md bg-muted p-3 text-xs">{result}</pre>
          )}
          <p className="text-xs text-muted-foreground">
            Isolation Forest provides feature-deviation context, not calibrated probabilities or production verdicts.
          </p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Recent scoring history</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {scoreHistoryError ? (
            <div role="alert" className="rounded-md border bg-muted p-3 text-sm text-muted-foreground">{scoreHistoryError}</div>
          ) : scoreHistory && scoreHistory.entries.length > 0 ? (
            <div className="space-y-3">
              <p className="text-xs text-muted-foreground">
                Showing {scoreHistory.entries.length} of {scoreHistory.total} saved scores.
              </p>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b text-left text-xs text-muted-foreground">
                      <th className="py-2 pr-3">Scored at</th>
                      <th className="py-2 pr-3">Score</th>
                      <th className="py-2 pr-3">Result</th>
                      <th className="py-2">Feature context</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scoreHistory.entries.map((entry) => (
                      <tr key={entry.id} className="border-b align-top">
                        <td className="py-2 pr-3 whitespace-nowrap">{new Date(entry.scored_at).toLocaleString()}</td>
                        <td className="py-2 pr-3 font-medium">{entry.result.score.toFixed(1)}</td>
                        <td className={`py-2 pr-3 font-medium ${entry.result.anomalous ? "text-amber-600" : "text-emerald-600"}`}>
                          {entry.result.anomalous ? "Anomaly flagged" : "No anomaly"}
                        </td>
                        <td className="py-2">
                          {entry.result.reasons.length > 0
                            ? entry.result.reasons.map((reason) => `${reason.feature} (${reason.robust_deviation}× baseline)`).join(", ")
                            : "No notable feature deviations"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : scoreHistory ? (
            <p className="text-sm text-muted-foreground">No saved scoring results yet.</p>
          ) : (
            <p className="text-sm text-muted-foreground">Loading score history…</p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
