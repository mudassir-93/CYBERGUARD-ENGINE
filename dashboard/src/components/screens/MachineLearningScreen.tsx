import { useEffect, useState } from "react"
import { Brain, Database, Gauge, ShieldAlert } from "lucide-react"
import { api } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"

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

export function MachineLearningScreen() {
  const [features, setFeatures] = useState(
    '{"packet_rate":12,"distinct_ports":2,"failed_attempts":0,"bytes_per_second":2048,"destination_fanout":1}'
  )
  const [result, setResult] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const [status, setStatus] = useState<AnomalyStatus | null>(null)
  const [statusError, setStatusError] = useState<string | null>(null)
  const [evaluation, setEvaluation] = useState<EvaluationReport | null>(null)
  const [evaluationError, setEvaluationError] = useState<string | null>(null)
  const [thresholds, setThresholds] = useState<ThresholdReport | null>(null)
  const [thresholdsError, setThresholdsError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    api.anomalyStatus()
      .then((value) => {
        if (!cancelled) setStatus(value)
      })
      .catch((err) => {
        if (!cancelled) setStatusError(err instanceof Error ? err.message : "Unable to load model status")
      })
    api.anomalyEvaluate()
      .then((value) => {
        if (!cancelled) setEvaluation(value)
      })
      .catch((err) => {
        if (!cancelled) setEvaluationError(err instanceof Error ? err.message : "Unable to load evaluation metrics")
      })
    api.anomalyThresholds()
      .then((value) => {
        if (!cancelled) setThresholds(value)
      })
      .catch((err) => {
        if (!cancelled) setThresholdsError(err instanceof Error ? err.message : "Unable to load threshold tuning")
      })
    return () => {
      cancelled = true
    }
  }, [])

  async function score() {
    try {
      const payload = JSON.parse(features)
      const response = await api.scoreAnomaly(payload)
      setResult(JSON.stringify(response.result, null, 2))
      setMessage(response.result.anomalous ? "Unusual telemetry flagged for analyst review." : "No anomaly flagged by this model.")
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
                Evaluation uses a leakage-aware group holdout on the synthetic demo dataset. It is demonstration data only
                and does not establish production readiness.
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
                A lower threshold flags more observations as anomalous (higher recall, higher false-positive rate).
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
            Both models provide explainable context, not calibrated probabilities or production verdicts.
          </p>
        </CardContent>
      </Card>
    </div>
  )
}
