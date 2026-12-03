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

export function MachineLearningScreen() {
  const [features, setFeatures] = useState(
    '{"packet_rate":12,"distinct_ports":2,"failed_attempts":0,"bytes_per_second":2048,"destination_fanout":1}'
  )
  const [result, setResult] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const [status, setStatus] = useState<AnomalyStatus | null>(null)
  const [statusError, setStatusError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    api.anomalyStatus()
      .then((value) => {
        if (!cancelled) setStatus(value)
      })
      .catch((err) => {
        if (!cancelled) setStatusError(err instanceof Error ? err.message : "Unable to load model status")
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
