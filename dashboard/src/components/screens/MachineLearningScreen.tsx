import { useState } from "react"
import { Brain } from "lucide-react"
import { api } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"

export function MachineLearningScreen() {
  const [features, setFeatures] = useState(
    '{"packet_rate":12,"distinct_ports":2,"failed_attempts":0,"bytes_per_second":2048,"destination_fanout":1}'
  )
  const [result, setResult] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)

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
          <CardTitle>Telemetry anomaly scoring</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <Textarea value={features} onChange={(e) => setFeatures(e.target.value)} rows={5} />
          <Button onClick={score}>
            <Brain className="h-4 w-4" /> Score telemetry
          </Button>
          {result && (
            <pre className="overflow-x-auto rounded-md bg-muted p-3 text-xs">{result}</pre>
          )}
          <p className="text-xs text-muted-foreground">
            Configure <code>CYBERGUARD_ANOMALY_MODEL</code> to enable scoring. Both models provide explainable context,
            not calibrated probabilities or production verdicts.
          </p>
        </CardContent>
      </Card>
    </div>
  )
}
