import { useState } from "react"
import { Bot } from "lucide-react"
import { api } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"

export function AiAnalystScreen() {
  const [incidentId, setIncidentId] = useState("")
  const [explanation, setExplanation] = useState<string | null>(null)
  const [model, setModel] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)

  async function explain() {
    if (!incidentId.trim()) {
      setMessage("Enter an incident ID.")
      return
    }
    setMessage("Asking the local Ollama analyst…")
    try {
      const result = await api.explainIncident(incidentId.trim())
      setExplanation(result.explanation)
      setModel(result.model)
      setMessage(null)
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Local AI analyst unavailable")
      setExplanation(null)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">AI Analyst</h1>
        <p className="text-sm text-muted-foreground">
          Read-only incident explanations through a local Ollama model. Advisory only; it cannot change incident state
          or run commands.
        </p>
      </div>

      {message && <div className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <Card>
        <CardHeader>
          <CardTitle>Explain an incident</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex gap-2">
            <Input
              placeholder="Incident ID (e.g. CG-XXXXXXXXXXXX)"
              value={incidentId}
              onChange={(e) => setIncidentId(e.target.value)}
            />
            <Button onClick={explain}>
              <Bot className="h-4 w-4" /> Explain
            </Button>
          </div>
          {model && <p className="text-xs text-muted-foreground">Model: {model}</p>}
          {explanation && (
            <pre className="whitespace-pre-wrap rounded-md bg-muted p-3 text-sm">{explanation}</pre>
          )}
          <p className="text-xs text-muted-foreground">
            Requires Ollama running locally with the configured model pulled (default llama3.2:3b).
          </p>
        </CardContent>
      </Card>
    </div>
  )
}
