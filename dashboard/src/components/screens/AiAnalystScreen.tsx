import { useEffect, useState } from "react"
import { Bot, BookOpen, Database } from "lucide-react"
import { api } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { Badge } from "@/components/ui/badge"

export function AiAnalystScreen() {
  const [incidentId, setIncidentId] = useState("")
  const [explanation, setExplanation] = useState<string | null>(null)
  const [model, setModel] = useState<string | null>(null)
  const [question, setQuestion] = useState("")
  const [answer, setAnswer] = useState<string | null>(null)
  const [citations, setCitations] = useState<string[]>([])
  const [evidenceSufficient, setEvidenceSufficient] = useState<boolean | null>(null)
  const [ragModel, setRagModel] = useState<string | null>(null)
  const [ragStatus, setRagStatus] = useState<{ configured: boolean; chunks: number } | null>(null)
  const [message, setMessage] = useState<string | null>(null)

  useEffect(() => {
    api.ragStatus().then(setRagStatus).catch(() => setRagStatus({ configured: false, chunks: 0 }))
  }, [])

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

  async function ask() {
    if (!question.trim()) {
      setMessage("Enter a question.")
      return
    }
    setMessage("Retrieving evidence and asking the local model…")
    try {
      const result = await api.ragQuery(question.trim())
      setAnswer(result.answer)
      setCitations(result.citations)
      setEvidenceSufficient(result.evidence_sufficient)
      setRagModel(result.model)
      setMessage(null)
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "RAG query failed")
      setAnswer(null)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">AI Analyst</h1>
        <p className="text-sm text-muted-foreground">
          Local RAG-powered security analyst. Answers use retrieved knowledge base evidence with citations. Read-only;
          it cannot change incident state or run commands.
        </p>
      </div>

      {message && <div className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0">
          <CardTitle className="flex items-center gap-2">
            <BookOpen className="h-4 w-4" /> Knowledge base query
          </CardTitle>
          <Badge variant={ragStatus?.configured ? "success" : "warning"}>
            {ragStatus?.configured ? `${ragStatus.chunks} chunks indexed` : "Not indexed"}
          </Badge>
        </CardHeader>
        <CardContent className="space-y-3">
          <Textarea
            placeholder="Ask about detection rules, configuration, or security procedures…"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            rows={3}
          />
          <Button onClick={ask}>
            <Database className="h-4 w-4" /> Ask the knowledge base
          </Button>
          {answer && (
            <div className="space-y-2">
              <pre className="whitespace-pre-wrap rounded-md bg-muted p-3 text-sm">{answer}</pre>
              {citations.length > 0 && (
                <div className="text-xs text-muted-foreground">
                  <strong>Sources:</strong>
                  <ul className="mt-1 list-disc pl-4">
                    {citations.map((citation, index) => (
                      <li key={index}>{citation}</li>
                    ))}
                  </ul>
                </div>
              )}
              {evidenceSufficient !== null && (
                <Badge variant={evidenceSufficient ? "success" : "warning"}>
                  {evidenceSufficient ? "Evidence sufficient" : "Evidence insufficient"}
                </Badge>
              )}
              {ragModel && <p className="text-xs text-muted-foreground">Model: {ragModel}</p>}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bot className="h-4 w-4" /> Explain an incident
          </CardTitle>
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
