import { BookOpen } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"

const TOPICS = [
  { title: "Detection rules", description: "Starter heuristics for port scan, brute-force, DoS, and lateral movement. Not proof of compromise." },
  { title: "Configuration guides", description: "Local setup for the simulator, live capture, ML tools, and the Ollama analyst." },
  { title: "Security procedures", description: "Safe local investigation workflows. No automatic blocking or response." },
  { title: "Threat intelligence", description: "IOC catalog with explicit imports and manual ThreatFox sync." },
  { title: "Incident evidence", description: "Approved incident evidence and append-only analyst notes." },
]

export function KnowledgeBaseScreen() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Knowledge Base</h1>
        <p className="text-sm text-muted-foreground">
          Local documentation and procedures. A RAG-powered AI knowledge engine is planned for a later phase.
        </p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        {TOPICS.map((topic) => (
          <Card key={topic.title}>
            <CardHeader className="flex flex-row items-center gap-3 space-y-0">
              <div className="flex h-9 w-9 items-center justify-center rounded-md bg-muted">
                <BookOpen className="h-4 w-4" />
              </div>
              <CardTitle className="text-base">{topic.title}</CardTitle>
            </CardHeader>
            <CardContent>
              <p className="text-sm text-muted-foreground">{topic.description}</p>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  )
}
