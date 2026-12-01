import { useCallback, useEffect, useState } from "react"
import { RefreshCw, Play, Plus } from "lucide-react"
import { api, type Incident, type IncidentsResponse } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"

const DEMO_SAMPLES = [
  { type: "port_scan", source_ip: "10.0.0.20", destination_ip: "10.0.0.10", destination_port: 443, protocol: "TCP", summary: "PC-01 contacted many service ports on the server", evidence: { distinct_ports: 12, threshold: 10, window_seconds: 60, source: "local-demo" } },
  { type: "brute_force", source_ip: "10.0.0.21", destination_ip: "10.0.0.10", destination_port: 22, protocol: "TCP", summary: "Repeated failed connection attempts to SSH service", evidence: { failed_attempts: 8, threshold: 5, window_seconds: 60, source: "local-demo" } },
  { type: "dos", source_ip: "10.0.0.22", destination_ip: "10.0.0.10", destination_port: 80, protocol: "TCP", summary: "High-volume packet burst against the web server", evidence: { packet_count: 180, threshold: 100, window_seconds: 10, source: "local-demo" } },
  { type: "lateral_movement", source_ip: "10.0.0.23", destination_ip: "10.0.0.24", destination_port: 445, protocol: "TCP", summary: "Internal workstation contacted multiple private hosts", evidence: { distinct_internal_destinations: 5, threshold: 3, window_seconds: 60, source: "local-demo" } },
]

export function IncidentsScreen() {
  const [data, setData] = useState<IncidentsResponse | null>(null)
  const [statusFilter, setStatusFilter] = useState("")
  const [message, setMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [noteText, setNoteText] = useState<Record<string, string>>({})

  const load = useCallback(async () => {
    try {
      setData(await api.incidents(statusFilter || undefined))
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load incidents")
    }
  }, [statusFilter])

  useEffect(() => {
    load()
  }, [load])

  async function runSimulation() {
    setMessage("Running native C++ simulator and importing detections…")
    try {
      const result = await api.simulate()
      setMessage(
        `${result.detections_received} native detections imported · ${result.incidents_created} new incidents · ${result.detections_correlated} correlated.`
      )
      await load()
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Native simulation failed")
    }
  }

  async function generateDemo() {
    setMessage("Generating local demo detections…")
    try {
      for (const sample of DEMO_SAMPLES) {
        await api.ingestDetection(sample)
      }
      setMessage("Four local demo detections submitted. These are simulated examples, not live network findings.")
      await load()
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Demo generation failed")
    }
  }

  async function updateStatus(incident: Incident, status: string) {
    try {
      await api.updateStatus(incident.id, status)
      setMessage(`Incident ${incident.id} updated.`)
      await load()
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Status update failed")
    }
  }

  async function addNote(incident: Incident) {
    const note = noteText[incident.id]
    if (!note?.trim()) return
    try {
      await api.addNote(incident.id, note.trim())
      setNoteText((prev) => ({ ...prev, [incident.id]: "" }))
      setMessage(`Investigation note saved for ${incident.id}.`)
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to save note")
    }
  }

  const summary = data?.summary

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">Incident Management</h1>
          <p className="text-sm text-muted-foreground">
            {summary ? `${summary.open} open · ${summary.critical} critical · ${summary.total} total` : "Loading…"}
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={load}>
            <RefreshCw className="h-4 w-4" /> Refresh
          </Button>
          <Button variant="outline" onClick={runSimulation}>
            <Play className="h-4 w-4" /> Run C++ simulation
          </Button>
          <Button onClick={generateDemo}>
            <Plus className="h-4 w-4" /> Generate demo incidents
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-destructive bg-destructive/10 p-3 text-sm text-destructive">{error}</div>
      )}
      {message && <div className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <div className="flex items-center gap-2">
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger className="w-48">
            <SelectValue placeholder="All statuses" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="">All statuses</SelectItem>
            <SelectItem value="new">New</SelectItem>
            <SelectItem value="acknowledged">Acknowledged</SelectItem>
            <SelectItem value="investigating">Investigating</SelectItem>
            <SelectItem value="resolved">Resolved</SelectItem>
            <SelectItem value="false_positive">False positive</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {!data || data.incidents.length === 0 ? (
        <Card>
          <CardContent className="p-6 text-sm text-muted-foreground">
            No incidents match this view. Generate local demo detections to explore the workflow.
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-3">
          {data.incidents.map((incident) => (
            <Card key={incident.id}>
              <CardHeader className="flex flex-row items-start justify-between space-y-0">
                <div>
                  <CardTitle className="text-base">{incident.title}</CardTitle>
                  <p className="mt-1 text-sm text-muted-foreground">{incident.summary}</p>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {incident.source_ip}
                    {incident.destination_ip ? ` → ${incident.destination_ip}` : ""}
                    {incident.destination_port ? ` · port ${incident.destination_port}` : ""} · risk{" "}
                    {incident.risk_score}/100 · {incident.occurrence_count} signal(s)
                  </p>
                </div>
                <Badge variant={incident.severity === "critical" ? "destructive" : "secondary"}>
                  {incident.severity}
                </Badge>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex items-center gap-2">
                  <Select value={incident.status} onValueChange={(value) => updateStatus(incident, value)}>
                    <SelectTrigger className="w-44">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="new">New</SelectItem>
                      <SelectItem value="acknowledged">Acknowledged</SelectItem>
                      <SelectItem value="investigating">Investigating</SelectItem>
                      <SelectItem value="resolved">Resolved</SelectItem>
                      <SelectItem value="false_positive">False positive</SelectItem>
                    </SelectContent>
                  </Select>
                  <span className="text-xs text-muted-foreground">{incident.id}</span>
                </div>
                <div className="flex gap-2">
                  <Input
                    placeholder="Add an investigation note…"
                    value={noteText[incident.id] ?? ""}
                    onChange={(e) => setNoteText((prev) => ({ ...prev, [incident.id]: e.target.value }))}
                  />
                  <Button variant="outline" onClick={() => addNote(incident)}>
                    Add note
                  </Button>
                </div>
                <details className="text-sm">
                  <summary className="cursor-pointer text-muted-foreground">View evidence</summary>
                  <pre className="mt-2 overflow-x-auto rounded-md bg-muted p-3 text-xs">
                    {JSON.stringify(incident.evidence, null, 2)}
                  </pre>
                </details>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  )
}
