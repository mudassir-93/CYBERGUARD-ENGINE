import { useCallback, useEffect, useState } from "react"
import { RefreshCw, Play } from "lucide-react"
import { api, type Incident, type IncidentsResponse } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"

export function IncidentsScreen() {
  const [data, setData] = useState<IncidentsResponse | null>(null)
  const [statusFilter, setStatusFilter] = useState("")
  const [message, setMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [noteText, setNoteText] = useState<Record<string, string>>({})
  const [expandedIncidentId, setExpandedIncidentId] = useState<string | null>(null)
  const [incidentDetails, setIncidentDetails] = useState<Record<string, Incident>>({})
  const [loadingIncidentId, setLoadingIncidentId] = useState<string | null>(null)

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
      setMessage(err instanceof Error ? err.message : "Unable to save the investigation note")
      return
    }

    await load()
    if (expandedIncidentId === incident.id) {
      try {
        const result = await api.incident(incident.id)
        setIncidentDetails((previous) => ({ ...previous, [incident.id]: result.incident }))
      } catch (err) {
        setMessage(
          `Note saved, but incident details could not be refreshed: ${
            err instanceof Error ? err.message : "unknown error"
          }`
        )
      }
    }
  }

  async function toggleIncidentDetails(incidentId: string) {
    if (expandedIncidentId === incidentId) {
      setExpandedIncidentId(null)
      return
    }
    setExpandedIncidentId(incidentId)
    setLoadingIncidentId(incidentId)
    try {
      const result = await api.incident(incidentId)
      setIncidentDetails((previous) => ({ ...previous, [incidentId]: result.incident }))
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to load incident evidence")
    } finally {
      setLoadingIncidentId(null)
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
          <p className="text-xs text-muted-foreground">
            Refresh reloads the incident list for the selected status filter.
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={load}>
            <RefreshCw className="h-4 w-4" /> Refresh incidents
          </Button>
          <Button variant="outline" onClick={runSimulation}>
            <Play className="h-4 w-4" /> Run C++ simulation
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
            {!data
              ? "Loading incidents…"
              : statusFilter
                ? "No incidents match this status filter."
                : "No incidents recorded yet. Start live capture or run the C++ simulation to ingest real detection events."}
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
                <Button
                  variant="outline"
                  onClick={() => void toggleIncidentDetails(incident.id)}
                  aria-expanded={expandedIncidentId === incident.id}
                >
                  {expandedIncidentId === incident.id ? "Hide investigation details" : "Inspect evidence & history"}
                </Button>
                {expandedIncidentId === incident.id && (
                  <div className="space-y-4 rounded-md border p-4 text-sm">
                    {loadingIncidentId === incident.id ? (
                      <p role="status">Loading incident evidence…</p>
                    ) : incidentDetails[incident.id] ? (
                      <>
                        <section>
                          <h3 className="mb-2 font-medium">Evidence</h3>
                          <pre className="overflow-x-auto rounded-md bg-muted p-3 text-xs">
                            {JSON.stringify(incidentDetails[incident.id].evidence, null, 2)}
                          </pre>
                        </section>
                        <section>
                          <h3 className="mb-2 font-medium">Event history</h3>
                          {incidentDetails[incident.id].timeline?.length ? (
                            <ol className="space-y-2">
                              {incidentDetails[incident.id].timeline?.map((event, index) => (
                                <li key={`${String(event.created_at ?? "event")}-${index}`} className="rounded-md border p-2">
                                  <p>{typeof event.message === "string" ? event.message : "Incident event"}</p>
                                  {typeof event.created_at === "string" && (
                                    <p className="text-xs text-muted-foreground">{event.created_at}</p>
                                  )}
                                </li>
                              ))}
                            </ol>
                          ) : (
                            <p className="text-muted-foreground">No status or detection events recorded.</p>
                          )}
                        </section>
                        <section>
                          <h3 className="mb-2 font-medium">Investigation notes</h3>
                          {incidentDetails[incident.id].analyst_notes?.length ? (
                            <ol className="space-y-2">
                              {incidentDetails[incident.id].analyst_notes?.map((note, index) => (
                                <li key={String(note.id ?? index)} className="rounded-md border p-2">
                                  <p className="whitespace-pre-wrap">{typeof note.note === "string" ? note.note : ""}</p>
                                  <p className="mt-1 text-xs text-muted-foreground">
                                    {typeof note.author === "string" ? note.author : "Analyst"}
                                    {typeof note.created_at === "string" ? ` · ${note.created_at}` : ""}
                                  </p>
                                </li>
                              ))}
                            </ol>
                          ) : (
                            <p className="text-muted-foreground">No investigation notes recorded.</p>
                          )}
                        </section>
                      </>
                    ) : (
                      <p role="status" className="text-muted-foreground">
                        Incident details are unavailable. Try closing and reopening this section.
                      </p>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  )
}
