import { useEffect, useState } from "react"
import { ShieldAlert, Activity, Server, AlertTriangle } from "lucide-react"
import { api, type IncidentsResponse, type LiveStatus } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"

export function OverviewScreen() {
  const [incidents, setIncidents] = useState<IncidentsResponse | null>(null)
  const [live, setLive] = useState<LiveStatus | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    async function load() {
      try {
        const [incidentData, liveData] = await Promise.all([api.incidents(), api.liveStatus()])
        if (!cancelled) {
          setIncidents(incidentData)
          setLive(liveData)
        }
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Unable to load overview")
      }
    }
    load()
    const timer = window.setInterval(load, 5000)
    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [])

  const summary = incidents?.summary

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Operations Overview</h1>
        <p className="text-sm text-muted-foreground">
          Local-first operational status from persisted incidents and current capture telemetry.
        </p>
      </div>

      {error && (
        <div className="rounded-md border border-destructive bg-destructive/10 p-3 text-sm text-destructive">
          {error} · Start with <code>python backend/server.py</code>
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Open incidents</CardTitle>
            <ShieldAlert className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{summary?.open ?? "—"}</div>
            <p className="text-xs text-muted-foreground">{summary?.total ?? 0} total</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Critical</CardTitle>
            <AlertTriangle className="h-4 w-4 text-destructive" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{summary?.critical ?? "—"}</div>
            <p className="text-xs text-muted-foreground">open critical incidents</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Live capture</CardTitle>
            <Activity className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{live?.packets_seen ?? 0}</div>
            <p className="text-xs text-muted-foreground">
              {live?.running ? "capture running" : live?.available ? "capture stopped" : "capture unavailable"}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">API status</CardTitle>
            <Server className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <Badge variant={error ? "destructive" : "success"}>{error ? "Offline" : "Online"}</Badge>
            <p className="mt-1 text-xs text-muted-foreground">loopback-only</p>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Recent incidents</CardTitle>
        </CardHeader>
        <CardContent>
          {!incidents || incidents.incidents.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No incidents recorded yet. Start live capture or run the C++ simulation to ingest detection events.
            </p>
          ) : (
            <div className="space-y-2">
              {incidents.incidents.slice(0, 5).map((incident) => (
                <div key={incident.id} className="flex items-center justify-between rounded-md border p-3">
                  <div>
                    <div className="font-medium">{incident.title}</div>
                    <div className="text-xs text-muted-foreground">
                      {incident.source_ip}
                      {incident.destination_ip ? ` → ${incident.destination_ip}` : ""} · risk {incident.risk_score}/100
                    </div>
                  </div>
                  <Badge variant={incident.severity === "critical" ? "destructive" : "secondary"}>
                    {incident.severity}
                  </Badge>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
