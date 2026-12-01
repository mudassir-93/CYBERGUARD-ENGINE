import { useEffect, useState } from "react"
import { HeartPulse } from "lucide-react"
import { api, type LiveStatus } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"

export function SystemHealthScreen() {
  const [live, setLive] = useState<LiveStatus | null>(null)
  const [apiOk, setApiOk] = useState<boolean | null>(null)

  useEffect(() => {
    let cancelled = false
    async function load() {
      try {
        const [health, liveData] = await Promise.all([api.health(), api.liveStatus()])
        if (!cancelled) {
          setApiOk(health.status === "ok")
          setLive(liveData)
        }
      } catch {
        if (!cancelled) setApiOk(false)
      }
    }
    load()
    const timer = window.setInterval(load, 5000)
    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [])

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">System Health</h1>
        <p className="text-sm text-muted-foreground">Local service status and optional dependency readiness.</p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <Card>
          <CardHeader className="flex flex-row items-center gap-3 space-y-0">
            <div className="flex h-9 w-9 items-center justify-center rounded-md bg-muted">
              <HeartPulse className="h-4 w-4" />
            </div>
            <CardTitle className="text-base">API server</CardTitle>
          </CardHeader>
          <CardContent>
            <Badge variant={apiOk === false ? "destructive" : "success"}>
              {apiOk === null ? "Checking…" : apiOk ? "Online" : "Offline"}
            </Badge>
            <p className="mt-2 text-xs text-muted-foreground">Loopback-only · 127.0.0.1</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center gap-3 space-y-0">
            <div className="flex h-9 w-9 items-center justify-center rounded-md bg-muted">
              <HeartPulse className="h-4 w-4" />
            </div>
            <CardTitle className="text-base">Live capture</CardTitle>
          </CardHeader>
          <CardContent>
            <Badge variant={live?.available ? "success" : "warning"}>
              {live?.available ? "Available" : "Unavailable"}
            </Badge>
            <p className="mt-2 text-xs text-muted-foreground">
              {live?.running ? `Running on ${live.interface}` : "Not running"} · {live?.packets_seen ?? 0} packets
            </p>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
