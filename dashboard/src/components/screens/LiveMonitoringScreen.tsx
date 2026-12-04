import { useCallback, useEffect, useState } from "react"
import { Play, Square, RefreshCw } from "lucide-react"
import { api, type LiveInterface, type LiveStatus } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { LiveTrafficChart } from "./LiveTrafficChart"

export function LiveMonitoringScreen() {
  const [status, setStatus] = useState<LiveStatus | null>(null)
  const [interfaces, setInterfaces] = useState<LiveInterface[]>([])
  const [selected, setSelected] = useState("")
  const [message, setMessage] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const [statusData, interfaceData] = await Promise.all([api.liveStatus(), api.liveInterfaces()])
      setStatus(statusData)
      setInterfaces(interfaceData.interfaces)
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to read capture status")
    }
  }, [])

  useEffect(() => {
    load()
    const timer = window.setInterval(load, 3000)
    return () => window.clearInterval(timer)
  }, [load])

  async function start() {
    if (!selected) return
    try {
      await api.liveStart(selected)
      setMessage(`Capture started on ${selected}.`)
      await load()
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to start capture")
    }
  }

  async function stop() {
    try {
      await api.liveStop()
      setMessage("Live packet capture stopped.")
      await load()
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to stop capture")
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Live Network Monitoring</h1>
        <p className="text-sm text-muted-foreground">
          Optional passive packet metadata capture. Requires Scapy plus a supported capture driver.
        </p>
      </div>

      {message && <div className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <Card>
        <CardHeader>
          <CardTitle>Capture controls</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <Select value={selected} onValueChange={setSelected} disabled={!status?.available || interfaces.length === 0}>
              <SelectTrigger className="w-full sm:w-72">
                <SelectValue
                  placeholder={
                    !status?.available
                      ? "Capture unavailable"
                      : interfaces.length === 0
                        ? "No capture interface"
                        : "Select interface"
                  }
                />
              </SelectTrigger>
              <SelectContent>
                {interfaces.map((item) => (
                  <SelectItem key={item.name} value={item.name}>
                    {item.description} · {item.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button onClick={start} disabled={!selected || status?.running}>
              <Play className="h-4 w-4" /> Start capture
            </Button>
            <Button variant="outline" onClick={stop} disabled={!status?.running}>
              <Square className="h-4 w-4" /> Stop capture
            </Button>
            <Button variant="ghost" onClick={load}>
              <RefreshCw className="h-4 w-4" /> Refresh
            </Button>
          </div>
          <p className="text-xs text-muted-foreground">
            {status?.available
              ? status.running
                ? `Capture running on ${status.interface}`
                : interfaces.length === 0
                  ? "No capture interfaces are available. Check Scapy, Npcap/libpcap, and capture permissions."
                  : "Capture stopped"
              : "Capture unavailable. Install optional capture support and check Npcap/libpcap."}
          </p>
        </CardContent>
      </Card>

      <div className="grid gap-4 sm:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">Packets observed</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{status?.packets_seen ?? 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">Detections stored</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{status?.detections_created ?? 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">Capture errors</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{status?.ingest_errors ?? 0}</div>
          </CardContent>
        </Card>
      </div>

      {status && (
        <LiveTrafficChart
          samples={status.traffic_history}
          protocols={status.protocols}
          running={status.running}
        />
      )}

      <p className="text-xs text-muted-foreground">
        Metadata only: addresses, protocol, ports, TCP SYN flag, and packet size. No payload storage, automatic
        blocking, or live brute-force inference.
      </p>
    </div>
  )
}
