import { useCallback, useEffect, useRef, useState } from "react"
import { Play, Square, RefreshCw } from "lucide-react"
import { api, type LiveInterface, type LiveStatus } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { LiveTrafficChart } from "./LiveTrafficChart"
import { SimulatorScreen } from "./SimulatorScreen"

export function LiveMonitoringScreen() {
  const [status, setStatus] = useState<LiveStatus | null>(null)
  const [interfaces, setInterfaces] = useState<LiveInterface[]>([])
  const [selected, setSelected] = useState("")
  const [message, setMessage] = useState<string | null>(null)
  const [captureAction, setCaptureAction] = useState<"start" | "stop" | null>(null)
  const [refreshing, setRefreshing] = useState(false)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const captureActionInProgress = useRef(false)
  const capturePermissionDenied = /operation not permitted|permission denied/i.test(status?.last_error ?? "")

  const load = useCallback(async () => {
    try {
      const [statusData, interfaceData] = await Promise.all([api.liveStatus(), api.liveInterfaces()])
      setStatus(statusData)
      setInterfaces(interfaceData.interfaces)
      setLastUpdated(new Date())
      setSelected((current) => {
        if (statusData.running && statusData.interface) return statusData.interface
        if (interfaceData.interfaces.some((item) => item.name === current)) return current
        return interfaceData.interfaces[0]?.name ?? ""
      })
      setMessage(null)
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to read capture status")
    }
  }, [])

  async function refresh() {
    if (refreshing) return
    setRefreshing(true)
    try {
      await load()
    } finally {
      setRefreshing(false)
    }
  }

  useEffect(() => {
    load()
    const timer = window.setInterval(load, 3000)
    return () => window.clearInterval(timer)
  }, [load])

  async function start() {
    if (!selected || status?.running || captureActionInProgress.current) return
    captureActionInProgress.current = true
    setCaptureAction("start")
    setMessage(null)
    try {
      const nextStatus = await api.liveStart(selected)
      setStatus(nextStatus)
      if (nextStatus.interface) setSelected(nextStatus.interface)
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to start capture")
    } finally {
      captureActionInProgress.current = false
      setCaptureAction(null)
      await load()
    }
  }

  async function stop() {
    if (captureActionInProgress.current) return
    captureActionInProgress.current = true
    setCaptureAction("stop")
    setMessage(null)
    try {
      setStatus(await api.liveStop())
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to stop capture")
    } finally {
      captureActionInProgress.current = false
      setCaptureAction(null)
      await load()
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Live Network Monitoring</h1>
        <p className="text-sm text-muted-foreground">
          Optional passive capture reads packet metadata only. It does not send traffic; this host must allow packet capture.
        </p>
      </div>

      {message && <div role="alert" className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <Card>
        <CardHeader>
          <CardTitle>Live capture controls</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={selected}
              onValueChange={setSelected}
              disabled={!status?.available || interfaces.length === 0 || status.running || captureAction !== null}
            >
              <SelectTrigger className="w-full sm:w-72" aria-label="Network interface">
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
            <Button
              onClick={() => void start()}
              disabled={!status?.available || !selected || status.running || captureAction !== null}
            >
              <Play className="h-4 w-4" /> {captureAction === "start" ? "Starting..." : "Start capture"}
            </Button>
            <Button
              variant="outline"
              onClick={() => void stop()}
              disabled={!status?.running || captureAction !== null}
            >
              <Square className="h-4 w-4" /> {captureAction === "stop" ? "Stopping..." : "Stop capture"}
            </Button>
            <Button variant="ghost" onClick={() => void refresh()} disabled={captureAction !== null || refreshing}>
              <RefreshCw className={`h-4 w-4${refreshing ? " animate-spin" : ""}`} />
              {refreshing ? "Refreshing capture status..." : "Refresh capture status"}
            </Button>
          </div>
          <p aria-live="polite" className="text-xs text-muted-foreground">
            {lastUpdated
              ? `Updates capture status, interface options, and packet counters · Auto-refreshes every 3 seconds · Last updated ${lastUpdated.toLocaleTimeString()}`
              : "Loading capture status and interfaces..."}
          </p>
          <p role="status" className="text-sm text-muted-foreground">
            {!status
              ? "Loading capture status..."
              : status.last_error
                ? status.running
                  ? "Capture is running, but packet processing reported an error."
                  : "Capture is stopped because the host reported an error."
                : status.available
              ? status.running
                ? `Capture is running on ${status.interface}.`
                : interfaces.length === 0
                  ? "No interfaces are available. Check Scapy and the host's capture driver and permissions."
                  : "Capture is stopped. Choose an interface, then select Start capture."
                : "Capture support is unavailable. Install Scapy and check the host's capture driver."}
          </p>
          {status?.last_error && (
            <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-sm">
              <p className="font-medium">Why capture is not working</p>
              <p className="mt-1 break-words">{status.last_error}</p>
              {capturePermissionDenied && (
                <p className="mt-2 text-muted-foreground">
                  This host does not grant packet-capture privileges, so live capture cannot start here.
                  The network simulator below still works. For real capture, run the backend on a machine you control
                  with Linux CAP_NET_RAW or Windows Npcap installed and administrator access.
                </p>
              )}
              {/winpcap|npcap/i.test(status.last_error) && (
                <p className="mt-2 text-muted-foreground">
                  On Windows, install Npcap with WinPcap API-compatible mode, then restart the backend.
                </p>
              )}
            </div>
          )}
          <p className="text-xs text-muted-foreground">
            Real capture requires host packet-capture privileges. Hosted Linux environments may block it even when an
            interface is listed; if Start reports “Operation not permitted,” use the simulator below.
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
            <CardTitle className="text-sm font-medium">Ingest errors</CardTitle>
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

      <SimulatorScreen embedded />
    </div>
  )
}
