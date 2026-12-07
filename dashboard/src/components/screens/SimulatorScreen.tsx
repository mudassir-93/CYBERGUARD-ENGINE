import { useCallback, useEffect, useState } from "react"
import { Play, RefreshCw } from "lucide-react"
import { api, type SimulatorEvent, type SimulatorTopology } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"

export function SimulatorScreen(props?: { embedded?: boolean }) {
  const embedded = props?.embedded ?? false
  const [topology, setTopology] = useState<SimulatorTopology | null>(null)
  const [source, setSource] = useState("")
  const [destination, setDestination] = useState("")
  const [protocol, setProtocol] = useState<"TCP" | "UDP" | "ICMP">("TCP")
  const [port, setPort] = useState("80")
  const [events, setEvents] = useState<SimulatorEvent[]>([])
  const [message, setMessage] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)
  const hosts = topology?.nodes.filter((node) => node.kind === "host") ?? []

  const load = useCallback(async (showLoading = true) => {
    if (showLoading) setLoading(true)
    try {
      const [nextTopology, history] = await Promise.all([
        api.simulatorTopology(),
        api.simulatorEvents(),
      ])
      setTopology(nextTopology)
      setEvents(history.events)
      setSource((current) => current || nextTopology.nodes.find((node) => node.kind === "host")?.id || "")
      setDestination((current) => current || nextTopology.nodes.find((node) => node.id === "Server")?.id || "")
      setMessage(null)
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to load simulator")
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load(false)
  }, [load])

  async function routePacket() {
    const portNum = Number(port)
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setMessage("Destination port must be an integer from 1 to 65535.")
      return
    }
    setBusy(true)
    try {
      await api.routeSimulatorPacket({
        source,
        destination,
        protocol,
        destination_port: portNum,
      })
      const history = await api.simulatorEvents()
      setEvents(history.events)
      setMessage(null)
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to route packet")
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        {embedded ? (
          <h2 className="text-xl font-bold">Network simulation</h2>
        ) : (
          <h1 className="text-2xl font-bold">Network Simulator</h1>
        )}
        <p className="text-sm text-muted-foreground">
          Routes synthetic packets over the minimum-hop path in the backend topology. Link latency is descriptive only;
          no real network traffic is sent, and simulation events are kept separate from live capture telemetry.
        </p>
      </div>

      {message && <div role="alert" className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <Card>
        <CardHeader>
          <CardTitle>Send a packet</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="text-sm text-muted-foreground">Source</label>
              <Select value={source} onValueChange={setSource}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  {hosts.map((host) => (
                    <SelectItem key={host.id} value={host.id} disabled={host.id === destination}>
                      {host.id}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-sm text-muted-foreground">Destination</label>
              <Select value={destination} onValueChange={setDestination}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  {hosts.map((host) => (
                    <SelectItem key={host.id} value={host.id} disabled={host.id === source}>
                      {host.id}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-sm text-muted-foreground">Protocol</label>
              <Select
                value={protocol}
                onValueChange={(value) => {
                  if (value === "TCP" || value === "UDP" || value === "ICMP") {
                    setProtocol(value)
                  }
                }}
              >
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="TCP">TCP</SelectItem>
                  <SelectItem value="UDP">UDP</SelectItem>
                  <SelectItem value="ICMP">ICMP</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-sm text-muted-foreground">Port</label>
              <Input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} />
            </div>
          </div>
          <div className="flex gap-2">
            <Button onClick={() => void routePacket()} disabled={busy || !topology}>
              <Play className="h-4 w-4" /> Route packet
            </Button>
            <Button variant="outline" onClick={() => void load()} disabled={busy || loading}>
              <RefreshCw className={`h-4 w-4${loading ? " animate-spin" : ""}`} />
              {loading ? "Refreshing network & events..." : "Refresh network & events"}
            </Button>
          </div>
          <p className="text-xs text-muted-foreground">
            Reloads configured devices and links, plus saved simulation events.
          </p>
        </CardContent>
      </Card>

      {topology && (
        <Card>
          <CardHeader><CardTitle>Topology and firewall policy</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <p>{topology.nodes.length} devices · {topology.links.length} directed links</p>
            <p className="text-muted-foreground">
              Devices: {topology.nodes.map((node) => `${node.id} (${node.kind})`).join(", ")}
            </p>
            <p className="text-muted-foreground">
              Rules: {topology.firewall_rules.map((rule) =>
                `${rule.id}: ${rule.action.toUpperCase()} ${rule.protocol ?? "any"} ${rule.destination_ports.join(", ") || "any port"}`
              ).join("; ") || "No firewall rules"}
            </p>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Event stream</CardTitle>
        </CardHeader>
        <CardContent>
          {events.length === 0 ? (
            <p className="text-sm text-muted-foreground">No persisted simulation events yet. Route a packet to begin.</p>
          ) : (
            <div className="space-y-1">
              {events.map((event) => (
                <div key={event.id} className="rounded-md bg-muted px-3 py-2 text-sm">
                  <div className="font-medium">
                    {new Date(event.created_at).toLocaleTimeString()} · {event.status.toUpperCase()} ·{" "}
                    {event.source} → {event.destination} · {event.protocol}:{event.destination_port}
                  </div>
                  <div className="text-muted-foreground">
                    Path: {event.path.join(" → ")} · {event.hops} hops
                    {event.rule_evaluations.map((evaluation) =>
                      ` · ${evaluation.device}: ${evaluation.matched_rule ?? "default allow"} (${evaluation.action})`
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
