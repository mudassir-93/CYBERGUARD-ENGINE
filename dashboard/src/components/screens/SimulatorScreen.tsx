import { useState } from "react"
import { Play, RotateCcw } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"

const DEVICES = ["PC-01", "PC-02", "PC-03", "PC-04", "PC-05", "Server"]

export function SimulatorScreen() {
  const [source, setSource] = useState("PC-01")
  const [destination, setDestination] = useState("Server")
  const [protocol, setProtocol] = useState("TCP")
  const [port, setPort] = useState("80")
  const [events, setEvents] = useState<string[]>([])

  function routePacket() {
    const portNum = Number(port)
    if (!portNum || portNum < 1 || portNum > 65535) return
    const blocked = protocol === "TCP" && portNum === 23
    const result = blocked ? "BLOCKED" : "DELIVERED"
    const time = new Date().toLocaleTimeString()
    setEvents((prev) => [
      `${time} · Packet ${result} · ${source} → ${destination} · ${protocol}:${portNum}`,
      ...prev,
    ].slice(0, 20))
  }

  function reset() {
    setEvents([])
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Network Simulator</h1>
        <p className="text-sm text-muted-foreground">
          Browser-side simulation. Traffic stays inside this browser; it does not send real network traffic.
        </p>
      </div>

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
                  {DEVICES.map((d) => <SelectItem key={d} value={d}>{d}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-sm text-muted-foreground">Destination</label>
              <Select value={destination} onValueChange={setDestination}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  {DEVICES.map((d) => <SelectItem key={d} value={d}>{d}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-sm text-muted-foreground">Protocol</label>
              <Select value={protocol} onValueChange={setProtocol}>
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
            <Button onClick={routePacket}>
              <Play className="h-4 w-4" /> Route packet
            </Button>
            <Button variant="outline" onClick={reset}>
              <RotateCcw className="h-4 w-4" /> Reset
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Event stream</CardTitle>
        </CardHeader>
        <CardContent>
          {events.length === 0 ? (
            <p className="text-sm text-muted-foreground">No packets routed yet. Route a packet to see activity.</p>
          ) : (
            <div className="space-y-1">
              {events.map((event, index) => (
                <div key={index} className="rounded-md bg-muted px-3 py-1.5 text-sm">{event}</div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
