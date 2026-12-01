import { Network } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"

const DEVICES = [
  { name: "Internet", ip: "203.0.113.1", kind: "gateway" },
  { name: "Router", ip: "10.0.0.1", kind: "router" },
  { name: "Firewall", ip: "10.0.0.2", kind: "firewall" },
  { name: "Server", ip: "10.0.0.10", kind: "server" },
  { name: "PC-01", ip: "10.0.0.20", kind: "pc" },
  { name: "PC-02", ip: "10.0.0.21", kind: "pc" },
  { name: "PC-03", ip: "10.0.0.22", kind: "pc" },
  { name: "PC-04", ip: "10.0.0.23", kind: "pc" },
  { name: "PC-05", ip: "10.0.0.24", kind: "pc" },
]

export function TopologyScreen() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Network Topology</h1>
        <p className="text-sm text-muted-foreground">
          Simulated internal network model. This is a presentation model, not a live network connection.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Registered devices</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {DEVICES.map((device) => (
              <div key={device.name} className="flex items-center gap-3 rounded-md border p-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-md bg-muted">
                  <Network className="h-4 w-4" />
                </div>
                <div>
                  <div className="font-medium">{device.name}</div>
                  <div className="text-xs text-muted-foreground">
                    {device.ip} · {device.kind}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Internal network</CardTitle>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground">
            The internal mesh uses 10.0.0.0/24. The Internet symbol is not a registered C++ device. The browser
            topology is a presentation model and does not share packet-routing state with the native C++ program.
          </p>
        </CardContent>
      </Card>
    </div>
  )
}
