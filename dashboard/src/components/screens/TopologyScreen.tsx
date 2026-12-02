import { useEffect, useState } from "react"
import { Network, RefreshCw } from "lucide-react"
import { api } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"

interface GraphAnalysis {
  graph?: {
    nodes: number
    edges: number
    fan_out_hosts: Array<{ host: string; fan_out: number; destinations: string[] }>
    fan_in_hosts: Array<{ host: string; fan_in: number; sources: string[] }>
  }
  adjacency?: Record<string, string[]>
}

export function TopologyScreen() {
  const [analysis, setAnalysis] = useState<GraphAnalysis | null>(null)
  const [message, setMessage] = useState<string | null>(null)

  async function load() {
    try {
      setAnalysis(await api.graphAnalyze())
      setMessage(null)
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to load graph analysis")
    }
  }

  useEffect(() => {
    load()
  }, [])

  const graph = analysis?.graph
  const adjacency = analysis?.adjacency ?? {}

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">Network Topology</h1>
          <p className="text-sm text-muted-foreground">
            Host communication graph built from incident data. Detects fan-out (host sweeps) and fan-in (targets).
          </p>
        </div>
        <Button variant="outline" onClick={load}>
          <RefreshCw className="h-4 w-4" /> Refresh
        </Button>
      </div>

      {message && <div className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <div className="grid gap-4 sm:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">Hosts</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{graph?.nodes ?? 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">Communication edges</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{graph?.edges ?? 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">Fan-out hosts</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{graph?.fan_out_hosts?.length ?? 0}</div>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Network className="h-4 w-4" /> Host communication graph
            </CardTitle>
          </CardHeader>
          <CardContent>
            {Object.keys(adjacency).length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No host communication observed yet. Generate demo incidents or run the C++ simulation to build the graph.
              </p>
            ) : (
              <div className="space-y-2">
                {Object.entries(adjacency).map(([host, neighbors]) => (
                  <div key={host} className="rounded-md border p-3">
                    <div className="font-medium">{host}</div>
                    <div className="mt-1 text-xs text-muted-foreground">
                      → {neighbors.length > 0 ? neighbors.join(", ") : "no outbound communication"}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Fan-out and fan-in</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div>
              <h3 className="text-sm font-medium">Fan-out hosts (host sweeps)</h3>
              {!graph?.fan_out_hosts?.length ? (
                <p className="text-sm text-muted-foreground">No hosts exceeded the fan-out threshold.</p>
              ) : (
                <div className="mt-2 space-y-2">
                  {graph.fan_out_hosts.map((item) => (
                    <div key={item.host} className="flex items-center justify-between rounded-md border p-2">
                      <span className="text-sm">{item.host}</span>
                      <Badge variant="warning">{item.fan_out} destinations</Badge>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div>
              <h3 className="text-sm font-medium">Fan-in hosts (potential targets)</h3>
              {!graph?.fan_in_hosts?.length ? (
                <p className="text-sm text-muted-foreground">No hosts received from many distinct sources.</p>
              ) : (
                <div className="mt-2 space-y-2">
                  {graph.fan_in_hosts.map((item) => (
                    <div key={item.host} className="flex items-center justify-between rounded-md border p-2">
                      <span className="text-sm">{item.host}</span>
                      <Badge variant="destructive">{item.fan_in} sources</Badge>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
