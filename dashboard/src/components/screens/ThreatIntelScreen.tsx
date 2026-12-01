import { useCallback, useEffect, useState } from "react"
import { RefreshCw, Download } from "lucide-react"
import { api, type Indicator } from "@/lib/api/client"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Textarea } from "@/components/ui/textarea"
import { Input } from "@/components/ui/input"

export function ThreatIntelScreen() {
  const [indicators, setIndicators] = useState<Indicator[]>([])
  const [feed, setFeed] = useState("")
  const [days, setDays] = useState("3")
  const [message, setMessage] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const result = await api.indicators()
      setIndicators(result.indicators)
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Unable to load indicators")
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  async function importIndicators() {
    try {
      const payload = JSON.parse(feed)
      const result = await api.importIndicators(payload.indicators ?? [])
      setMessage(`${result.inserted} new · ${result.updated} updated indicators.`)
      await load()
    } catch (err) {
      setMessage(err instanceof SyntaxError ? "Enter valid JSON before importing." : err instanceof Error ? err.message : "Import failed")
    }
  }

  async function syncThreatFox() {
    const parsedDays = Number(days)
    if (!Number.isInteger(parsedDays) || parsedDays < 1 || parsedDays > 7) {
      setMessage("Choose a recent window from 1 to 7 days.")
      return
    }
    try {
      const result = await api.syncThreatFox(parsedDays)
      setMessage(`ThreatFox: ${result.inserted} new, ${result.updated} updated, ${result.skipped} skipped.`)
      await load()
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "ThreatFox sync failed")
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Threat Intelligence</h1>
        <p className="text-sm text-muted-foreground">
          Local IOC catalog. Matches enrich incident evidence; they never trigger automatic blocking.
        </p>
      </div>

      {message && <div className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <Card>
        <CardHeader>
          <CardTitle>Import indicators</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <Textarea
            value={feed}
            onChange={(e) => setFeed(e.target.value)}
            rows={5}
            placeholder='{"indicators":[{"type":"ip","value":"203.0.113.77","source":"local-lab","confidence":80,"severity":"high"}]}'
          />
          <div className="flex items-center gap-2">
            <Button onClick={importIndicators}>
              <Download className="h-4 w-4" /> Import indicators
            </Button>
            <span className="text-sm text-muted-foreground">Recent days</span>
            <Input
              type="number"
              min={1}
              max={7}
              value={days}
              onChange={(e) => setDays(e.target.value)}
              className="w-20"
            />
            <Button variant="outline" onClick={syncThreatFox}>
              <RefreshCw className="h-4 w-4" /> Sync ThreatFox
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Indicator catalog ({indicators.length})</CardTitle>
        </CardHeader>
        <CardContent>
          {indicators.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No indicators yet. Import a trusted feed or sync ThreatFox.
            </p>
          ) : (
            <div className="space-y-2">
              {indicators.map((indicator) => (
                <div key={indicator.id} className="flex items-center justify-between rounded-md border p-3">
                  <div>
                    <div className="font-medium">{indicator.value}</div>
                    <div className="text-xs text-muted-foreground">
                      {indicator.type} · {indicator.source} · confidence {indicator.confidence}
                    </div>
                  </div>
                  <Badge variant={indicator.severity === "critical" ? "destructive" : "secondary"}>
                    {indicator.severity}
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
