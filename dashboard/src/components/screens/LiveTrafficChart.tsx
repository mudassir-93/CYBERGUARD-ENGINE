import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import type { LiveTrafficSample } from "@/lib/api/client"

interface LiveTrafficChartProps {
  samples: LiveTrafficSample[]
  protocols: Record<string, number>
  running: boolean
}

function formatBytes(bytes: number) {
  return `${new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 }).format(bytes)} B/s`
}

export function LiveTrafficChart({ samples, protocols, running }: LiveTrafficChartProps) {
  const maxPackets = Math.max(1, ...samples.map((sample) => sample.packets))
  const recentPackets = Object.values(protocols).reduce((total, count) => total + count, 0)
  const currentSample = samples[samples.length - 1]

  return (
    <Card>
      <CardHeader className="pb-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="space-y-1">
            <CardTitle className="text-sm font-medium">Live traffic · last 60 seconds</CardTitle>
            <p className="text-xs text-muted-foreground">Packets per second and observed protocol mix</p>
          </div>
          <span className="text-xs text-muted-foreground">{running ? "Capture active" : "Capture stopped"}</span>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {running || recentPackets > 0 ? (
          <>
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
              <span className="text-2xl font-bold">{currentSample?.packets ?? 0}</span>
              <span className="text-sm text-muted-foreground">packets/s</span>
              <span className="text-sm text-muted-foreground">{formatBytes(currentSample?.bytes ?? 0)}</span>
            </div>
            <div
              role="img"
              aria-label={`Packet rate for the last 60 seconds. ${recentPackets} packets observed across ${Object.keys(protocols).length} protocols.`}
              className="flex h-24 items-end gap-px border-b"
            >
              {samples.map((sample) => (
                <div
                  key={sample.timestamp}
                  title={`${new Date(sample.timestamp * 1000).toLocaleTimeString()}: ${sample.packets} packets, ${formatBytes(sample.bytes)}`}
                  aria-hidden="true"
                  className="min-w-0 flex-1 bg-primary/70"
                  style={{ height: `${sample.packets === 0 ? 2 : Math.max(6, (sample.packets / maxPackets) * 100)}%` }}
                />
              ))}
            </div>
            <div className="flex justify-between text-xs text-muted-foreground">
              <span>60s ago</span>
              <span>Now</span>
            </div>
            <div className="flex flex-wrap gap-2" role="group" aria-label="Packets by protocol in the last 60 seconds">
              {Object.entries(protocols).map(([protocol, count]) => (
                <span key={protocol} className="rounded border px-2 py-1 text-xs">
                  {protocol}: {count}
                </span>
              ))}
              {recentPackets === 0 && (
                <p className="text-xs text-muted-foreground" role="status">
                  No packets observed in this 60-second window.
                </p>
              )}
            </div>
          </>
        ) : (
          <p className="text-sm text-muted-foreground" role="status">
            Start capture to collect live traffic. This chart only shows packets actually observed; it does not use demo data.
          </p>
        )}
      </CardContent>
    </Card>
  )
}
