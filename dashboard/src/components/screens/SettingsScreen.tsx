import { Settings } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"

const SETTINGS = [
  { key: "CYBERGUARD_PORT", description: "Local dashboard port (default 8000)" },
  { key: "CYBERGUARD_HOST", description: "Loopback bind address (default 127.0.0.1)" },
  { key: "CYBERGUARD_EXECUTABLE", description: "Path to the compiled native simulator" },
  { key: "CYBERGUARD_DATA_DIR", description: "SQLite data directory" },
  { key: "CYBERGUARD_OLLAMA_URL", description: "Local Ollama endpoint (loopback only)" },
  { key: "CYBERGUARD_OLLAMA_MODEL", description: "Local Ollama model (default llama3.2:3b)" },
  { key: "CYBERGUARD_ANOMALY_MODEL", description: "Trusted local Isolation Forest artifact" },
  { key: "CYBERGUARD_THREATFOX_API_KEY", description: "ThreatFox API key for manual sync" },
]

export function SettingsScreen() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Settings</h1>
        <p className="text-sm text-muted-foreground">
          Environment configuration for the local CyberGuard workspace. Set these before starting the server.
        </p>
      </div>

      <Card>
        <CardHeader className="flex flex-row items-center gap-3 space-y-0">
          <div className="flex h-9 w-9 items-center justify-center rounded-md bg-muted">
            <Settings className="h-4 w-4" />
          </div>
          <CardTitle className="text-base">Environment variables</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-2">
            {SETTINGS.map((setting) => (
              <div key={setting.key} className="flex items-center justify-between rounded-md border p-3">
                <code className="text-sm">{setting.key}</code>
                <span className="text-xs text-muted-foreground">{setting.description}</span>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
