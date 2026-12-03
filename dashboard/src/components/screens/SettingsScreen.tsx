import { useCallback, useEffect, useState, type FormEvent } from "react"
import { Check, CircleAlert, LoaderCircle, Save, Settings } from "lucide-react"
import { api, type RuntimeSettings, type RuntimeSettingsResponse, type ServiceCheck } from "@/lib/api/client"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"

const SETTING_FIELDS: Array<{
  key: keyof RuntimeSettings
  description: string
  type?: string
}> = [
  { key: "CYBERGUARD_PORT", description: "Local dashboard port; applies after restart.", type: "number" },
  { key: "CYBERGUARD_HOST", description: "Numeric loopback address only; applies after restart." },
  { key: "CYBERGUARD_EXECUTABLE", description: "Path to the compiled native simulator." },
  { key: "CYBERGUARD_DATA_DIR", description: "SQLite data directory; applies after restart." },
  { key: "CYBERGUARD_OLLAMA_URL", description: "HTTP loopback endpoint for the local Ollama service." },
  { key: "CYBERGUARD_OLLAMA_MODEL", description: "Installed local Ollama chat model." },
  { key: "CYBERGUARD_ANOMALY_MODEL", description: "Trusted local Isolation Forest artifact path." },
]

const SERVICE_CHECKS = [
  { id: "ollama", label: "Ollama" },
  { id: "threatfox", label: "ThreatFox" },
  { id: "anomaly_model", label: "Anomaly model" },
  { id: "simulator", label: "C++ simulator" },
] as const

type CheckResult = ServiceCheck | { service: string; error: string }

export function SettingsScreen() {
  const [values, setValues] = useState<RuntimeSettings | null>(null)
  const [secretConfigured, setSecretConfigured] = useState(false)
  const [secretInput, setSecretInput] = useState("")
  const [clearSecret, setClearSecret] = useState(false)
  const [checks, setChecks] = useState<Record<string, CheckResult>>({})
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [checking, setChecking] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const response = await api.settings()
      setValues(response.settings)
      setSecretConfigured(response.secrets.CYBERGUARD_THREATFOX_API_KEY.configured)
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Unable to load settings")
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  function updateValue(key: keyof RuntimeSettings, value: string) {
    setValues((current) => current ? { ...current, [key]: value } : current)
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!values) return
    setSaving(true)
    setMessage(null)
    try {
      const update: Partial<RuntimeSettings> & { CYBERGUARD_THREATFOX_API_KEY?: string } = values
      if (secretInput) update.CYBERGUARD_THREATFOX_API_KEY = secretInput
      const response: RuntimeSettingsResponse = await api.updateSettings(update, clearSecret)
      setValues(response.settings)
      setSecretConfigured(response.secrets.CYBERGUARD_THREATFOX_API_KEY.configured)
      setSecretInput("")
      setClearSecret(false)
      setMessage("Settings saved. Restart the backend for host, port, or data-directory changes.")
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Unable to save settings")
    } finally {
      setSaving(false)
    }
  }

  async function checkService(service: string) {
    setChecking(service)
    setChecks((current) => {
      const next = { ...current }
      delete next[service]
      return next
    })
    try {
      const result = await api.checkService(service)
      setChecks((current) => ({ ...current, [service]: result }))
    } catch (error) {
      setChecks((current) => ({
        ...current,
        [service]: {
          service,
          error: error instanceof Error ? error.message : "Health check failed",
        },
      }))
    } finally {
      setChecking(null)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Settings</h1>
        <p className="text-sm text-muted-foreground">
          Configure the local services used by CyberGuard. Secret values are never returned by the API.
        </p>
      </div>

      {message && <div role="status" className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <form onSubmit={save} className="space-y-6">
        <Card>
          <CardHeader className="flex flex-row items-center gap-3 space-y-0">
            <div className="flex h-9 w-9 items-center justify-center rounded-md bg-muted">
              <Settings className="h-4 w-4" />
            </div>
            <CardTitle className="text-base">Runtime configuration</CardTitle>
          </CardHeader>
          <CardContent>
            {loading ? (
              <p role="status" className="text-sm text-muted-foreground">Loading saved settings…</p>
            ) : values ? (
              <div className="grid gap-4 md:grid-cols-2">
                {SETTING_FIELDS.map(({ key, description, type }) => (
                  <div key={key} className="space-y-2">
                    <label htmlFor={key} className="text-sm font-medium">{key}</label>
                    <Input
                      id={key}
                      type={type ?? "text"}
                      min={type === "number" ? 1 : undefined}
                      max={type === "number" ? 65535 : undefined}
                      value={values[key]}
                      onChange={(event) => updateValue(key, event.target.value)}
                      autoComplete="off"
                    />
                    <p className="text-xs text-muted-foreground">{description}</p>
                  </div>
                ))}
                <div className="space-y-2">
                  <label htmlFor="CYBERGUARD_THREATFOX_API_KEY" className="text-sm font-medium">
                    CYBERGUARD_THREATFOX_API_KEY
                  </label>
                  <Input
                    id="CYBERGUARD_THREATFOX_API_KEY"
                    type="password"
                    value={secretInput}
                    onChange={(event) => setSecretInput(event.target.value)}
                    placeholder={secretConfigured ? "Saved secret; enter a new value to replace" : "Optional"}
                    autoComplete="new-password"
                  />
                  <p className="text-xs text-muted-foreground">
                    {secretConfigured ? "A key is saved and masked." : "No key saved; public feed access may still work."}
                  </p>
                  {secretConfigured && (
                    <label className="flex items-center gap-2 text-xs">
                      <input
                        type="checkbox"
                        checked={clearSecret}
                        onChange={(event) => setClearSecret(event.target.checked)}
                      />
                      Clear saved key
                    </label>
                  )}
                </div>
              </div>
            ) : (
              <p role="alert" className="text-sm text-destructive">Settings could not be loaded.</p>
            )}
            <div className="mt-5 flex flex-wrap items-center gap-3">
              <Button type="submit" disabled={!values || saving || loading}>
                {saving ? <LoaderCircle className="animate-spin" /> : <Save />}
                Save settings
              </Button>
              <span className="text-xs text-muted-foreground">
                Host, port, and data directory changes require a backend restart. Changing the data directory does not migrate existing records.
              </span>
            </div>
          </CardContent>
        </Card>
      </form>

      <Card>
        <CardHeader>
          <CardTitle>Service health checks</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-xs text-muted-foreground">
            Checks are run only when requested. The simulator check invokes its explicit --health mode; anomaly artifacts are checked for presence but never loaded.
          </p>
          {SERVICE_CHECKS.map(({ id, label }) => {
            const result = checks[id]
            const failed = result && ("error" in result || !result.healthy)
            return (
              <div key={id} className="flex flex-col gap-2 rounded-md border p-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <p className="text-sm font-medium">{label}</p>
                  {result && (
                    <p className={`mt-1 flex items-center gap-1 text-xs ${failed ? "text-destructive" : "text-muted-foreground"}`}>
                      {failed ? <CircleAlert className="h-3.5 w-3.5" /> : <Check className="h-3.5 w-3.5" />}
                      {"error" in result ? result.error : result.message}
                    </p>
                  )}
                </div>
                <Button type="button" variant="outline" size="sm" disabled={checking !== null} onClick={() => void checkService(id)}>
                  {checking === id && <LoaderCircle className="animate-spin" />}
                  Test connection
                </Button>
              </div>
            )
          })}
        </CardContent>
      </Card>
    </div>
  )
}
