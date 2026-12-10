import { useEffect, useState, type FormEvent } from "react"
import {
  LayoutDashboard,
  Network,
  Activity,
  ShieldAlert,
  Radar,
  Brain,
  Bot,
  BookOpen,
  FileText,
  HeartPulse,
  Settings,
  LogOut,
  ShieldCheck,
} from "lucide-react"
import { api } from "@/lib/api/client"
import { cn } from "@/lib/utils"
import { OverviewScreen } from "@/components/screens/OverviewScreen"
import { TopologyScreen } from "@/components/screens/TopologyScreen"
import { SimulatorScreen } from "@/components/screens/SimulatorScreen"
import { LiveMonitoringScreen } from "@/components/screens/LiveMonitoringScreen"
import { IncidentsScreen } from "@/components/screens/IncidentsScreen"
import { ThreatIntelScreen } from "@/components/screens/ThreatIntelScreen"
import { MachineLearningScreen } from "@/components/screens/MachineLearningScreen"
import { AiAnalystScreen } from "@/components/screens/AiAnalystScreen"
import { KnowledgeBaseScreen } from "@/components/screens/KnowledgeBaseScreen"
import { ReportsScreen } from "@/components/screens/ReportsScreen"
import { SystemHealthScreen } from "@/components/screens/SystemHealthScreen"
import { SettingsScreen } from "@/components/screens/SettingsScreen"

const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "topology", label: "Network Topology", icon: Network },
  { id: "simulator", label: "Network Simulator", icon: Activity },
  { id: "live", label: "Live Monitoring", icon: Radar },
  { id: "incidents", label: "Incidents", icon: ShieldAlert },
  { id: "threat-intel", label: "Threat Intelligence", icon: Radar },
  { id: "ml", label: "Machine Learning", icon: Brain },
  { id: "ai-analyst", label: "AI Analyst", icon: Bot },
  { id: "knowledge", label: "Knowledge Base", icon: BookOpen },
  { id: "reports", label: "Reports", icon: FileText },
  { id: "health", label: "System Health", icon: HeartPulse },
  { id: "settings", label: "Settings", icon: Settings },
] as const

type ScreenId = (typeof NAV_ITEMS)[number]["id"]

function requiresHostedAuthentication() {
  const hostname = window.location.hostname.toLowerCase()
  const loopbackHosts = ["localhost", "127.0.0.1", "::1", "[::1]"]
  const privateInstaboxPreview =
    import.meta.env.VITE_CYBERGUARD_PRIVATE_PREVIEW === "true"
    && window.location.protocol === "https:"
    && hostname.endsWith(".instabox.tech")

  return import.meta.env.PROD && !loopbackHosts.includes(hostname) && !privateInstaboxPreview
}

const SCREENS: Record<ScreenId, () => React.JSX.Element> = {
  overview: OverviewScreen,
  topology: TopologyScreen,
  simulator: SimulatorScreen,
  live: LiveMonitoringScreen,
  incidents: IncidentsScreen,
  "threat-intel": ThreatIntelScreen,
  ml: MachineLearningScreen,
  "ai-analyst": AiAnalystScreen,
  knowledge: KnowledgeBaseScreen,
  reports: ReportsScreen,
  health: SystemHealthScreen,
  settings: SettingsScreen,
}

export default function App() {
  const [active, setActive] = useState<ScreenId>("overview")
  const requiresAuth = requiresHostedAuthentication()
  const [authState, setAuthState] = useState<"checking" | "authenticated" | "unauthenticated" | "unavailable">(
    requiresAuth ? "checking" : "authenticated"
  )
  const [authError, setAuthError] = useState("")
  const [signingOut, setSigningOut] = useState(false)
  const ActiveScreen = SCREENS[active]

  useEffect(() => {
    if (!requiresAuth) return
    let activeRequest = true
    api.authSession()
      .then(({ authenticated }) => {
        if (activeRequest) setAuthState(authenticated ? "authenticated" : "unauthenticated")
      })
      .catch((error: unknown) => {
        if (!activeRequest) return
        setAuthError(error instanceof Error ? error.message : "Unable to verify the sign-in session")
        setAuthState("unavailable")
      })
    return () => {
      activeRequest = false
    }
  }, [requiresAuth])

  async function signOut() {
    setSigningOut(true)
    setAuthError("")
    try {
      await api.authLogout()
      setAuthState("unauthenticated")
    } catch (error) {
      setAuthError(error instanceof Error ? error.message : "Unable to sign out")
    } finally {
      setSigningOut(false)
    }
  }

  if (authState === "checking") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background text-sm text-muted-foreground">
        Checking secure session…
      </div>
    )
  }
  if (authState !== "authenticated") {
    return (
      <LoginScreen
        initialError={authError}
        unavailable={authState === "unavailable"}
        onAuthenticated={() => {
          setAuthError("")
          setAuthState("authenticated")
        }}
      />
    )
  }

  return (
    <div className="flex min-h-screen flex-col bg-background text-foreground sm:flex-row">
      <aside className="flex w-full shrink-0 flex-col border-b bg-card sm:w-60 sm:border-b-0 sm:border-r">
        <div className="flex items-center gap-2 border-b px-4 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary text-primary-foreground font-bold">
            CG
          </div>
          <div>
            <div className="text-xs text-muted-foreground">Simulation core</div>
            <div className="font-semibold">CyberGuard</div>
          </div>
        </div>
        <nav className="grid max-h-40 grid-cols-3 gap-1 overflow-y-auto p-2 sm:flex sm:max-h-none sm:flex-1 sm:flex-col sm:space-y-1 sm:overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            return (
              <button
                key={item.id}
                onClick={() => setActive(item.id)}
                className={cn(
                  "flex w-full items-center gap-2 rounded-md px-2 py-2 text-xs font-medium transition-colors sm:gap-3 sm:px-3 sm:text-sm",
                  active === item.id
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:bg-accent hover:text-accent-foreground"
                )}
              >
                <Icon className="h-4 w-4" />
                {item.label}
              </button>
            )
          })}
        </nav>
        <div className="hidden border-t p-4 text-xs text-muted-foreground sm:block">
          {requiresAuth && (
            <button
              type="button"
              onClick={signOut}
              disabled={signingOut}
              className="mb-3 flex w-full items-center gap-2 rounded-md px-2 py-2 text-sm font-medium hover:bg-accent hover:text-accent-foreground disabled:opacity-50"
            >
              <LogOut className="h-4 w-4" />
              {signingOut ? "Signing out…" : "Sign out"}
            </button>
          )}
          <div className="flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-emerald-500" />
            Local security workspace
          </div>
          <div className="mt-1">Passive capture is optional</div>
        </div>
      </aside>
      <main className="min-w-0 flex-1 overflow-y-auto p-4 sm:p-6">
        <ActiveScreen />
      </main>
    </div>
  )
}

function LoginScreen({
  initialError,
  unavailable,
  onAuthenticated,
}: {
  initialError: string
  unavailable: boolean
  onAuthenticated: () => void
}) {
  const [error, setError] = useState(initialError)
  const [submitting, setSubmitting] = useState(false)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const password = new FormData(form).get("password")
    if (typeof password !== "string" || !password) {
      setError("Enter the access password.")
      return
    }
    setSubmitting(true)
    setError("")
    try {
      const result = await api.authLogin(password)
      if (!result.authenticated) {
        setError("Sign-in was not confirmed. Please try again.")
        return
      }
      onAuthenticated()
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Unable to sign in")
    } finally {
      setSubmitting(false)
      form.reset()
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-background px-5 text-foreground">
      <section className="w-full max-w-sm rounded-xl border bg-card p-7 shadow-sm">
        <div className="mb-6 flex h-11 w-11 items-center justify-center rounded-lg bg-primary text-primary-foreground">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <p className="text-sm font-medium text-muted-foreground">Private security workspace</p>
        <h1 className="mt-1 text-2xl font-semibold">Sign in to CyberGuard</h1>
        <p className="mt-2 text-sm text-muted-foreground">
          Enter the access password configured for this deployment.
        </p>
        {unavailable && (
          <div role="alert" className="mt-5 rounded-md border border-destructive/40 bg-destructive/5 p-3 text-sm text-destructive">
            Deployment authentication is unavailable. Configure the required Vercel environment variables and redeploy.
          </div>
        )}
        {error && (
          <div role="alert" className="mt-5 rounded-md border border-destructive/40 bg-destructive/5 p-3 text-sm text-destructive">
            {error}
          </div>
        )}
        <form className="mt-5 space-y-4" onSubmit={submit}>
          <label className="block space-y-2 text-sm font-medium" htmlFor="access-password">
            Access password
            <input
              id="access-password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              className="w-full rounded-md border bg-background px-3 py-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
            />
          </label>
          <button
            type="submit"
            disabled={submitting || unavailable}
            className="w-full rounded-md bg-primary px-4 py-2.5 text-sm font-medium text-primary-foreground hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? "Signing in…" : "Continue"}
          </button>
        </form>
      </section>
    </main>
  )
}
