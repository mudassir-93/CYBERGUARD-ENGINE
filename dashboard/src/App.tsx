import { useState } from "react"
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
} from "lucide-react"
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
  const ActiveScreen = SCREENS[active]

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      <aside className="flex w-60 shrink-0 flex-col border-r bg-card">
        <div className="flex items-center gap-2 border-b px-4 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary text-primary-foreground font-bold">
            CG
          </div>
          <div>
            <div className="text-xs text-muted-foreground">Simulation core</div>
            <div className="font-semibold">CyberGuard</div>
          </div>
        </div>
        <nav className="flex-1 space-y-1 overflow-y-auto p-2">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            return (
              <button
                key={item.id}
                onClick={() => setActive(item.id)}
                className={cn(
                  "flex w-full items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors",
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
        <div className="border-t p-4 text-xs text-muted-foreground">
          <div className="flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-emerald-500" />
            Local security workspace
          </div>
          <div className="mt-1">Passive capture is optional</div>
        </div>
      </aside>
      <main className="flex-1 overflow-y-auto p-6">
        <ActiveScreen />
      </main>
    </div>
  )
}
