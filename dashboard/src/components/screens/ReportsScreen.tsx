import { FileText } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"

const REPORTS = [
  { title: "Incident summary", description: "Open, critical, and high incidents by status and severity." },
  { title: "Detection types", description: "Port scan, brute-force, DoS, and lateral-movement counts." },
  { title: "ML evaluation", description: "Leakage-aware precision, recall, F1, and confusion matrix from labeled data." },
]

export function ReportsScreen() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Reports</h1>
        <p className="text-sm text-muted-foreground">
          Local analytics and evaluation reports. Export and scheduling are planned for a later phase.
        </p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {REPORTS.map((report) => (
          <Card key={report.title}>
            <CardHeader className="flex flex-row items-center gap-3 space-y-0">
              <div className="flex h-9 w-9 items-center justify-center rounded-md bg-muted">
                <FileText className="h-4 w-4" />
              </div>
              <CardTitle className="text-base">{report.title}</CardTitle>
            </CardHeader>
            <CardContent>
              <p className="text-sm text-muted-foreground">{report.description}</p>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  )
}
