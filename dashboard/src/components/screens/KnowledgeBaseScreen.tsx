import { useCallback, useEffect, useState, type FormEvent } from "react"
import { Archive, BookOpen, Plus, RefreshCw, Save, Search, SquarePen, Trash2, X } from "lucide-react"
import { api, type KnowledgeCategory, type KnowledgeEntry, type KnowledgeEvidenceRecord } from "@/lib/api/client"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"

const CATEGORY_LABELS: Record<KnowledgeCategory, string> = {
  detection_rule: "Detection rules",
  configuration_guide: "Configuration guides",
  security_procedure: "Security procedures",
  threat_note: "Threat intelligence notes",
}

const CATEGORY_ORDER: KnowledgeCategory[] = [
  "detection_rule",
  "configuration_guide",
  "security_procedure",
  "threat_note",
]

type KnowledgeView = "all" | KnowledgeCategory | "incident_evidence"
type EntryDraft = {
  id?: string
  category: KnowledgeCategory
  title: string
  content: string
  tags: string
}

function categoryLabel(category: KnowledgeCategory) {
  return CATEGORY_LABELS[category]
}

export function KnowledgeBaseScreen() {
  const [view, setView] = useState<KnowledgeView>("all")
  const [query, setQuery] = useState("")
  const [includeArchived, setIncludeArchived] = useState(false)
  const [entries, setEntries] = useState<KnowledgeEntry[]>([])
  const [entryTotal, setEntryTotal] = useState(0)
  const [evidence, setEvidence] = useState<KnowledgeEvidenceRecord[]>([])
  const [evidenceTotal, setEvidenceTotal] = useState(0)
  const [draft, setDraft] = useState<EntryDraft | null>(null)
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const selectedCategory = CATEGORY_ORDER.find((category) => category === view)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [entryResult, evidenceResult] = await Promise.all([
        view === "incident_evidence"
          ? Promise.resolve({ entries: [], total: 0 })
          : api.knowledge({ category: selectedCategory, query, includeArchived, limit: 100 }),
        view === "all" || view === "incident_evidence"
          ? api.knowledgeEvidence(query)
          : Promise.resolve({ records: [], total: 0 }),
      ])
      setEntries(entryResult.entries)
      setEntryTotal(entryResult.total)
      setEvidence(evidenceResult.records)
      setEvidenceTotal(evidenceResult.total)
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load knowledge base")
    } finally {
      setLoading(false)
    }
  }, [includeArchived, query, selectedCategory, view])

  useEffect(() => {
    void load()
  }, [load])

  function startCreate() {
    const category = view !== "all" && view !== "incident_evidence" ? view : "detection_rule"
    setDraft({ category, title: "", content: "", tags: "" })
    setMessage(null)
  }

  function startEdit(entry: KnowledgeEntry) {
    setDraft({
      id: entry.id,
      category: entry.category,
      title: entry.title,
      content: entry.content,
      tags: entry.tags.join(", "),
    })
    setMessage(null)
  }

  async function saveEntry(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!draft) return
    setSaving(true)
    setError(null)
    try {
      const entry = {
        category: draft.category,
        title: draft.title.trim(),
        content: draft.content.trim(),
        tags: draft.tags.split(",").map((tag) => tag.trim()).filter(Boolean),
      }
      if (draft.id) {
        await api.updateKnowledgeEntry(draft.id, entry)
        setMessage("Knowledge entry updated.")
      } else {
        await api.createKnowledgeEntry(entry)
        setMessage("Knowledge entry created.")
      }
      setDraft(null)
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to save knowledge entry")
    } finally {
      setSaving(false)
    }
  }

  async function setArchived(entry: KnowledgeEntry, archived: boolean) {
    try {
      await api.updateKnowledgeEntry(entry.id, { archived })
      setMessage(archived ? "Entry archived." : "Entry restored.")
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update entry")
    }
  }

  async function deleteEntry(entry: KnowledgeEntry) {
    if (!window.confirm(`Permanently delete "${entry.title}"?`)) return
    try {
      await api.deleteKnowledgeEntry(entry.id)
      setMessage("Knowledge entry deleted.")
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to delete entry")
    }
  }

  async function addNote(record: KnowledgeEvidenceRecord) {
    const note = noteDrafts[record.incident.id]?.trim()
    if (!note) return
    try {
      await api.addNote(record.incident.id, note)
      setNoteDrafts((previous) => ({ ...previous, [record.incident.id]: "" }))
      setMessage(`Append-only investigation note saved for ${record.incident.id}.`)
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to save investigation note")
    }
  }

  const showEntries = view !== "incident_evidence"
  const showEvidence = view === "all" || view === "incident_evidence"
  const hasResults = (showEntries && entries.length > 0) || (showEvidence && evidence.length > 0)

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">Knowledge Base</h1>
          <p className="text-sm text-muted-foreground">
            Manage local rules, guides, procedures, threat notes, and persisted incident evidence.
          </p>
          <p className="text-xs text-muted-foreground">
            Refresh reloads entries and incident evidence for the current search and filters.
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => void load()} disabled={loading}>
            <RefreshCw className={`h-4 w-4${loading ? " animate-spin" : ""}`} />
            {loading ? "Refreshing knowledge..." : "Refresh knowledge"}
          </Button>
          {view !== "incident_evidence" && (
            <Button onClick={startCreate}>
              <Plus className="h-4 w-4" /> New entry
            </Button>
          )}
        </div>
      </div>

      {error && <div role="alert" className="rounded-md border border-destructive bg-destructive/10 p-3 text-sm text-destructive">{error}</div>}
      {message && <div role="status" className="rounded-md border bg-muted p-3 text-sm">{message}</div>}

      <Card>
        <CardContent className="flex flex-wrap items-center gap-3 p-4">
          <div className="relative min-w-56 flex-1">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              aria-label="Search knowledge base"
              className="pl-9"
              placeholder="Search title, content, tags, or incident notes"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </div>
          <Select value={view} onValueChange={(value) => setView(value as KnowledgeView)}>
            <SelectTrigger aria-label="Filter knowledge category" className="w-56">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All knowledge</SelectItem>
              {CATEGORY_ORDER.map((category) => (
                <SelectItem key={category} value={category}>{categoryLabel(category)}</SelectItem>
              ))}
              <SelectItem value="incident_evidence">Incident evidence & notes</SelectItem>
            </SelectContent>
          </Select>
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={includeArchived}
              onChange={(event) => setIncludeArchived(event.target.checked)}
            />
            Include archived
          </label>
        </CardContent>
      </Card>

      {draft && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0">
            <CardTitle className="text-base">{draft.id ? "Edit entry" : "Create entry"}</CardTitle>
            <Button variant="ghost" size="icon" aria-label="Close editor" onClick={() => setDraft(null)}>
              <X />
            </Button>
          </CardHeader>
          <CardContent>
            <form className="space-y-4" onSubmit={(event) => void saveEntry(event)}>
              <div className="grid gap-4 sm:grid-cols-2">
                <label className="space-y-1 text-sm font-medium">
                  Category
                  <Select
                    value={draft.category}
                    onValueChange={(value) => {
                      const category = CATEGORY_ORDER.find((item) => item === value)
                      if (category) setDraft({ ...draft, category })
                    }}
                  >
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {CATEGORY_ORDER.map((category) => (
                        <SelectItem key={category} value={category}>{categoryLabel(category)}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </label>
                <label className="space-y-1 text-sm font-medium">
                  Tags <span className="font-normal text-muted-foreground">(comma separated)</span>
                  <Input
                    value={draft.tags}
                    onChange={(event) => setDraft({ ...draft, tags: event.target.value })}
                    placeholder="network, triage"
                  />
                </label>
              </div>
              <label className="block space-y-1 text-sm font-medium">
                Title
                <Input
                  required
                  maxLength={200}
                  value={draft.title}
                  onChange={(event) => setDraft({ ...draft, title: event.target.value })}
                  placeholder="Give this entry a clear title"
                />
              </label>
              <label className="block space-y-1 text-sm font-medium">
                Content
                <Textarea
                  required
                  maxLength={16000}
                  rows={6}
                  value={draft.content}
                  onChange={(event) => setDraft({ ...draft, content: event.target.value })}
                  placeholder="Write the rule, guide, procedure, or threat note"
                />
              </label>
              <div className="flex gap-2">
                <Button type="submit" disabled={saving}>
                  <Save className="h-4 w-4" /> {saving ? "Saving…" : "Save entry"}
                </Button>
                <Button type="button" variant="outline" onClick={() => setDraft(null)}>Cancel</Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      {loading ? (
        <Card><CardContent className="p-6 text-sm text-muted-foreground">Loading saved knowledge…</CardContent></Card>
      ) : hasResults ? (
        <div className="space-y-6">
          {showEntries && entries.length > 0 && (
            <section aria-label="Knowledge entries" className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold">Managed entries</h2>
                <span className="text-sm text-muted-foreground">{entryTotal} total</span>
              </div>
              {entries.map((entry) => (
                <Card key={entry.id}>
                  <CardHeader className="flex flex-row items-start justify-between gap-3 space-y-0">
                    <div className="space-y-2">
                      <CardTitle className="text-base">{entry.title}</CardTitle>
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="outline">{categoryLabel(entry.category)}</Badge>
                        {entry.archived && <Badge variant="warning">Archived</Badge>}
                        {entry.tags.map((tag) => <Badge key={tag} variant="secondary">{tag}</Badge>)}
                      </div>
                    </div>
                    <div className="flex shrink-0 gap-1">
                      <Button variant="ghost" size="icon" aria-label={`Edit ${entry.title}`} onClick={() => startEdit(entry)}>
                        <SquarePen />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={entry.archived ? `Restore ${entry.title}` : `Archive ${entry.title}`}
                        onClick={() => void setArchived(entry, !entry.archived)}
                      >
                        <Archive />
                      </Button>
                      <Button variant="ghost" size="icon" aria-label={`Delete ${entry.title}`} onClick={() => void deleteEntry(entry)}>
                        <Trash2 />
                      </Button>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-2">
                    <p className="whitespace-pre-wrap text-sm">{entry.content}</p>
                    <p className="text-xs text-muted-foreground">
                      Updated {new Date(entry.updated_at).toLocaleString()} · {entry.id}
                    </p>
                  </CardContent>
                </Card>
              ))}
              {entryTotal > entries.length && (
                <Button
                  variant="outline"
                  onClick={async () => {
                    try {
                      const page = await api.knowledge({
                        category: selectedCategory,
                        query,
                        includeArchived,
                        limit: 100,
                        offset: entries.length,
                      })
                      setEntries((previous) => [...previous, ...page.entries])
                    } catch (err) {
                      setError(err instanceof Error ? err.message : "Unable to load more entries")
                    }
                  }}
                >
                  Load more entries
                </Button>
              )}
            </section>
          )}

          {showEvidence && evidence.length > 0 && (
            <section aria-label="Incident evidence and analyst notes" className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold">Incident evidence & analyst notes</h2>
                <span className="text-sm text-muted-foreground">{evidenceTotal} records</span>
              </div>
              {evidence.map((record) => (
                <Card key={record.incident.id}>
                  <CardHeader>
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <CardTitle className="text-base">{record.incident.title}</CardTitle>
                        <p className="mt-1 text-sm text-muted-foreground">
                          {record.incident.id} · {record.incident.type} · {record.incident.source_ip}
                        </p>
                      </div>
                      <Badge variant={record.incident.status === "resolved" ? "success" : "warning"}>
                        {record.incident.status}
                      </Badge>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <details>
                      <summary className="flex cursor-pointer items-center gap-2 text-sm font-medium">
                        <BookOpen className="h-4 w-4" /> Inspect evidence and append-only notes
                      </summary>
                      <div className="mt-4 space-y-4">
                        <pre className="max-h-64 overflow-auto rounded-md bg-muted p-3 text-xs">
                          {JSON.stringify(record.incident.evidence, null, 2)}
                        </pre>
                        <div className="space-y-2">
                          <h3 className="text-sm font-semibold">Analyst notes ({record.analyst_notes.length})</h3>
                          {record.analyst_notes.length === 0 && (
                            <p className="text-sm text-muted-foreground">No notes recorded.</p>
                          )}
                          {record.analyst_notes.map((note) => (
                            <div key={note.id} className="rounded-md border p-3">
                              <p className="whitespace-pre-wrap text-sm">{note.note}</p>
                              <p className="mt-1 text-xs text-muted-foreground">{note.author} · {new Date(note.created_at).toLocaleString()}</p>
                            </div>
                          ))}
                          <div className="flex flex-col gap-2 sm:flex-row">
                            <Input
                              aria-label={`Append note to ${record.incident.id}`}
                              maxLength={2000}
                              value={noteDrafts[record.incident.id] ?? ""}
                              onChange={(event) => setNoteDrafts((previous) => ({
                                ...previous,
                                [record.incident.id]: event.target.value,
                              }))}
                              placeholder="Add an append-only investigation note"
                            />
                            <Button onClick={() => void addNote(record)} disabled={!noteDrafts[record.incident.id]?.trim()}>
                              Append note
                            </Button>
                          </div>
                        </div>
                      </div>
                    </details>
                  </CardContent>
                </Card>
              ))}
            </section>
          )}
        </div>
      ) : (
        <Card>
          <CardContent className="p-6 text-sm text-muted-foreground">
            {error ? "Knowledge could not be loaded." : "No saved entries or incident evidence match this view. Create an entry or ingest real detections to populate it."}
          </CardContent>
        </Card>
      )}
    </div>
  )
}
