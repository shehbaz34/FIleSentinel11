import { Eye, FileDown, History as HistoryIcon, Search, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { EmptyState, Notice, PageHeader, Spinner } from "@/components/common";
import { RiskBadge } from "@/components/risk";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { api, ApiError, type HistoryQuery, type ScanSummary } from "@/lib/api";
import { formatBytes, formatDate } from "@/lib/utils";

const PAGE = 25;

export default function HistoryPage() {
  const [query, setQuery] = useState<HistoryQuery>({});
  const [text, setText] = useState("");
  const [data, setData] = useState<{ total: number; items: ScanSummary[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [offset, setOffset] = useState(0);

  const load = useCallback(() => {
    api
      .history({ ...query, limit: PAGE, offset })
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load history"));
  }, [query, offset]);

  useEffect(load, [load]);

  // Debounced free-text search
  useEffect(() => {
    const t = setTimeout(() => {
      setOffset(0);
      setQuery((q) => ({ ...q, q: text || undefined }));
    }, 300);
    return () => clearTimeout(t);
  }, [text]);

  const set = (k: keyof HistoryQuery, v: string) => {
    setOffset(0);
    setQuery((q) => ({ ...q, [k]: v || undefined }));
  };

  const remove = async (id: string) => {
    if (!confirm("Delete this scan record?")) return;
    await api.deleteScan(id).catch(() => undefined);
    load();
  };

  const removeAll = async () => {
    if (!confirm("Delete the ENTIRE scan history? This cannot be undone.")) return;
    await api.deleteAll().catch(() => undefined);
    load();
  };

  return (
    <div className="fade-up">
      <PageHeader
        title="Scan History"
        description="Every scan stored in the local SQLite database. Uploaded files themselves are not kept."
        actions={
          <Button variant="outline" onClick={removeAll} disabled={!data?.total}>
            <Trash2 /> Clear history
          </Button>
        }
      />
      <Card className="mb-4 p-4">
        <div className="grid gap-3 md:grid-cols-[1fr_150px_170px_160px_160px]">
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-3" />
            <Input className="pl-9" placeholder="Search filename or SHA-256…" value={text} onChange={(e) => setText(e.target.value)} aria-label="Search" />
          </div>
          <Select aria-label="File format" onChange={(e) => set("file_format", e.target.value)} defaultValue="">
            <option value="">All formats</option>
            {["pdf", "apk", "exe", "txt", "docx", "zip", "eml", "text"].map((f) => (
              <option key={f} value={f}>
                {f === "text" ? "Pasted text" : f.toUpperCase()}
              </option>
            ))}
          </Select>
          <Select aria-label="Risk level" onChange={(e) => set("classification", e.target.value)} defaultValue="">
            <option value="">All risk levels</option>
            {["Low Risk", "Suspicious", "High Risk", "Inconclusive"].map((c) => (
              <option key={c}>{c}</option>
            ))}
          </Select>
          <Input type="date" aria-label="From date" onChange={(e) => set("date_from", e.target.value ? `${e.target.value}T00:00:00` : "")} />
          <Input type="date" aria-label="To date" onChange={(e) => set("date_to", e.target.value ? `${e.target.value}T23:59:59` : "")} />
        </div>
      </Card>

      {error && <Notice tone="error">{error}</Notice>}
      {!data && !error && <Spinner />}
      {data && data.items.length === 0 && (
        <Card>
          <EmptyState icon={<HistoryIcon className="size-8" />} title="No scans found">
            {Object.values(query).some(Boolean) ? "Try different filters." : <Link className="text-accent" to="/scan">Scan your first file</Link>}
          </EmptyState>
        </Card>
      )}
      {data && data.items.length > 0 && (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-sm">
              <thead className="border-b border-line bg-surface-2/60 text-left text-xs uppercase tracking-wide text-ink-3">
                <tr>
                  <th className="px-4 py-3 font-medium">File</th>
                  <th className="px-4 py-3 font-medium">Format</th>
                  <th className="px-4 py-3 font-medium">Risk</th>
                  <th className="px-4 py-3 text-right font-medium">Score</th>
                  <th className="px-4 py-3 font-medium">Date</th>
                  <th className="px-4 py-3 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((s) => (
                  <tr key={s.id} className="border-b border-line/60 last:border-0 hover:bg-surface-2/40">
                    <td className="max-w-[280px] px-4 py-3">
                      <p className="truncate font-medium text-ink">{s.filename}</p>
                      <p className="truncate font-mono text-[11px] text-ink-3">
                        {s.sha256.slice(0, 16)}… · {formatBytes(s.file_size)}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-ink-2">{s.file_format.toUpperCase()}</td>
                    <td className="px-4 py-3">
                      <RiskBadge value={s.classification} />
                    </td>
                    <td className="px-4 py-3 text-right tabular text-ink">{s.risk_score ?? "—"}</td>
                    <td className="px-4 py-3 text-ink-2">{formatDate(s.scan_date)}</td>
                    <td className="px-4 py-3">
                      <div className="flex justify-end gap-1">
                        <Button asChild size="icon" variant="ghost" aria-label="View result">
                          <Link to={`/results/${s.id}`}>
                            <Eye />
                          </Link>
                        </Button>
                        <Button asChild size="icon" variant="ghost" aria-label="Download report">
                          <a href={`/api/reports/${s.id}`} download>
                            <FileDown />
                          </a>
                        </Button>
                        <Button size="icon" variant="ghost" aria-label="Delete scan" onClick={() => remove(s.id)}>
                          <Trash2 />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="flex items-center justify-between border-t border-line px-4 py-3 text-xs text-ink-3">
            <span>
              {offset + 1}–{Math.min(offset + PAGE, data.total)} of {data.total}
            </span>
            <div className="flex gap-2">
              <Button size="sm" variant="outline" disabled={offset === 0} onClick={() => setOffset((o) => Math.max(0, o - PAGE))}>
                Previous
              </Button>
              <Button size="sm" variant="outline" disabled={offset + PAGE >= data.total} onClick={() => setOffset((o) => o + PAGE)}>
                Next
              </Button>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}
