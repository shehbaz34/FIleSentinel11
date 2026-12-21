import { ArrowRight, CheckCircle2, Download, FileCheck2, Loader2, Sparkles, TriangleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Notice, PageHeader, Spinner } from "@/components/common";
import { RiskBadge, RiskGauge, SeverityPill } from "@/components/risk";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api, ApiError, type SanitizeElement, type SanitizeResult, type ScanDetail, type ScanSummary } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { ScanPanel } from "./ScannerPage";

type Preview = { scan: ScanDetail; elements: SanitizeElement[]; available: boolean; unavailable_reason: string | null; warnings: string[] };

function Toggle({ checked, onChange, label, count }: { checked: boolean; onChange: (v: boolean) => void; label: string; count: number }) {
  return (
    <label className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-line bg-surface-2/60 px-3 py-2.5 hover:border-line-strong">
      <span className="flex items-center gap-3">
        <input type="checkbox" className="size-4 accent-[#3b8cf0]" checked={checked} onChange={(e) => onChange(e.target.checked)} />
        <span className="text-sm text-ink">{label}</span>
      </span>
      <span className={`text-xs tabular ${count > 0 ? "font-semibold text-risk-suspicious" : "text-ink-3"}`}>
        {count > 0 ? `${count} found` : "none found"}
      </span>
    </label>
  );
}

function SanitizeWorkspace({ id }: { id: string }) {
  const [prev, setPrev] = useState<Preview | null>(null);
  const [opts, setOpts] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SanitizeResult | null>(null);

  useEffect(() => {
    api
      .sanitizePreview(id)
      .then((p) => {
        setPrev(p);
        setOpts(Object.fromEntries(p.elements.map((e) => [e.key, e.key !== "remove_external_links"])));
      })
      .catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load"));
  }, [id]);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setResult(await api.sanitize(id, opts));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Sanitization failed");
    } finally {
      setBusy(false);
    }
  };

  if (error && !prev) return <Notice tone="error">{error}</Notice>;
  if (!prev) return <Spinner />;
  const scan = prev.scan;
  const original = scan.result;

  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-[1fr_1fr]">
        <Card>
          <CardHeader>
            <CardTitle>Original PDF analysis</CardTitle>
            <CardDescription className="truncate">{scan.filename}</CardDescription>
          </CardHeader>
          <CardContent>
            <RiskGauge score={original.risk.score} classification={original.risk.classification} />
            <ul className="mt-4 space-y-1.5">
              {original.indicators.filter((i) => i.severity !== "info").map((i, k) => (
                <li key={k} className="flex items-center justify-between gap-2 text-sm">
                  <span className="text-ink-2">{i.title}</span>
                  <SeverityPill severity={i.severity} />
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Sanitization options</CardTitle>
            <CardDescription>Detected sanitizable elements in this document</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {prev.elements.map((e) => (
              <Toggle key={e.key} label={e.label} count={e.count} checked={!!opts[e.key]} onChange={(v) => setOpts((o) => ({ ...o, [e.key]: v }))} />
            ))}
            <Notice tone="warning" title="Before you sanitize" className="mt-3">
              <ul className="list-disc space-y-0.5 pl-4">
                {prev.warnings.map((w) => <li key={w}>{w}</li>)}
              </ul>
            </Notice>
            {!prev.available && <Notice tone="error">{prev.unavailable_reason}</Notice>}
            {error && <Notice tone="error">{error}</Notice>}
            <Button size="lg" className="mt-2 w-full" disabled={!prev.available || busy} onClick={run}>
              {busy ? <Loader2 className="animate-spin" /> : <Sparkles />} Create sanitized copy
            </Button>
          </CardContent>
        </Card>
      </div>

      {result && (
        <Card className="fade-up">
          <CardHeader className="sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle className="flex items-center gap-2">
                {result.status === "success" ? <CheckCircle2 className="size-5 text-risk-low" /> : <TriangleAlert className="size-5 text-risk-suspicious" />}
                Sanitization {result.status === "success" ? "completed" : "partially completed"}
              </CardTitle>
              <CardDescription>The sanitized copy was rescanned with the same analysis pipeline.</CardDescription>
            </div>
            <Button asChild size="lg">
              <a href={result.download_url} download>
                <Download /> Download sanitized PDF
              </a>
            </Button>
          </CardHeader>
          <CardContent className="space-y-6">
            <div className="grid items-center gap-4 sm:grid-cols-[1fr_auto_1fr]">
              <div className="rounded-xl border border-line bg-surface-2/60 p-4 text-center">
                <p className="text-xs uppercase tracking-wide text-ink-3">Before</p>
                <p className="text-4xl font-bold tabular text-ink">{Math.round(result.original_score ?? 0)}</p>
                <RiskBadge value={result.original_classification} />
              </div>
              <ArrowRight className="mx-auto size-6 text-ink-3" aria-hidden />
              <div className="rounded-xl border border-line bg-surface-2/60 p-4 text-center">
                <p className="text-xs uppercase tracking-wide text-ink-3">After</p>
                <p className="text-4xl font-bold tabular text-ink">{Math.round(result.sanitized_score ?? 0)}</p>
                <RiskBadge value={result.sanitized_classification} />
              </div>
            </div>
            <div className="grid gap-6 md:grid-cols-2">
              <div>
                <p className="mb-2 text-sm font-medium text-ink">Removed elements</p>
                {result.removed.length ? (
                  <ul className="space-y-1">
                    {result.removed.map((r) => (
                      <li key={r} className="flex items-center gap-2 text-sm text-ink-2"><CheckCircle2 className="size-4 text-risk-low" /> {r}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm text-ink-2">Nothing needed removing with the selected options.</p>
                )}
                {result.details.indicators_remaining.length > 0 && (
                  <>
                    <p className="mb-2 mt-4 text-sm font-medium text-ink">Indicators still present</p>
                    <ul className="space-y-1">
                      {result.details.indicators_remaining.map((i) => (
                        <li key={i.id} className="flex items-center justify-between text-sm text-ink-2">{i.title} <SeverityPill severity={i.severity} /></li>
                      ))}
                    </ul>
                  </>
                )}
              </div>
              <div>
                <p className="mb-2 flex items-center gap-2 text-sm font-medium text-ink"><FileCheck2 className="size-4 text-accent" /> Content preservation</p>
                <dl className="space-y-1 text-sm text-ink-2">
                  <div className="flex justify-between"><dt>Pages</dt><dd className="tabular text-ink">{result.details.pages_before} → {result.details.pages_after}</dd></div>
                  <div className="flex justify-between"><dt>Extracted-text similarity</dt><dd className="tabular text-ink">{(result.details.text_similarity * 100).toFixed(1)}%</dd></div>
                  <div className="flex justify-between"><dt>Readable content preserved</dt><dd className="text-ink">{result.details.content_preserved ? "Yes" : "Check manually"}</dd></div>
                  <div className="flex justify-between"><dt>SHA-256 (sanitized)</dt><dd className="max-w-[60%] truncate font-mono text-xs text-ink">{result.sanitized_sha256}</dd></div>
                </dl>
              </div>
            </div>
            <Notice tone="warning">Sanitization reduces risk but cannot guarantee complete safety. Open the copy with a PDF reader that has JavaScript disabled.</Notice>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

export default function SanitizePage() {
  const { id } = useParams();
  const [pdfs, setPdfs] = useState<ScanSummary[]>([]);
  useEffect(() => {
    if (!id) api.history({ file_format: "pdf", limit: 10 }).then((d) => setPdfs(d.items)).catch(() => undefined);
  }, [id]);

  return (
    <div className="fade-up">
      <PageHeader
        title="Intelligent PDF Sanitization"
        description="Remove scripts, automatic actions, launch actions and embedded files from a PDF, then compare the risk before and after. The original file is never modified."
      />
      {id ? (
        <SanitizeWorkspace key={id} id={id} />
      ) : (
        <div className="grid gap-6 lg:grid-cols-[1fr_360px]">
          <Card>
            <CardContent className="pt-5">
              <p className="mb-3 text-sm text-ink-2">Upload a PDF to analyse it first; you will then be able to sanitize it.</p>
              <ScanPanel resultPath={(sid) => `/sanitize/${sid}`} />
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle>Recent PDF scans</CardTitle></CardHeader>
            <CardContent>
              {pdfs.length === 0 ? <p className="text-sm text-ink-2">No PDFs scanned yet.</p> : (
                <ul className="divide-y divide-line/60">
                  {pdfs.map((s) => (
                    <li key={s.id}>
                      <Link to={`/sanitize/${s.id}`} className="flex items-center justify-between gap-2 py-2 text-sm hover:text-accent">
                        <span className="min-w-0">
                          <span className="block truncate text-ink">{s.filename}</span>
                          <span className="text-xs text-ink-3">{formatDate(s.scan_date)}{s.sanitized ? " · sanitized" : ""}</span>
                        </span>
                        <RiskBadge value={s.classification} />
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-3 text-xs text-ink-3">Originals are kept for 15 minutes after upload so they can be sanitized.</p>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
