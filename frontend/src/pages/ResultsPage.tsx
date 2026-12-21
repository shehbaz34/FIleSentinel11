import {
  ArrowLeft,
  Binary,
  BrainCircuit,
  Check,
  Copy,
  FileDown,
  Fingerprint,
  Lightbulb,
  ListChecks,
  ScanSearch,
  Sparkles,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ContributionChart } from "@/components/ContributionChart";
import { EmptyState, KeyValue, Notice, Spinner } from "@/components/common";
import { RiskBadge, RiskGauge, SeverityPill } from "@/components/risk";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api, ApiError, type Indicator, type ScanDetail } from "@/lib/api";
import { formatBytes, formatDate, formatMs, pct } from "@/lib/utils";

const SOURCE_LABEL: Record<Indicator["source"], string> = {
  structure: "Structure",
  yara: "Signature",
  ml: "Machine learning",
  context: "Context",
  url: "Link analysis",
  privacy: "Privacy context",
};

function CopyHash({ value }: { value: string }) {
  const [done, setDone] = useState(false);
  return (
    <span className="flex items-start gap-2">
      <span className="break-all">{value}</span>
      <button
        className="shrink-0 rounded p-1 text-ink-3 hover:bg-surface-3 hover:text-ink"
        aria-label="Copy SHA-256"
        onClick={() => {
          navigator.clipboard?.writeText(value);
          setDone(true);
          setTimeout(() => setDone(false), 1200);
        }}
      >
        {done ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
      </button>
    </span>
  );
}

export function IndicatorList({ items }: { items: Indicator[] }) {
  const visible = items.filter((i) => i.severity !== "info");
  const info = items.filter((i) => i.severity === "info");
  if (!items.length)
    return <EmptyState icon={<ListChecks className="size-8" />} title="No threat indicators detected" />;
  return (
    <div className="space-y-2">
      {[...visible, ...info].map((i, idx) => (
        <div key={`${i.id}-${idx}`} className="rounded-lg border border-line bg-surface-2/60 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="font-medium text-ink">
              {i.title}
              {i.count != null && i.count > 1 && <span className="ml-1.5 text-xs text-ink-3">×{i.count}</span>}
            </p>
            <div className="flex items-center gap-3">
              <Badge variant="muted">{SOURCE_LABEL[i.source] ?? i.source}</Badge>
              <SeverityPill severity={i.severity} />
            </div>
          </div>
          <p className="mt-1 text-sm text-ink-2">{i.description}</p>
          {i.evidence && (
            <pre className="mt-2 max-h-28 overflow-auto rounded-md bg-page/70 p-2 font-mono text-xs whitespace-pre-wrap break-all text-ink-2">
              {i.evidence}
            </pre>
          )}
        </div>
      ))}
    </div>
  );
}

function MlCard({ scan }: { scan: ScanDetail }) {
  const ml = scan.result.ml;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <BrainCircuit className="size-4 text-accent" /> Machine-learning prediction
        </CardTitle>
        {ml.predicted && (
          <CardDescription>
            {ml.algorithm} · model {ml.version} · {formatMs(ml.inference_ms)}
          </CardDescription>
        )}
      </CardHeader>
      <CardContent>
        {!ml.applicable && <Notice>{ml.reason}</Notice>}
        {ml.applicable && !ml.available && (
          <Notice tone="warning" title="Model unavailable">
            {ml.reason ?? "No trained model is installed for this format."} The result above is based on signatures and
            structural analysis only.
          </Notice>
        )}
        {ml.available && !ml.predicted && <Notice>{ml.reason}</Notice>}
        {ml.predicted && ml.probability != null && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-end gap-6">
              <div>
                <p className="text-xs uppercase tracking-wide text-ink-3">Predicted class</p>
                <p className="text-xl font-semibold capitalize text-ink">{ml.label}</p>
              </div>
              <div>
                <p className="text-xs uppercase tracking-wide text-ink-3">Model probability (malicious class)</p>
                <p className="text-xl font-semibold tabular text-ink">{pct(ml.probability)}</p>
              </div>
              <div>
                <p className="text-xs uppercase tracking-wide text-ink-3">Decision threshold</p>
                <p className="text-xl font-semibold tabular text-ink">{pct(ml.threshold, 0)}</p>
              </div>
            </div>
            {ml.missing_features && ml.missing_features.length > 0 && (
              <Notice tone="warning">
                {ml.missing_features.length} feature(s) could not be extracted and were set to the dataset's missing value.
              </Notice>
            )}
            <div>
              <p className="mb-2 text-sm font-medium text-ink">Why the model decided this</p>
              <p className="mb-3 text-xs text-ink-3">
                {ml.explanation?.method} — contributions in {ml.explanation?.output_space} units, relative to the model's
                average prediction.
              </p>
              {ml.explanation?.contributions?.length ? (
                <ContributionChart data={ml.explanation.contributions} riskLabel={scan.file_format === "txt" ? "scam" : "malicious"} />
              ) : (
                <p className="text-sm text-ink-2">{ml.explanation?.error ?? "No feature contributions available."}</p>
              )}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

type Child = {
  name: string;
  size?: number;
  format?: string | null;
  detected_format?: string;
  skipped?: string;
  double_extension?: boolean;
  risk?: { score: number | null; classification: string } | null;
  indicators?: Indicator[];
};

function ChildrenTable({ items, kind }: { items: Child[]; kind: string }) {
  if (!items.length) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{kind === "eml" ? "Attachments" : "Archive contents"}</CardTitle>
        <CardDescription>Each item was analysed separately in memory-safe temporary storage and never opened or run.</CardDescription>
      </CardHeader>
      <CardContent className="overflow-x-auto">
        <table className="w-full min-w-[560px] text-sm">
          <thead className="text-left text-xs uppercase tracking-wide text-ink-3">
            <tr>
              <th className="py-2 pr-3 font-medium">Name</th>
              <th className="py-2 pr-3 font-medium">Detected type</th>
              <th className="py-2 pr-3 font-medium">Size</th>
              <th className="py-2 font-medium">Result</th>
            </tr>
          </thead>
          <tbody>
            {items.map((c, i) => (
              <tr key={i} className="border-t border-line/60 align-top">
                <td className="py-2.5 pr-3">
                  <span className="break-all font-mono text-xs text-ink">{c.name}</span>
                  {c.indicators?.filter((x) => x.severity !== "info").slice(0, 3).map((x) => (
                    <span key={x.id} className="mt-1 block text-xs text-ink-3">• {x.title}</span>
                  ))}
                </td>
                <td className="py-2.5 pr-3 text-ink-2">{(c.format ?? c.detected_format ?? "unknown").toUpperCase()}</td>
                <td className="py-2.5 pr-3 tabular text-ink-2">{c.size != null ? formatBytes(c.size) : "—"}</td>
                <td className="py-2.5">
                  {c.risk ? (
                    <span className="flex items-center gap-2">
                      <RiskBadge value={c.risk.classification as ScanDetail["classification"]} />
                      <span className="tabular text-xs text-ink-3">{c.risk.score != null ? Math.round(c.risk.score) : ""}</span>
                    </span>
                  ) : (
                    <span className="text-xs text-ink-3">Not analysed: {c.skipped ?? "unsupported type"}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </CardContent>
    </Card>
  );
}

function MetaCard({ title, rows }: { title: string; rows: Array<[string, unknown]> }) {
  const shown = rows.filter(([, v]) => v !== undefined && v !== null && v !== "" && !(Array.isArray(v) && v.length === 0));
  if (!shown.length) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent>
        <dl>
          {shown.map(([k, v]) => (
            <KeyValue key={k} label={k}>
              {Array.isArray(v) ? v.slice(0, 12).map(String).join(", ") + (v.length > 12 ? ` (+${v.length - 12} more)` : "") : typeof v === "boolean" ? (v ? "Yes" : "No") : String(v)}
            </KeyValue>
          ))}
        </dl>
      </CardContent>
    </Card>
  );
}

function FormatDetails({ scan }: { scan: ScanDetail }) {
  const m = scan.result.metadata as Record<string, any>;
  switch (scan.file_format) {
    case "exe":
      return (
        <MetaCard
          title="Executable details"
          rows={[
            ["Machine", m.machine], ["Type", m.type], ["Subsystem", m.subsystem], ["Compile time", m.compile_time],
            ["Embedded signature", m.signed], [".NET assembly", m.dotnet], ["Imphash", m.imphash],
            ["Sections", (m.sections ?? []).map((x: any) => `${x.name} (entropy ${Number(x.entropy).toFixed(2)})`)],
            ["Imported DLLs", m.imported_dlls], ["Suspicious imports", m.suspicious_imports],
          ]}
        />
      );
    case "eml":
      return (
        <MetaCard
          title="E-mail headers"
          rows={[
            ["From", m.from], ["Reply-To", m.reply_to], ["Return-Path", m.return_path], ["To", m.to], ["Subject", m.subject],
            ["Date", m.date], ["SPF / DKIM / DMARC", m.authentication_results && typeof m.authentication_results === "object" ? Object.entries(m.authentication_results).map(([k, v]) => `${k}: ${v}`).join(" · ") : m.authentication_results],
            ["Received hops", m.received_hops], ["Language", m.language?.name],
          ]}
        />
      );
    case "docx":
      return (
        <MetaCard
          title="Document details"
          rows={[
            ["VBA macro project", m.has_vba_project], ["External relationships", (m.external_relationships ?? []).map((x: any) => x.target)],
            ["Embedded objects", m.embeddings?.length], ["ActiveX parts", m.activex_parts?.length], ["Words (approx.)", m.word_count],
          ]}
        />
      );
    case "zip":
      return (
        <MetaCard
          title="Archive details"
          rows={[
            ["Members", m.members], ["Uncompressed size", m.total_uncompressed != null ? formatBytes(m.total_uncompressed) : undefined],
            ["Compression ratio", m.compression_ratio != null ? `${Number(m.compression_ratio).toFixed(1)}×` : undefined],
          ]}
        />
      );
    case "apk":
      return (
        <Card>
          <CardHeader>
            <CardTitle>Android app</CardTitle>
            <CardDescription>{String(m.app_name ?? "")} · {String(m.package ?? "")}</CardDescription>
          </CardHeader>
          <CardContent>
            <Button asChild variant="secondary">
              <Link to={`/apk/${scan.id}`}>Open contextual permission analysis</Link>
            </Button>
          </CardContent>
        </Card>
      );
    default:
      return null;
  }
}

function PdfDetails({ meta }: { meta: ScanDetail["result"]["metadata"] }) {
  const counts = (meta.keyword_counts ?? {}) as Record<string, number>;
  const js = (meta.javascript_snippets ?? []) as string[];
  const urls = meta.urls ?? [];
  const nonZero = Object.entries(counts).filter(([, v]) => v > 0);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Binary className="size-4 text-accent" /> PDF structure
        </CardTitle>
        <CardDescription>
          PDF {String(meta.pdf_version ?? "?")} · {String(meta.pages ?? "?")} page(s) · {String(meta.objects ?? "?")} objects
          {meta.producer ? ` · produced by ${String(meta.producer)}` : ""}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div>
          <p className="mb-2 text-sm font-medium text-ink">PDF keyword counts (PDFiD-compatible)</p>
          <div className="flex flex-wrap gap-1.5">
            {nonZero.map(([k, v]) => (
              <span key={k} className="rounded-md border border-line bg-surface-2 px-2 py-1 font-mono text-xs text-ink-2">
                {k} <span className="text-ink">{v}</span>
              </span>
            ))}
          </div>
        </div>
        {js.length > 0 && (
          <div>
            <p className="mb-2 text-sm font-medium text-ink">JavaScript found ({js.length})</p>
            {js.map((s, i) => (
              <pre key={i} className="mb-2 max-h-32 overflow-auto rounded-md bg-page/70 p-2 font-mono text-xs whitespace-pre-wrap break-all text-ink-2">
                {s}
              </pre>
            ))}
            <p className="text-xs text-ink-3">Shown as text only — never executed.</p>
          </div>
        )}
        {urls.length > 0 && (
          <div>
            <p className="mb-2 text-sm font-medium text-ink">Links ({urls.length}) — analysed, never visited</p>
            <div className="space-y-1.5">
              {urls.slice(0, 15).map((u) => (
                <div key={u.url} className="rounded-md border border-line bg-surface-2/60 p-2 text-xs">
                  <p className="break-all font-mono text-ink">{u.url}</p>
                  {u.reasons.length > 0 && <p className="mt-1 text-ink-2">{u.reasons.join(" · ")}</p>}
                </div>
              ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export default function ResultsPage() {
  const { id } = useParams();
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    api
      .scan(id)
      .then(setScan)
      .catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load scan"));
  }, [id]);

  if (error) return <Notice tone="error" title="Could not load result">{error}</Notice>;
  if (!scan) return <Spinner label="Loading scan result" />;
  if (scan.status !== "complete" && scan.status !== "failed") return <Spinner label="Scan still running" />;

  const r = scan.result;
  if (scan.status === "failed" || !r?.risk) {
    return (
      <Notice tone="error" title="Analysis failed — Inconclusive">
        {scan.error ?? "The file could not be analysed."} Do not assume the file is safe.
      </Notice>
    );
  }

  return (
    <div className="fade-up space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <Link to="/scan" className="mb-2 inline-flex items-center gap-1 text-sm text-ink-3 hover:text-ink">
            <ArrowLeft className="size-4" /> New scan
          </Link>
          <h1 className="truncate text-2xl font-semibold tracking-tight text-ink">{scan.filename}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <RiskBadge value={scan.classification} />
            <Badge variant="outline">{scan.file_format.toUpperCase()}</Badge>
            <span className="text-xs text-ink-3">Scanned {formatDate(scan.scan_date)}</span>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {scan.sanitizable && (
            <Button asChild variant="secondary">
              <Link to={`/sanitize/${scan.id}`}>
                <Sparkles /> Sanitize PDF
              </Link>
            </Button>
          )}
          <Button asChild>
            <a href={`/api/reports/${scan.id}`} download>
              <FileDown /> Download report
            </a>
          </Button>
        </div>
      </div>

      {scan.classification === "Low Risk" && (
        <Notice>No significant threats were detected, but a low-risk result is not a guarantee that the file is safe.</Notice>
      )}

      <div className="grid gap-6 lg:grid-cols-[360px_1fr]">
        <div className="space-y-6">
          <Card>
            <CardContent className="pt-6">
              <RiskGauge score={r.risk.score} classification={r.risk.classification} />
              <div className="mt-5 space-y-2">
                <p className="text-xs font-medium uppercase tracking-wide text-ink-3">Score components</p>
                {Object.entries(r.risk.components).map(([k, c]) => (
                  <div key={k} className="text-sm">
                    <div className="mb-1 flex justify-between text-ink-2">
                      <span className="capitalize">{k === "ml" ? "Machine learning" : k}</span>
                      <span className="tabular text-ink">
                        {c.score.toFixed(0)} <span className="text-ink-3">· weight {Math.round(c.weight * 100)}%</span>
                      </span>
                    </div>
                    <div className="h-1.5 rounded-full bg-surface-3">
                      <div className="h-full rounded-full bg-accent" style={{ width: `${c.score}%` }} />
                    </div>
                  </div>
                ))}
                <p className="pt-2 text-xs text-ink-3">
                  Confidence: <span className="text-ink-2">{r.risk.confidence}</span>. {r.risk.note}
                </p>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Fingerprint className="size-4 text-accent" /> File information
              </CardTitle>
            </CardHeader>
            <CardContent>
              <dl>
                <KeyValue label="Filename">{scan.filename}</KeyValue>
                <KeyValue label="Actual format">
                  {scan.file_format.toUpperCase()}
                  {r.file_type_detail && <span className="block text-xs text-ink-3">{r.file_type_detail}</span>}
                </KeyValue>
                <KeyValue label="Extension">.{scan.declared_extension || "(none)"}</KeyValue>
                <KeyValue label="Size">{formatBytes(scan.file_size)}</KeyValue>
                <KeyValue label="SHA-256" mono>
                  <CopyHash value={scan.sha256} />
                </KeyValue>
                <KeyValue label="Scan duration">{formatMs(scan.scan_duration_ms)}</KeyValue>
                <KeyValue label="Model">{scan.model_version ?? "none"}</KeyValue>
              </dl>
            </CardContent>
          </Card>
        </div>

        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Lightbulb className="size-4 text-accent" /> Why this classification
              </CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="list-disc space-y-1 pl-5 text-sm text-ink-2">
                {r.risk.explanation.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
              {r.errors.length > 0 && (
                <Notice tone="warning" title="Analysis limitations" className="mt-4">
                  <ul className="list-disc pl-4">
                    {r.errors.map((e, i) => (
                      <li key={i}>{e}</li>
                    ))}
                  </ul>
                </Notice>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <ScanSearch className="size-4 text-accent" /> Detected threat indicators
              </CardTitle>
              <CardDescription>{r.indicators.filter((i) => i.severity !== "info").length} of concern · {r.indicators.length} total</CardDescription>
            </CardHeader>
            <CardContent>
              <IndicatorList items={r.indicators} />
            </CardContent>
          </Card>

          <MlCard scan={scan} />

          <Card>
            <CardHeader>
              <CardTitle>Signature-based detection (YARA)</CardTitle>
            </CardHeader>
            <CardContent>
              {r.yara_matches.length === 0 ? (
                <p className="text-sm text-ink-2">No signatures matched.</p>
              ) : (
                <ul className="space-y-2">
                  {r.yara_matches.map((m) => (
                    <li key={m.rule} className="flex items-start justify-between gap-3 rounded-lg border border-line bg-surface-2/60 p-3">
                      <div>
                        <p className="font-mono text-sm text-ink">{m.rule}</p>
                        <p className="text-sm text-ink-2">{m.description}</p>
                      </div>
                      <SeverityPill severity={m.severity} />
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>

          {scan.file_format === "pdf" && <PdfDetails meta={r.metadata} />}
          <FormatDetails scan={scan} />
          <ChildrenTable items={(r.children ?? []) as Child[]} kind={scan.file_format} />

          <Card>
            <CardHeader>
              <CardTitle>Security recommendations</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="space-y-2">
                {r.recommendations.map((t, i) => (
                  <li key={i} className="flex gap-2 text-sm text-ink-2">
                    <Check className="mt-0.5 size-4 shrink-0 text-accent" /> {t}
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
