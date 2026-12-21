import { Loader2, ShieldCheck, Smartphone } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { KeyValue, Notice, PageHeader, Spinner } from "@/components/common";
import { RiskBadge, RiskGauge } from "@/components/risk";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select } from "@/components/ui/input";
import { api, ApiError, type ApkContext, type PermissionRow, type ScanDetail, type ScanSummary } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { IndicatorList } from "./ResultsPage";
import { ScanPanel } from "./ScannerPage";

/* Permission classes are ordered states; colours are paired with text labels everywhere. */
const CLASS_STYLE: Record<PermissionRow["classification"], string> = {
  "Contextually suspicious": "#dc3c3d",
  "Potentially unnecessary": "#f18a59",
  Sensitive: "#fbb315",
  Unknown: "#8a94a8",
  Expected: "#0aac23",
};
const ORDER: PermissionRow["classification"][] = ["Contextually suspicious", "Potentially unnecessary", "Sensitive", "Unknown", "Expected"];

function PrivacyMeter({ ctx }: { ctx: ApkContext }) {
  const color = ctx.privacy_level === "High" ? "#dc3c3d" : ctx.privacy_level === "Medium" ? "#fbb315" : "#0aac23";
  return (
    <div>
      <div className="flex items-end justify-between">
        <p className="text-4xl font-bold tabular text-ink">{Math.round(ctx.privacy_score)}</p>
        <p className="text-sm font-medium text-ink">{ctx.privacy_level} privacy risk</p>
      </div>
      <div className="mt-2 h-2 rounded-full bg-surface-3" role="meter" aria-valuenow={ctx.privacy_score} aria-valuemin={0} aria-valuemax={100} aria-label="Contextual privacy risk score">
        <div className="h-full rounded-full" style={{ width: `${Math.max(ctx.privacy_score, 1)}%`, background: color }} />
      </div>
      <div className="mt-4 space-y-1.5">
        {ORDER.map((c) => (
          <div key={c} className="flex items-center justify-between text-sm">
            <span className="flex items-center gap-2 text-ink-2">
              <span className="size-2.5 rounded-sm" style={{ background: CLASS_STYLE[c] }} aria-hidden /> {c}
            </span>
            <span className="tabular text-ink">{ctx.counts[c] ?? 0}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function ApkResult({ id }: { id: string }) {
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.scan(id).then(setScan).catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load"));
  }, [id]);

  const changeCategory = useCallback(
    async (cat: string) => {
      setBusy(true);
      try {
        setScan(await api.apkContext(id, cat));
      } catch (e) {
        setError(e instanceof ApiError ? e.message : "Could not update category");
      } finally {
        setBusy(false);
      }
    },
    [id],
  );

  if (error) return <Notice tone="error">{error}</Notice>;
  if (!scan) return <Spinner />;
  if (scan.file_format !== "apk")
    return <Notice tone="warning">This scan is not an APK. <Link to={`/results/${id}`} className="text-accent">View the general result</Link>.</Notice>;
  const r = scan.result;
  const m = r.metadata as Record<string, unknown>;
  const ctx = m.context as ApkContext | undefined;
  const malwareInds = r.indicators.filter((i) => i.source !== "privacy");

  return (
    <div className="space-y-6">
      {!r.analysis_complete && <Notice tone="warning" title="Analysis incomplete">{r.errors.join(" ")}</Notice>}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><Smartphone className="size-4 text-accent" /> Application</CardTitle>
          </CardHeader>
          <CardContent>
            <dl>
              <KeyValue label="App name">{String(m.app_name || "—")}</KeyValue>
              <KeyValue label="Package" mono>{String(m.package || "—")}</KeyValue>
              <KeyValue label="Version">{String(m.version_name ?? "—")} ({String(m.version_code ?? "—")})</KeyValue>
              <KeyValue label="SDK">min {String(m.min_sdk ?? "?")} · target {String(m.target_sdk ?? "?")}</KeyValue>
              <KeyValue label="Signed">{m.signed ? "Yes" : "No"}</KeyValue>
              <KeyValue label="Components">
                {String(m.activities)} activities · {String(m.services)} services · {String(m.receivers)} receivers
              </KeyValue>
            </dl>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Contextual privacy risk</CardTitle>
            <CardDescription>How well the permissions fit the app's purpose</CardDescription>
          </CardHeader>
          <CardContent>{ctx ? <PrivacyMeter ctx={ctx} /> : <p className="text-sm text-ink-2">Not available.</p>}</CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Malware risk assessment</CardTitle>
            <CardDescription>Separate from privacy: code, signature and structure evidence</CardDescription>
          </CardHeader>
          <CardContent>
            <RiskGauge score={r.risk.score} classification={r.risk.classification} />
            <p className="mt-3 text-center text-xs text-ink-3">
              ML model: {r.ml.predicted ? `${r.ml.algorithm} (${(r.ml.probability! * 100).toFixed(1)}%)` : "not available (no trained APK model)"}
            </p>
          </CardContent>
        </Card>
      </div>

      {ctx && (
        <Card>
          <CardHeader className="sm:flex-row sm:items-end sm:justify-between">
            <div>
              <CardTitle>Permission analysis</CardTitle>
              <CardDescription>
                Category: <span className="text-ink">{ctx.category_label}</span> ({ctx.category_source}
                {ctx.category_keywords.length ? `: ${ctx.category_keywords.join(", ")}` : ""})
              </CardDescription>
            </div>
            <label className="flex items-center gap-2 text-sm text-ink-2">
              {busy && <Loader2 className="size-4 animate-spin" />}
              App category
              <Select value={ctx.category ?? ""} onChange={(e) => changeCategory(e.target.value)} disabled={busy} aria-label="App category">
                {!ctx.category && <option value="">Unknown — choose…</option>}
                {Object.entries(ctx.available_categories).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </Select>
            </label>
          </CardHeader>
          <CardContent>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-sm">
                <thead className="text-left text-xs uppercase tracking-wide text-ink-3">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Permission</th>
                    <th className="py-2 pr-3 font-medium">Classification</th>
                    <th className="py-2 pr-3 font-medium">Group</th>
                    <th className="py-2 font-medium">Explanation</th>
                  </tr>
                </thead>
                <tbody>
                  {ctx.permissions.map((p) => (
                    <tr key={p.permission} className="border-t border-line/60 align-top">
                      <td className="py-2.5 pr-3 font-mono text-xs text-ink">{p.short_name}</td>
                      <td className="py-2.5 pr-3">
                        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-ink">
                          <span className="size-2.5 rounded-sm" style={{ background: CLASS_STYLE[p.classification] }} aria-hidden />
                          {p.classification}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 text-ink-2">{p.group}</td>
                      <td className="py-2.5 text-ink-2">{p.explanation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Notice className="mt-4">{ctx.note}</Notice>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Security explanations (malware indicators)</CardTitle>
        </CardHeader>
        <CardContent>
          <IndicatorList items={malwareInds} />
        </CardContent>
      </Card>
      <div className="flex flex-wrap gap-2">
        <Button asChild variant="secondary"><Link to={`/results/${id}`}>Full scan result</Link></Button>
        <Button asChild><a href={`/api/reports/${id}`} download>Download report</a></Button>
      </div>
    </div>
  );
}

export default function ApkPage() {
  const { id } = useParams();
  const [recent, setRecent] = useState<ScanSummary[]>([]);
  useEffect(() => {
    if (!id) api.history({ file_format: "apk", limit: 8 }).then((d) => setRecent(d.items)).catch(() => undefined);
  }, [id]);

  return (
    <div className="fade-up">
      <PageHeader
        title="APK Security Analysis"
        description="Context-aware permission analysis: checks whether an Android app's permissions fit what the app claims to be. The APK is never installed or run."
        actions={id ? <Button asChild variant="outline"><Link to="/apk">Analyse another APK</Link></Button> : undefined}
      />
      {id ? (
        <ApkResult key={id} id={id} />
      ) : (
        <div className="grid gap-6 lg:grid-cols-[1fr_360px]">
          <Card>
            <CardContent className="pt-5">
              <ScanPanel resultPath={(sid) => `/apk/${sid}`} />
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle>Recent APK scans</CardTitle></CardHeader>
            <CardContent>
              {recent.length === 0 ? (
                <p className="flex items-center gap-2 text-sm text-ink-2"><ShieldCheck className="size-4" /> No APKs scanned yet. Demo APKs are in demo_files/.</p>
              ) : (
                <ul className="divide-y divide-line/60">
                  {recent.map((s) => (
                    <li key={s.id}>
                      <Link to={`/apk/${s.id}`} className="flex items-center justify-between gap-2 py-2 text-sm hover:text-accent">
                        <span className="min-w-0">
                          <span className="block truncate text-ink">{s.filename}</span>
                          <span className="text-xs text-ink-3">{formatDate(s.scan_date)}</span>
                        </span>
                        <RiskBadge value={s.classification} />
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-3 text-xs text-ink-3"><Badge variant="outline">Note</Badge> Privacy risk and malware risk are reported separately.</p>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
