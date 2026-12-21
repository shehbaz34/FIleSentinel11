import { Activity, ScanLine } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { EmptyState, Notice, PageHeader, Spinner, StatTile } from "@/components/common";
import { RiskBadge } from "@/components/risk";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api, ApiError, type Dashboard } from "@/lib/api";
import { formatDate, formatMs } from "@/lib/utils";

/* Risk levels are states, so they use the reserved status colours (paired with labels). */
const RISK_COLORS: Record<string, string> = {
  "Low Risk": "#0aac23",
  Suspicious: "#fbb315",
  "High Risk": "#dc3c3d",
  Inconclusive: "#8a94a8",
};
const RISK_ORDER = ["Low Risk", "Suspicious", "High Risk", "Inconclusive"];
const tooltipStyle = { background: "#16213a", border: "1px solid #2e3f63", borderRadius: 8, color: "#e8edf7" };

export default function DashboardPage() {
  const [d, setD] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .dashboard()
      .then(setD)
      .catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load dashboard"));
  }, []);

  if (error) return <Notice tone="error">{error}</Notice>;
  if (!d) return <Spinner label="Loading dashboard" />;

  const threat = RISK_ORDER.map((c) => ({
    classification: c,
    count: d.threat_distribution.find((t) => t.classification === c)?.count ?? 0,
  }));
  const formats = d.format_distribution.map((f) => ({ ...f, format: f.format === "text" ? "Pasted text" : f.format.toUpperCase() }));

  return (
    <div className="fade-up space-y-6">
      <PageHeader
        title="Dashboard"
        description="Live statistics from the scan database."
        actions={
          <Button asChild>
            <Link to="/scan">
              <ScanLine /> New scan
            </Link>
          </Button>
        }
      />
      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-7">
        <StatTile label="Total scans" value={d.total} hint={d.avg_scan_ms ? `avg ${formatMs(d.avg_scan_ms)}` : undefined} />
        <StatTile label="Low risk" value={d.low_risk} accent={RISK_COLORS["Low Risk"]} />
        <StatTile label="Suspicious" value={d.suspicious} accent={RISK_COLORS.Suspicious} />
        <StatTile label="High risk" value={d.high_risk} accent={RISK_COLORS["High Risk"]} />
        <StatTile label="Inconclusive" value={d.inconclusive} accent={RISK_COLORS.Inconclusive} />
        <StatTile label="Sanitized PDFs" value={d.sanitized_pdfs} />
        <StatTile label="Formats seen" value={d.format_distribution.length} />
      </div>

      {d.total === 0 ? (
        <Card>
          <EmptyState icon={<Activity className="size-8" />} title="No scans yet">
            Charts appear once files have been scanned. <Link to="/scan" className="text-accent">Scan a file</Link>
          </EmptyState>
        </Card>
      ) : (
        <>
          <div className="grid gap-6 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Threat distribution</CardTitle>
                <CardDescription>Number of scans per risk classification</CardDescription>
              </CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={threat} layout="vertical" margin={{ left: 10, right: 30 }}>
                    <CartesianGrid horizontal={false} />
                    <XAxis type="number" allowDecimals={false} tickLine={false} axisLine={false} />
                    <YAxis type="category" dataKey="classification" width={95} tickLine={false} axisLine={false} />
                    <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#ffffff08" }} />
                    <Bar dataKey="count" name="Scans" radius={4} isAnimationActive={false} label={{ position: "right", fill: "#a3b1cc", fontSize: 12 }}
                      shape={(props: unknown) => {
                        const p = props as { x: number; y: number; width: number; height: number; payload: { classification: string } };
                        return <rect x={p.x} y={p.y} width={Math.max(p.width, 0)} height={p.height} rx={4} fill={RISK_COLORS[p.payload.classification]} />;
                      }}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>File format distribution</CardTitle>
                <CardDescription>Detected format of scanned files</CardDescription>
              </CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={formats} margin={{ top: 16, right: 10 }}>
                    <CartesianGrid vertical={false} />
                    <XAxis dataKey="format" tickLine={false} axisLine={{ stroke: "#2e3f63" }} />
                    <YAxis allowDecimals={false} tickLine={false} axisLine={false} width={32} />
                    <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#ffffff08" }} />
                    <Bar dataKey="count" name="Scans" fill="#338ced" radius={[4, 4, 0, 0]} maxBarSize={48} isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
          </div>

          {d.trend.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>Scan activity</CardTitle>
                <CardDescription>Scans per day by classification (last 14 active days)</CardDescription>
              </CardHeader>
              <CardContent className="h-80">
                <div className="mb-2 flex flex-wrap gap-4 text-xs text-ink-2">
                  {RISK_ORDER.map((c) => (
                    <span key={c} className="inline-flex items-center gap-1.5">
                      <span className="size-2.5 rounded-sm" style={{ background: RISK_COLORS[c] }} aria-hidden /> {c}
                    </span>
                  ))}
                </div>
                <ResponsiveContainer width="100%" height="88%">
                  <BarChart data={d.trend} margin={{ right: 10 }}>
                    <CartesianGrid vertical={false} />
                    <XAxis dataKey="date" tickLine={false} axisLine={{ stroke: "#2e3f63" }} />
                    <YAxis allowDecimals={false} tickLine={false} axisLine={false} width={32} />
                    <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#ffffff08" }} />
                    {RISK_ORDER.map((c, i) => (
                      <Bar key={c} dataKey={c} stackId="a" fill={RISK_COLORS[c]} maxBarSize={40} isAnimationActive={false}
                        stroke="#111a2e" strokeWidth={2} radius={i === RISK_ORDER.length - 1 ? [4, 4, 0, 0] : 0} />
                    ))}
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
          )}

          <Card>
            <CardHeader>
              <CardTitle>Recent scans</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="divide-y divide-line/60">
                {d.recent.map((s) => (
                  <li key={s.id}>
                    <Link to={`/results/${s.id}`} className="flex items-center justify-between gap-3 py-2.5 hover:text-accent">
                      <span className="min-w-0">
                        <span className="block truncate text-sm font-medium text-ink">{s.filename}</span>
                        <span className="text-xs text-ink-3">
                          {s.file_format.toUpperCase()} · {formatDate(s.scan_date)}
                        </span>
                      </span>
                      <span className="flex items-center gap-3">
                        <span className="tabular text-sm text-ink-2">{s.risk_score ?? "—"}</span>
                        <RiskBadge value={s.classification} />
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
