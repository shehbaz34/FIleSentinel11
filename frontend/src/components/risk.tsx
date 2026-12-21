import { ShieldAlert, ShieldCheck, ShieldQuestion, ShieldX } from "lucide-react";
import type { Classification, Severity } from "@/lib/api";
import { cn } from "@/lib/utils";

/** Risk levels always combine colour + icon + text label (never colour alone). */
export const RISK_META: Record<Classification, { color: string; Icon: typeof ShieldCheck; short: string }> = {
  "Low Risk": { color: "var(--color-risk-low)", Icon: ShieldCheck, short: "Low" },
  Suspicious: { color: "var(--color-risk-suspicious)", Icon: ShieldAlert, short: "Suspicious" },
  "High Risk": { color: "var(--color-risk-high)", Icon: ShieldX, short: "High" },
  Inconclusive: { color: "var(--color-risk-inconclusive)", Icon: ShieldQuestion, short: "Inconclusive" },
};

export function RiskBadge({ value, className }: { value: Classification | null; className?: string }) {
  if (!value) return <span className="text-xs text-ink-3">Pending</span>;
  const { color, Icon } = RISK_META[value];
  return (
    <span
      className={cn("inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium text-ink", className)}
      style={{ borderColor: `color-mix(in srgb, ${color} 45%, transparent)`, background: `color-mix(in srgb, ${color} 14%, transparent)` }}
    >
      <Icon className="size-3.5" style={{ color }} aria-hidden />
      {value}
    </span>
  );
}

const SEV_COLOR: Record<Severity, string> = {
  info: "#7584a3",
  low: "#4d9bf0",
  medium: "var(--color-risk-suspicious)",
  high: "#f18a59",
  critical: "var(--color-risk-high)",
};

export function SeverityPill({ severity }: { severity: Severity }) {
  const c = SEV_COLOR[severity];
  return (
    <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-ink-2">
      <span className="size-2 rounded-full" style={{ background: c }} aria-hidden />
      {severity}
    </span>
  );
}

/** Semicircular gauge for the 0–100 risk score, with the threshold bands drawn underneath. */
export function RiskGauge({ score, classification }: { score: number | null; classification: Classification }) {
  const { color, Icon } = RISK_META[classification];
  const r = 80;
  const cx = 100;
  const cy = 96;
  const arc = (from: number, to: number) => {
    const a0 = Math.PI * (1 - from / 100);
    const a1 = Math.PI * (1 - to / 100);
    const p = (a: number) => `${cx + r * Math.cos(a)} ${cy - r * Math.sin(a)}`;
    return `M ${p(a0)} A ${r} ${r} 0 0 1 ${p(a1)}`;
  };
  const v = score ?? 0;
  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 200 110" className="w-full max-w-[260px]" role="img" aria-label={`Risk score ${score ?? "unknown"} out of 100, ${classification}`}>
        <path d={arc(0, 30)} stroke="var(--color-risk-low)" strokeOpacity={0.25} strokeWidth={14} fill="none" />
        <path d={arc(30.6, 70)} stroke="var(--color-risk-suspicious)" strokeOpacity={0.25} strokeWidth={14} fill="none" />
        <path d={arc(70.6, 100)} stroke="var(--color-risk-high)" strokeOpacity={0.25} strokeWidth={14} fill="none" />
        {score != null && v > 0 && (
          <path d={arc(0, Math.max(v, 1))} stroke={color} strokeWidth={14} strokeLinecap="round" fill="none" />
        )}
        <text x={cx} y={cy - 18} textAnchor="middle" className="tabular" fill="var(--color-ink)" fontSize="38" fontWeight="700">
          {score == null ? "—" : Math.round(v)}
        </text>
        <text x={cx} y={cy + 2} textAnchor="middle" fill="var(--color-ink-3)" fontSize="11">
          risk score / 100
        </text>
      </svg>
      <div className="mt-1 flex items-center gap-2 text-lg font-semibold">
        <Icon className="size-5" style={{ color }} aria-hidden />
        {classification}
      </div>
    </div>
  );
}
