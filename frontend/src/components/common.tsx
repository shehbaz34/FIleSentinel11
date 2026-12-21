import { AlertTriangle, Info, Loader2 } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export function PageHeader({ title, description, actions }: { title: string; description?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-ink sm:text-3xl">{title}</h1>
        {description && <p className="mt-1 max-w-3xl text-sm text-ink-2">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}

export function Notice({
  tone = "info",
  title,
  children,
  className,
}: {
  tone?: "info" | "warning" | "error";
  title?: string;
  children: ReactNode;
  className?: string;
}) {
  const styles = {
    info: { border: "border-accent/30", bg: "bg-accent-soft", Icon: Info, color: "text-accent" },
    warning: { border: "border-risk-suspicious/40", bg: "bg-risk-suspicious/10", Icon: AlertTriangle, color: "text-risk-suspicious" },
    error: { border: "border-risk-high/40", bg: "bg-risk-high/10", Icon: AlertTriangle, color: "text-risk-high" },
  }[tone];
  return (
    <div role={tone === "error" ? "alert" : undefined} className={cn("flex gap-3 rounded-lg border p-3 text-sm", styles.border, styles.bg, className)}>
      <styles.Icon className={cn("mt-0.5 size-4 shrink-0", styles.color)} aria-hidden />
      <div className="text-ink-2">
        {title && <p className="mb-0.5 font-medium text-ink">{title}</p>}
        {children}
      </div>
    </div>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 py-10 text-sm text-ink-2 justify-center" role="status">
      <Loader2 className="size-4 animate-spin" aria-hidden /> {label}…
    </div>
  );
}

export function StatTile({ label, value, hint, accent }: { label: string; value: ReactNode; hint?: string; accent?: string }) {
  return (
    <div className="rounded-xl border border-line bg-surface/90 p-4">
      <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-ink-3">
        {accent && <span className="size-2 rounded-full" style={{ background: accent }} aria-hidden />}
        {label}
      </div>
      <div className="mt-2 text-3xl font-semibold text-ink">{value}</div>
      {hint && <div className="mt-1 text-xs text-ink-3">{hint}</div>}
    </div>
  );
}

export function KeyValue({ label, children, mono }: { label: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[130px_1fr] gap-3 border-b border-line/60 py-2 text-sm last:border-0">
      <dt className="text-ink-3">{label}</dt>
      <dd className={cn("min-w-0 break-all text-ink", mono && "font-mono text-xs leading-5")}>{children}</dd>
    </div>
  );
}

export function EmptyState({ icon, title, children }: { icon: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 py-12 text-center">
      <div className="text-ink-3">{icon}</div>
      <p className="font-medium text-ink">{title}</p>
      {children && <div className="max-w-md text-sm text-ink-2">{children}</div>}
    </div>
  );
}
