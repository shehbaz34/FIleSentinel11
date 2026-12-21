import { Bar, BarChart, Cell, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Contribution } from "@/lib/api";

/**
 * Diverging bar chart of SHAP / linear contributions for ONE prediction.
 * Blue = pushes towards benign, red = pushes towards malicious (diverging pair,
 * neutral zero line). A table view follows for screen-reader / exact values.
 */
const TOWARDS_RISK = "#eb6263";
const TOWARDS_SAFE = "#338ced";

export function ContributionChart({ data, riskLabel = "malicious" }: { data: Contribution[]; riskLabel?: string }) {
  const rows = data.slice(0, 10).map((d) => ({ ...d, name: d.label ?? d.feature }));
  const height = Math.max(160, rows.length * 30 + 30);
  return (
    <div>
      <div className="mb-2 flex flex-wrap gap-4 text-xs text-ink-2">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm" style={{ background: TOWARDS_RISK }} /> Pushes towards {riskLabel}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm" style={{ background: TOWARDS_SAFE }} /> Pushes towards benign
        </span>
      </div>
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows} layout="vertical" margin={{ left: 8, right: 24, top: 4, bottom: 4 }} barCategoryGap={6}>
            <XAxis type="number" tickLine={false} axisLine={{ stroke: "#2e3f63" }} tickFormatter={(v: number) => v.toFixed(2)} />
            <YAxis type="category" dataKey="name" width={210} tickLine={false} axisLine={false} />
            <ReferenceLine x={0} stroke="#475569" />
            <Tooltip
              cursor={{ fill: "#ffffff08" }}
              contentStyle={{ background: "#16213a", border: "1px solid #2e3f63", borderRadius: 8, color: "#e8edf7" }}
              formatter={(v) => [Number(v).toFixed(4), "contribution"]}
              labelFormatter={(l, p) => {
                const row = p?.[0]?.payload as Contribution | undefined;
                return row?.value !== undefined ? `${l} = ${row.value}` : String(l);
              }}
            />
            <Bar dataKey="contribution" radius={4} isAnimationActive={false}>
              {rows.map((r) => (
                <Cell key={r.name} fill={r.contribution > 0 ? TOWARDS_RISK : TOWARDS_SAFE} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
      <details className="mt-2 text-xs text-ink-2">
        <summary className="cursor-pointer select-none text-ink-3 hover:text-ink-2">Show as table</summary>
        <table className="mt-2 w-full text-left tabular">
          <thead className="text-ink-3">
            <tr>
              <th className="py-1 font-medium">Feature</th>
              <th className="py-1 font-medium">Value</th>
              <th className="py-1 text-right font-medium">Contribution</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.name} className="border-t border-line/60">
                <td className="py-1 text-ink">{r.name}</td>
                <td className="py-1">{r.value ?? "—"}</td>
                <td className="py-1 text-right">{r.contribution.toFixed(4)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </div>
  );
}
