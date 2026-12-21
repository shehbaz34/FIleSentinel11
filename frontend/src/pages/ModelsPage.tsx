import { BrainCircuit, Database } from "lucide-react";
import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Notice, PageHeader, Spinner } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api, ApiError, type ModelMetrics, type ModelStatus } from "@/lib/api";
import { formatDate, pct } from "@/lib/utils";

const NAMES: Record<string, string> = { pdf: "PDF malware", apk: "APK malware", exe: "EXE malware", text: "Text scam / phishing" };
const TRAIN_CMD: Record<string, string> = {
  pdf: "machine_learning\\pdf\\train_pdf.py",
  apk: "machine_learning\\apk\\train_apk.py",
  exe: "machine_learning\\exe\\train_exe.py",
  text: "machine_learning\\text\\train_text.py",
};
const tooltipStyle = { background: "#16213a", border: "1px solid #2e3f63", borderRadius: 8, color: "#e8edf7" };

function MetricRow({ m }: { m: ModelMetrics }) {
  const items: [string, string][] = [
    ["Accuracy", pct(m.accuracy, 2)],
    ["Precision", pct(m.precision, 2)],
    ["Recall", pct(m.recall, 2)],
    ["F1-score", pct(m.f1, 2)],
    ["False positive rate", pct(m.false_positive_rate, 2)],
    ["ROC AUC", m.roc_auc == null ? "—" : m.roc_auc.toFixed(4)],
  ];
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
      {items.map(([k, v]) => (
        <div key={k} className="rounded-lg border border-line bg-surface-2/60 p-3">
          <p className="text-[11px] uppercase tracking-wide text-ink-3">{k}</p>
          <p className="mt-1 text-lg font-semibold tabular text-ink">{v}</p>
        </div>
      ))}
    </div>
  );
}

function Confusion({ cm, positive }: { cm: ModelMetrics["confusion_matrix"]; positive: string }) {
  const max = Math.max(cm.tn, cm.fp, cm.fn, cm.tp, 1);
  const cell = (v: number, label: string) => (
    <div
      className="flex flex-col items-center justify-center rounded-md p-3 text-center"
      style={{ background: `color-mix(in srgb, #338ced ${Math.round((v / max) * 70) + 8}%, #111a2e)` }}
    >
      <span className="text-lg font-semibold tabular text-white">{v}</span>
      <span className="text-[10px] text-white/80">{label}</span>
    </div>
  );
  return (
    <div className="inline-grid grid-cols-[auto_1fr_1fr] gap-1.5 text-xs text-ink-3">
      <span />
      <span className="text-center">Pred. benign</span>
      <span className="text-center">Pred. {positive}</span>
      <span className="self-center pr-2">Actual benign</span>
      {cell(cm.tn, "true negative")}
      {cell(cm.fp, "false positive")}
      <span className="self-center pr-2">Actual {positive}</span>
      {cell(cm.fn, "false negative")}
      {cell(cm.tp, "true positive")}
    </div>
  );
}

function ModelCard({ m }: { m: ModelStatus }) {
  const positive = m.key === "text" ? "scam" : "malicious";
  if (!m.available) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            {NAMES[m.key]} <Badge variant="outline">Not trained</Badge>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <Notice tone="warning" title="Model unavailable">
            {m.reason} Scans of this format use signature and structural analysis only. No predictions or metrics are shown until a
            model has been trained on a real dataset.
          </Notice>
          <pre className="overflow-x-auto rounded-md bg-page/70 p-3 font-mono text-xs text-ink-2">.venv\Scripts\python {TRAIN_CMD[m.key]}</pre>
        </CardContent>
      </Card>
    );
  }
  const ds = (typeof m.dataset === "object" && m.dataset) || {};
  const comparison = (m.comparison ?? []).map((c) => ({ algorithm: c.algorithm, F1: +(c.test.f1 * 100).toFixed(2) }));
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          {NAMES[m.key]} <Badge>{m.algorithm}</Badge>
        </CardTitle>
        <CardDescription>
          Version {m.version} · trained {formatDate(m.trained_at)} · dataset {String((ds as Record<string, unknown>).name ?? "?")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {m.metrics && (
          <>
            <div>
              <p className="mb-2 text-sm font-medium text-ink">Held-out test set ({m.metrics.support} samples)</p>
              <MetricRow m={m.metrics} />
            </div>
            <div className="grid gap-6 lg:grid-cols-2">
              <div>
                <p className="mb-2 text-sm font-medium text-ink">Confusion matrix</p>
                <Confusion cm={m.metrics.confusion_matrix} positive={positive} />
              </div>
              {comparison.length > 0 && (
                <div>
                  <p className="mb-2 text-sm font-medium text-ink">Algorithm comparison — test F1 (%)</p>
                  <div className="h-48">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={comparison} layout="vertical" margin={{ left: 10, right: 40 }}>
                        <CartesianGrid horizontal={false} />
                        <XAxis type="number" domain={[(min: number) => Math.max(0, Math.floor(min - 5)), 100]} tickLine={false} axisLine={false} />
                        <YAxis type="category" dataKey="algorithm" width={130} tickLine={false} axisLine={false} />
                        <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#ffffff08" }} />
                        <Bar dataKey="F1" fill="#338ced" radius={4} isAnimationActive={false} label={{ position: "right", fill: "#a3b1cc", fontSize: 11 }} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              )}
            </div>
          </>
        )}
        {m.comparison && m.comparison.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-sm tabular">
              <thead className="text-left text-xs uppercase tracking-wide text-ink-3">
                <tr>
                  {["Algorithm", "Accuracy", "Precision", "Recall", "F1", "FPR", "Train (s)", "Detect (ms)"].map((h) => (
                    <th key={h} className="py-2 pr-3 font-medium">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {m.comparison.map((c) => (
                  <tr key={c.algorithm} className="border-t border-line/60">
                    <td className="py-2 pr-3 text-ink">
                      {c.algorithm} {c.algorithm === m.algorithm && <Badge className="ml-1">selected</Badge>}
                    </td>
                    <td className="py-2 pr-3">{pct(c.test.accuracy, 2)}</td>
                    <td className="py-2 pr-3">{pct(c.test.precision, 2)}</td>
                    <td className="py-2 pr-3">{pct(c.test.recall, 2)}</td>
                    <td className="py-2 pr-3">{pct(c.test.f1, 2)}</td>
                    <td className="py-2 pr-3">{pct(c.test.false_positive_rate, 2)}</td>
                    <td className="py-2 pr-3">{c.train_seconds}</td>
                    <td className="py-2 pr-3">{c.inference_ms_per_sample}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="mt-2 text-xs text-ink-3">Model selected by highest validation F1; all numbers above are from the untouched test split.</p>
          </div>
        )}
        {m.temporal_holdout && (
          <div>
            <p className="mb-1 text-sm font-medium text-ink">Temporal hold-out (newer samples)</p>
            <p className="mb-2 text-xs text-ink-3">{m.temporal_holdout.description}</p>
            <table className="w-full text-sm tabular">
              <thead className="text-left text-xs uppercase text-ink-3">
                <tr>
                  {["Samples", "Accuracy", "Precision", "Recall", "F1", "FPR", "ROC AUC"].map((h) => (
                    <th key={h} className="py-2 pr-3 font-medium">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                <tr className="border-t border-line/60">
                  <td className="py-2 pr-3 text-ink">{m.temporal_holdout.rows.toLocaleString()}</td>
                  {(["accuracy", "precision", "recall", "f1", "false_positive_rate", "roc_auc"] as const).map((k) => (
                    <td key={k} className="py-2 pr-3">{pct(m.temporal_holdout!.metrics[k], 2)}</td>
                  ))}
                </tr>
              </tbody>
            </table>
          </div>
        )}
        {m.per_language && (
          <div>
            <p className="mb-2 text-sm font-medium text-ink">Per-language performance</p>
            <table className="w-full text-sm tabular">
              <thead className="text-left text-xs uppercase text-ink-3">
                <tr>
                  {["Language", "Samples", "Accuracy", "Precision", "Recall", "F1"].map((h) => (
                    <th key={h} className="py-2 pr-3 font-medium">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {Object.entries(m.per_language).map(([lang, lm]) => (
                  <tr key={lang} className="border-t border-line/60">
                    <td className="py-2 pr-3 text-ink">{lang}</td>
                    <td className="py-2 pr-3">{lm.support}</td>
                    <td className="py-2 pr-3">{pct(lm.accuracy, 2)}</td>
                    <td className="py-2 pr-3">{pct(lm.precision, 2)}</td>
                    <td className="py-2 pr-3">{pct(lm.recall, 2)}</td>
                    <td className="py-2 pr-3">{pct(lm.f1, 2)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {m.feature_importance && m.feature_importance.length > 0 && (
          <div>
            <p className="mb-2 text-sm font-medium text-ink">Global feature importance (top {m.feature_importance.length})</p>
            <div style={{ height: m.feature_importance.length * 24 + 30 }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={m.feature_importance} layout="vertical" margin={{ left: 10, right: 30 }}>
                  <XAxis type="number" tickLine={false} axisLine={false} tickFormatter={(v: number) => v.toFixed(2)} />
                  <YAxis type="category" dataKey="feature" width={150} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#ffffff08" }} formatter={(v) => Number(v).toFixed(4)} />
                  <Bar dataKey="importance" fill="#338ced" radius={4} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

type MethodReport = {
  task: string;
  dataset?: string;
  test_rows: number;
  positives: number;
  generated_at: string;
  decision_rule?: Record<string, string>;
  methods: Record<string, ModelMetrics>;
  notes?: string[];
};
type LocalCheck = {
  generated_at: string;
  directory: string;
  files_scored: number;
  flagged_as_malicious: number;
  local_false_positive_rate: number | null;
  note: string;
};

function MethodComparison({ r }: { r: MethodReport }) {
  const rows = Object.entries(r.methods);
  return (
    <Card>
      <CardHeader>
        <CardTitle>{r.task}</CardTitle>
        <CardDescription>
          {r.dataset} · held-out test set of {r.test_rows.toLocaleString()} messages ({r.positives} positive) · generated {formatDate(r.generated_at)}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-sm">
            <caption className="sr-only">Detection method comparison</caption>
            <thead className="text-left text-xs uppercase tracking-wide text-ink-3">
              <tr>
                <th className="py-2 pr-3 font-medium">Method</th>
                {["Accuracy", "Precision", "Recall", "F1", "FPR", "ROC AUC", "TP / FP / FN"].map((h) => (
                  <th key={h} className="py-2 pr-3 text-right font-medium">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map(([name, m]) => (
                <tr key={name} className="border-t border-line/60">
                  <td className="py-2.5 pr-3 font-medium text-ink">{name}</td>
                  {[m.accuracy, m.precision, m.recall, m.f1, m.false_positive_rate, m.roc_auc].map((v, i) => (
                    <td key={i} className="py-2.5 pr-3 text-right tabular text-ink-2">{pct(v)}</td>
                  ))}
                  <td className="py-2.5 pr-3 text-right tabular text-ink-2">
                    {m.confusion_matrix.tp} / {m.confusion_matrix.fp} / {m.confusion_matrix.fn}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {r.decision_rule && (
          <p className="mt-3 text-xs text-ink-3">
            Decision rules: {Object.entries(r.decision_rule).map(([k, v]) => `${k}: ${v}`).join(" · ")}
          </p>
        )}
        {r.notes && (
          <ul className="mt-2 list-disc space-y-0.5 pl-5 text-xs text-ink-3">
            {r.notes.map((n) => <li key={n}>{n}</li>)}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

type ThresholdRow = { precision: number; recall: number; false_positive_rate: number; threshold: number; f1: number };
type ThresholdReport = {
  generated_at: string;
  models: Record<string, { data: string; scoring: string; samples: number; flagged_at_30: ThresholdRow; high_at_70: ThresholdRow; best_f1_threshold: ThresholdRow }>;
  notes: string[];
};

function ThresholdValidation({ r }: { r: ThresholdReport }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Risk threshold validation (Low ≤ 30 · Suspicious 31–70 · High &gt; 70)</CardTitle>
        <CardDescription>Held-out data never used for training or model selection · generated {formatDate(r.generated_at)}</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-sm">
            <caption className="sr-only">What the 30 and 70 thresholds mean for each model</caption>
            <thead className="text-left text-xs uppercase tracking-wide text-ink-3">
              <tr>
                <th className="py-2 pr-3 font-medium">Model · data</th>
                <th className="py-2 pr-3 text-right font-medium">Samples</th>
                <th className="py-2 pr-3 text-right font-medium">&gt;30 recall</th>
                <th className="py-2 pr-3 text-right font-medium">&gt;30 FPR</th>
                <th className="py-2 pr-3 text-right font-medium">&gt;70 precision</th>
                <th className="py-2 pr-3 text-right font-medium">&gt;70 FPR</th>
                <th className="py-2 pr-3 text-right font-medium">Best-F1 cut-off</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(r.models).map(([k, m]) => (
                <tr key={k} className="border-t border-line/60 align-top">
                  <td className="py-2.5 pr-3">
                    <span className="font-medium uppercase text-ink">{k}</span>
                    <span className="block text-xs text-ink-3">{m.data} · {m.scoring}</span>
                  </td>
                  <td className="py-2.5 pr-3 text-right tabular text-ink-2">{m.samples.toLocaleString()}</td>
                  <td className="py-2.5 pr-3 text-right tabular text-ink-2">{pct(m.flagged_at_30.recall)}</td>
                  <td className="py-2.5 pr-3 text-right tabular text-ink-2">{pct(m.flagged_at_30.false_positive_rate)}</td>
                  <td className="py-2.5 pr-3 text-right tabular text-ink-2">{pct(m.high_at_70.precision)}</td>
                  <td className="py-2.5 pr-3 text-right tabular text-ink-2">{pct(m.high_at_70.false_positive_rate)}</td>
                  <td className="py-2.5 pr-3 text-right tabular text-ink-2">&gt;{m.best_f1_threshold.threshold}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <ul className="mt-3 list-disc space-y-0.5 pl-5 text-xs text-ink-3">
          {r.notes.map((n) => <li key={n}>{n}</li>)}
        </ul>
      </CardContent>
    </Card>
  );
}

function EvaluationSection({ reports }: { reports: Record<string, unknown> }) {
  const comparisons = Object.entries(reports).filter(([, v]) => (v as MethodReport)?.methods) as [string, MethodReport][];
  const local = reports.exe_local_benign as LocalCheck | undefined;
  const thresholds = reports.thresholds as ThresholdReport | undefined;
  if (!comparisons.length && !local && !thresholds) return null;
  return (
    <section className="space-y-4" aria-labelledby="eval-h">
      <h2 id="eval-h" className="text-lg font-semibold text-ink">Detection method evaluation</h2>
      {comparisons.map(([k, r]) => <MethodComparison key={k} r={r} />)}
      {thresholds?.models && <ThresholdValidation r={thresholds} />}
      {local && (
        <Card>
          <CardHeader>
            <CardTitle>EXE model: local benign sanity check</CardTitle>
            <CardDescription>{local.directory} · generated {formatDate(local.generated_at)}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-sm text-ink-2">
            <p>
              <span className="tabular text-ink">{local.flagged_as_malicious}</span> of{" "}
              <span className="tabular text-ink">{local.files_scored}</span> presumed-benign system executables flagged as malicious
              (local false-positive rate <span className="tabular text-ink">{pct(local.local_false_positive_rate)}</span>).
            </p>
            <p className="text-xs text-ink-3">{local.note}</p>
          </CardContent>
        </Card>
      )}
    </section>
  );
}

export default function ModelsPage() {
  const [models, setModels] = useState<ModelStatus[] | null>(null);
  const [evaluation, setEvaluation] = useState<Record<string, unknown>>({});
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api
      .models()
      .then((r) => {
        setModels(r.models);
        setEvaluation(r.evaluation ?? {});
      })
      .catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load models"));
  }, []);

  return (
    <div className="fade-up">
      <PageHeader
        title="Model Performance"
        description="Evaluation metrics produced by the training pipelines on held-out test data. Nothing on this page is estimated or hard-coded."
      />
      {error && <Notice tone="error">{error}</Notice>}
      {!models && !error && <Spinner />}
      {models && (
        <div className="space-y-6">
          <div className="flex flex-wrap gap-3 text-sm text-ink-2">
            <span className="inline-flex items-center gap-1.5">
              <BrainCircuit className="size-4 text-accent" /> {models.filter((m) => m.available).length} of {models.length} models trained
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Database className="size-4 text-accent" /> See docs/MACHINE_LEARNING.md for datasets and methodology
            </span>
          </div>
          {models.map((m) => (
            <ModelCard key={m.key} m={m} />
          ))}
          <EvaluationSection reports={evaluation} />
        </div>
      )}
    </div>
  );
}
