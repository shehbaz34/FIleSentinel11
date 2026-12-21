import { FileText, Globe, Languages, Link2, Loader2, ShieldAlert, Sparkles } from "lucide-react";
import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { ContributionChart } from "@/components/ContributionChart";
import { Notice, PageHeader } from "@/components/common";
import { RiskGauge } from "@/components/risk";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Textarea } from "@/components/ui/input";
import { api, ApiError, type ScanDetail, type UrlReport } from "@/lib/api";
import { pct } from "@/lib/utils";
import { IndicatorList } from "./ResultsPage";

const SAMPLES = [
  { label: "English", text: "Dear Customer, your SBI account will be BLOCKED today. Update your KYC immediately at http://sbi-kyc-update.xyz/login and enter your OTP to avoid suspension." },
  { label: "Malayalam", text: "പ്രിയ ഉപഭോക്താവേ, നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ട് ഇന്ന് ബ്ലോക്ക് ചെയ്യും. ഉടൻ KYC അപ്ഡേറ്റ് ചെയ്യാൻ http://bit.ly/kyc-update സന്ദർശിച്ച് OTP നൽകുക." },
  { label: "Hindi", text: "बधाई हो! आपने 25 लाख रुपये की लॉटरी जीती है। इनाम पाने के लिए 5000 रुपये प्रोसेसिंग शुल्क जमा करें।" },
  { label: "Manglish", text: "Ningalude account block aakum. Udane ee link il click cheythu OTP share cheyyuka: http://tinyurl.com/acct-verify" },
  { label: "Legitimate", text: "Hi Anu, the team meeting moved to 3 pm tomorrow. See you in the seminar hall." },
];
const MAX = 20000;

interface Category {
  category: string;
  label: string;
  description: string;
  matches: string[];
}

export default function ScamPage() {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [res, setRes] = useState<ScanDetail | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const analyze = async () => {
    setBusy(true);
    setError(null);
    try {
      setRes(await api.analyzeText(text));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Analysis failed");
    } finally {
      setBusy(false);
    }
  };

  const loadTxt = (f: File | undefined) => {
    if (!f) return;
    if (f.size > 1024 * 1024) {
      setError("TXT file is larger than 1 MB. Use the File Scanner for large files.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => setText(String(reader.result ?? "").slice(0, MAX));
    reader.readAsText(f, "utf-8");
  };

  const r = res?.result;
  const lang = r?.metadata?.language as { code: string; name: string; method: string } | undefined;
  const cats = (r?.metadata?.scam_categories ?? []) as Category[];
  const urls = (r?.metadata?.urls ?? []) as UrlReport[];
  const sens = (r?.metadata?.sensitive_requests ?? []) as string[];

  return (
    <div className="fade-up">
      <PageHeader
        title="Multilingual Scam Detection"
        description="Paste an SMS, WhatsApp message or e-mail text in English, Malayalam, Hindi or Manglish. Links are analysed as text and never opened."
      />
      <div className="grid gap-6 lg:grid-cols-[1fr_380px]">
        <Card>
          <CardContent className="space-y-3 pt-5">
            <label htmlFor="msg" className="text-sm font-medium text-ink">
              Suspicious message
            </label>
            <Textarea
              id="msg"
              rows={8}
              maxLength={MAX}
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="Paste the message here…"
            />
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-3">
              <div className="flex flex-wrap gap-1.5">
                <span className="py-1">Try a sample:</span>
                {SAMPLES.map((s) => (
                  <button key={s.label} className="rounded-md border border-line px-2 py-1 text-ink-2 hover:border-accent/60 hover:text-ink cursor-pointer" onClick={() => setText(s.text)}>
                    {s.label}
                  </button>
                ))}
              </div>
              <span className="tabular">
                {text.length.toLocaleString()} / {MAX.toLocaleString()}
              </span>
            </div>
            {error && <Notice tone="error">{error}</Notice>}
            <div className="flex flex-wrap gap-2">
              <Button size="lg" disabled={!text.trim() || busy} onClick={analyze}>
                {busy ? <Loader2 className="animate-spin" /> : <ShieldAlert />} Analyse text
              </Button>
              <Button size="lg" variant="secondary" onClick={() => fileInput.current?.click()}>
                <FileText /> Load TXT file
              </Button>
              <input ref={fileInput} type="file" accept=".txt,text/plain" className="hidden" aria-label="Load a TXT file"
                onChange={(e) => { loadTxt(e.target.files?.[0]); e.target.value = ""; }} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Languages className="size-4 text-accent" /> Language support
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm text-ink-2">
            <p>
              <span className="font-medium text-ink">English</span> uses a TF-IDF + Logistic Regression model trained on the SMS Spam
              Collection, plus rule-based indicators.
            </p>
            <p>
              <span className="font-medium text-ink">Malayalam, Hindi and Manglish</span> are detected automatically and checked with
              rule-based scam indicators and link analysis. No ML prediction is made for them until labelled data has been used to train
              and evaluate a model. See the <Link to="/models" className="text-accent">Models</Link> page.
            </p>
          </CardContent>
        </Card>
      </div>

      {res && r && (
        <div className="mt-6 grid gap-6 lg:grid-cols-[360px_1fr]">
          <div className="space-y-6">
            <Card>
              <CardContent className="pt-6">
                <RiskGauge score={r.risk.score} classification={r.risk.classification} />
                <ul className="mt-4 list-disc space-y-1 pl-5 text-xs text-ink-2">
                  {r.risk.explanation.map((e, i) => <li key={i}>{e}</li>)}
                </ul>
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2"><Globe className="size-4 text-accent" /> Detected language</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-xl font-semibold text-ink">{lang?.name ?? "—"}</p>
                <p className="text-xs text-ink-3">{lang?.method}</p>
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>ML classification</CardTitle>
              </CardHeader>
              <CardContent>
                {r.ml.predicted ? (
                  <div>
                    <p className="text-xl font-semibold capitalize text-ink">{r.ml.label}</p>
                    <p className="text-sm text-ink-2">Model probability (scam/spam): <span className="tabular text-ink">{pct(r.ml.probability)}</span></p>
                    <p className="text-xs text-ink-3">{r.ml.algorithm} · {r.ml.version}</p>
                  </div>
                ) : (
                  <Notice tone="warning">{r.ml.reason}</Notice>
                )}
              </CardContent>
            </Card>
          </div>
          <div className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2"><Sparkles className="size-4 text-accent" /> Scam category</CardTitle>
                <CardDescription>Rule-based hints from multilingual phrase lists. Several matching categories strengthen the signal.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                {cats.length === 0 && <p className="text-sm text-ink-2">No scam category phrases matched.</p>}
                {cats.map((c) => (
                  <div key={c.category} className="rounded-lg border border-line bg-surface-2/60 p-3">
                    <p className="font-medium text-ink">{c.label}</p>
                    <p className="text-sm text-ink-2">{c.description}</p>
                    <div className="mt-2 flex flex-wrap gap-1">
                      {c.matches.map((m) => <Badge key={m} variant="muted">{m}</Badge>)}
                    </div>
                  </div>
                ))}
                {sens.length > 0 && (
                  <Notice tone="error" title="Asks for secrets">
                    Mentions {sens.join(", ")}. Banks and official services never ask for these.
                  </Notice>
                )}
              </CardContent>
            </Card>
            {r.ml.predicted && r.ml.explanation?.contributions?.length ? (
              <Card>
                <CardHeader>
                  <CardTitle>Words that influenced the model</CardTitle>
                  <CardDescription>{r.ml.explanation.method}. Placeholders such as urltoken and moneytoken stand for links and amounts.</CardDescription>
                </CardHeader>
                <CardContent>
                  <ContributionChart data={r.ml.explanation.contributions} riskLabel="scam" />
                </CardContent>
              </Card>
            ) : null}
            {urls.length > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2"><Link2 className="size-4 text-accent" /> Extracted links (not visited)</CardTitle>
                </CardHeader>
                <CardContent className="space-y-1.5">
                  {urls.map((u) => (
                    <div key={u.url} className="rounded-md border border-line bg-surface-2/60 p-2 text-xs">
                      <p className="break-all font-mono text-ink">{u.url}</p>
                      <p className="mt-1 text-ink-2">{u.reasons.length ? u.reasons.join(" · ") : "No suspicious traits detected"}</p>
                    </div>
                  ))}
                </CardContent>
              </Card>
            )}
            <Card>
              <CardHeader><CardTitle>Suspicious content indicators</CardTitle></CardHeader>
              <CardContent><IndicatorList items={r.indicators} /></CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle>Recommendations</CardTitle></CardHeader>
              <CardContent>
                <ul className="list-disc space-y-1 pl-5 text-sm text-ink-2">
                  {r.recommendations.map((t, i) => <li key={i}>{t}</li>)}
                </ul>
                <Button asChild variant="outline" className="mt-4">
                  <a href={`/api/reports/${res.id}`} download>Download report</a>
                </Button>
              </CardContent>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
