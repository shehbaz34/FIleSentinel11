import {
  ArrowRight,
  BrainCircuit,
  FileSearch,
  Fingerprint,
  Languages,
  Lock,
  ScanLine,
  ShieldCheck,
  Smartphone,
  Sparkles,
} from "lucide-react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { SUPPORTED } from "@/lib/api";
import { ScanPanel } from "./ScannerPage";

const FEATURES = [
  { Icon: BrainCircuit, title: "Machine-learning detection", text: "Models trained on public research datasets, compared across Random Forest, XGBoost, Gradient Boosting and Logistic Regression." },
  { Icon: Fingerprint, title: "Signature matching", text: "YARA rules catch known malicious patterns such as launch actions, obfuscated scripts and download cradles." },
  { Icon: FileSearch, title: "Explainable results", text: "SHAP feature contributions and plain-language indicators show why a file was flagged." },
  { Icon: Lock, title: "Safe by design", text: "Static analysis only, in an isolated worker with the network disabled. Files are never executed and are deleted after analysis." },
];

const INNOVATIONS = [
  { Icon: Sparkles, to: "/sanitize", title: "Intelligent PDF Sanitization", text: "Removes JavaScript, automatic actions, launch actions and attachments, rescans the copy and shows the before-and-after risk." },
  { Icon: Smartphone, to: "/apk", title: "Context-Aware APK Analysis", text: "Checks whether an app's permissions make sense for what it claims to be. A calculator should not read your SMS." },
  { Icon: Languages, to: "/scam", title: "Multilingual Scam Detection", text: "Detects banking, job, lottery and phishing scams in English, with Malayalam, Hindi and Manglish support as labelled data allows." },
];

const STEPS = [
  { title: "Upload", text: "Drop a file. Size and real type are validated." },
  { title: "Identify & hash", text: "Magic bytes reveal the true format; SHA-256 fingerprints it." },
  { title: "Analyse", text: "Format-specific features, YARA signatures and ML run in isolation." },
  { title: "Score & explain", text: "A 0â€“100 hybrid risk score with the reasons behind it." },
  { title: "Act", text: "Download a PDF report, sanitize the PDF, or review your history." },
];

export default function HomePage() {
  return (
    <div className="space-y-20 pb-10">
      <section className="fade-up grid items-center gap-10 pt-4 lg:grid-cols-[1.05fr_1fr]">
        <div>
          <span className="inline-flex items-center gap-2 rounded-full border border-accent/30 bg-accent-soft px-3 py-1 text-xs font-medium text-[#9cc6f7]">
            <ShieldCheck className="size-3.5" /> Explainable multi-format threat detection
          </span>
          <h1 className="mt-5 text-4xl font-semibold leading-tight tracking-tight text-ink sm:text-5xl">
            Know what's inside a file <span className="text-accent">before</span> you open it.
          </h1>
          <p className="mt-5 max-w-xl text-base leading-relaxed text-ink-2">
            FIleSentinel combines machine learning, signature detection and structural analysis to assess PDFs, Android apps,
            executables, documents, archives, e-mails and text messages, and explains every verdict in plain language.
          </p>
          <div className="mt-7 flex flex-wrap gap-3">
            <Button asChild size="lg">
              <Link to="/scan">
                <ScanLine /> Start scanning
              </Link>
            </Button>
            <Button asChild size="lg" variant="outline">
              <Link to="/scam">
                Check a message <ArrowRight />
              </Link>
            </Button>
          </div>
          <div className="mt-8 flex flex-wrap gap-2">
            {SUPPORTED.map((s) => (
              <span key={s.ext} className="rounded-md border border-line bg-surface-2 px-2.5 py-1 font-mono text-xs text-ink-2">
                .{s.ext.toLowerCase()}
              </span>
            ))}
          </div>
        </div>
        <Card className="p-2">
          <CardContent className="pt-5">
            <ScanPanel compact />
          </CardContent>
        </Card>
      </section>

      <section>
        <h2 className="text-2xl font-semibold tracking-tight text-ink">Built for real analysis</h2>
        <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {FEATURES.map(({ Icon, title, text }) => (
            <Card key={title} className="p-5">
              <Icon className="size-6 text-accent" aria-hidden />
              <h3 className="mt-3 font-semibold text-ink">{title}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-ink-2">{text}</p>
            </Card>
          ))}
        </div>
      </section>

      <section>
        <h2 className="text-2xl font-semibold tracking-tight text-ink">Three innovative features</h2>
        <div className="mt-6 grid gap-4 lg:grid-cols-3">
          {INNOVATIONS.map(({ Icon, title, text, to }) => (
            <Link key={title} to={to} className="group">
              <Card className="h-full p-6 transition-colors group-hover:border-accent/50">
                <div className="flex size-11 items-center justify-center rounded-xl border border-accent/30 bg-accent-soft">
                  <Icon className="size-5 text-accent" aria-hidden />
                </div>
                <h3 className="mt-4 text-lg font-semibold text-ink">{title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-ink-2">{text}</p>
                <span className="mt-4 inline-flex items-center gap-1 text-sm font-medium text-accent">
                  Open <ArrowRight className="size-4 transition-transform group-hover:translate-x-0.5" />
                </span>
              </Card>
            </Link>
          ))}
        </div>
      </section>

      <section>
        <h2 className="text-2xl font-semibold tracking-tight text-ink">How it works</h2>
        <ol className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
          {STEPS.map((s, i) => (
            <li key={s.title} className="rounded-xl border border-line bg-surface/70 p-4">
              <span className="flex size-7 items-center justify-center rounded-full bg-accent text-xs font-bold text-white">{i + 1}</span>
              <h3 className="mt-3 font-semibold text-ink">{s.title}</h3>
              <p className="mt-1 text-sm text-ink-2">{s.text}</p>
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}
