import { CheckCircle2, Loader2, RotateCcw, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { FileDropzone } from "@/components/FileDropzone";
import { Notice, PageHeader } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { api, SUPPORTED } from "@/lib/api";
import { useScan } from "@/lib/useScan";

export function ScanPanel({ compact, resultPath }: { compact?: boolean; resultPath?: (id: string) => string }) {
  const nav = useNavigate();
  const scan = useScan();
  const [maxMb, setMaxMb] = useState(50);
  const [file, setFile] = useState<File | null>(null);

  useEffect(() => {
    api.health().then((h) => setMaxMb(h.max_upload_mb)).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (scan.phase === "done" && scan.scanId) nav(resultPath ? resultPath(scan.scanId) : `/results/${scan.scanId}`);
  }, [scan.phase, scan.scanId, nav, resultPath]);

  const busy = scan.phase === "uploading" || scan.phase === "analyzing";
  const tooBig = file ? file.size > maxMb * 1024 * 1024 : false;

  return (
    <div className="flex flex-col gap-4">
      <FileDropzone onFile={setFile} maxMb={maxMb} disabled={busy} compact={compact} />
      {tooBig && (
        <Notice tone="error" title="File too large">
          The selected file exceeds the {maxMb} MB limit.
        </Notice>
      )}
      {scan.error && (
        <Notice tone="error" title="Scan could not be completed">
          {scan.error}
        </Notice>
      )}
      {busy && (
        <div className="space-y-3 rounded-lg border border-line bg-surface-2/70 p-4" aria-live="polite">
          <div>
            <div className="mb-1 flex justify-between text-xs text-ink-2">
              <span className="flex items-center gap-1.5">
                {scan.uploadPct < 100 ? <Loader2 className="size-3.5 animate-spin" /> : <CheckCircle2 className="size-3.5 text-risk-low" />}
                Upload
              </span>
              <span className="tabular">{scan.uploadPct}%</span>
            </div>
            <Progress value={scan.uploadPct} label="Upload progress" />
          </div>
          <div>
            <div className="mb-1 flex justify-between text-xs text-ink-2">
              <span className="flex items-center gap-1.5">
                {scan.phase === "analyzing" && <Loader2 className="size-3.5 animate-spin" />}
                Analysis{scan.phase === "analyzing" ? ` — ${scan.stage}` : ""}
              </span>
              <span className="tabular">{scan.analysisPct}%</span>
            </div>
            <Progress value={scan.analysisPct} label="Analysis progress" />
          </div>
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        <Button size="lg" disabled={!file || busy || tooBig} onClick={() => file && scan.start(file)}>
          {busy ? <Loader2 className="animate-spin" /> : <ShieldCheck />}
          {busy ? "Scanning…" : "Scan file"}
        </Button>
        {(scan.phase === "error" || file) && !busy && (
          <Button
            size="lg"
            variant="ghost"
            onClick={() => {
              setFile(null);
              scan.reset();
            }}
          >
            <RotateCcw /> Reset
          </Button>
        )}
      </div>
    </div>
  );
}

export default function ScannerPage() {
  return (
    <div className="fade-up">
      <PageHeader
        title="File Scanner"
        description="Upload a suspicious file. FileGuard verifies its real type, computes its SHA-256 hash, and analyses it statically in an isolated worker. Files are never executed."
      />
      <div className="grid gap-6 lg:grid-cols-[1fr_320px]">
        <Card>
          <CardContent className="pt-5">
            <ScanPanel />
          </CardContent>
        </Card>
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Supported formats</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="space-y-2.5">
                {SUPPORTED.map((s) => (
                  <li key={s.ext} className="flex gap-3 text-sm">
                    <span className="w-12 shrink-0 rounded bg-surface-3 py-0.5 text-center font-mono text-xs font-semibold text-ink">{s.ext}</span>
                    <span className="text-ink-2">{s.desc}</span>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
          <Notice title="Privacy">
            Uploaded files stay on this machine. They are deleted after analysis (PDFs are kept for up to 15 minutes so they can be sanitized).
          </Notice>
        </div>
      </div>
    </div>
  );
}
