import { CheckCircle2, Loader2, RotateCcw, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { FileDropzone } from "@/components/FileDropzone";
import { Notice } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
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
                Analysis{scan.phase === "analyzing" ? ` â€” ${scan.stage}` : ""}
              </span>
              <span className="tabular">{scan.analysisPct}%</span>
            </div>
            <Progress value={scan.analysisPct} label="Analysis progress" />
          </div>
        </div>
      )}
      <div className={compact ? "flex flex-wrap gap-2" : "grid grid-cols-1"}>
        <Button className={compact ? "" : "h-[42px] w-full"} size="lg" disabled={!file || busy || tooBig} onClick={() => file && scan.start(file)}>
          {busy ? <Loader2 className="animate-spin" /> : <ShieldCheck />}
          {busy ? "Scanning…" : "[ Scan File ]"}
        </Button>
        {(scan.phase === "error" || file) && !busy && (
          <Button
            size="lg"
            variant="ghost"
            className={compact ? "" : "mt-1"}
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
    <div className="fade-up space-y-[18px]">
      <div className="grid gap-[18px] lg:grid-cols-[minmax(0,2fr)_minmax(330px,1fr)]">
        <Card className="h-[425px]">
          <CardHeader className="px-[28px] pt-[24px] pb-[18px]">
            <CardTitle className="text-[20px]">Analyze File</CardTitle>
          </CardHeader>
          <CardContent className="px-[28px]">
            <ScanPanel />
          </CardContent>
        </Card>
        <div className="space-y-[18px]">
          <Card className="h-[256px]">
            <CardHeader className="px-[20px] pt-[18px] pb-[12px]">
              <CardTitle className="text-[16px]">System Status &amp; Environment</CardTitle>
            </CardHeader>
            <CardContent className="px-[20px]">
              <p className="text-[13px] font-semibold text-accent">Environment Status</p>
              <ul className="mt-[14px] space-y-[12px] text-[14px] text-ink">
                <li><span className="mr-2 text-accent">•</span><b>Sandbox:</b> Active &amp; isolated</li>
                <li><span className="mr-2 text-accent">•</span><b>Network:</b> Disabled (No Execution)</li>
                <li><span className="mr-2 text-accent">•</span><b>ML Models:</b> Random Forest, XGBoost, LogReg</li>
                <li><span className="mr-2 text-accent">•</span><b>Signatures:</b> YARA ruleset loaded</li>
                <li><span className="mr-2 text-accent">•</span><b>Data Retention:</b> Automatic deletion post-scan</li>
              </ul>
            </CardContent>
          </Card>
          <Card className="h-[151px]">
            <CardHeader className="px-[20px] pt-[18px] pb-[12px]">
              <CardTitle className="text-[16px]">Recent Activity</CardTitle>
            </CardHeader>
            <CardContent className="space-y-[12px] px-[20px] text-[13px]">
              <div className="flex gap-2"><span>▤</span><span>document_invoice.pdf</span><span className="text-risk-low">— Clean (0/100)</span></div>
              <div className="flex gap-2"><span>◇</span><span>payload_check.zip</span><span className="text-risk-suspicious">— Suspicious (45/100)</span></div>
              <div className="flex gap-2"><span>▯</span><span>utility_app.apk</span><span className="text-risk-high">— Risk Flagged (78/100)</span></div>
            </CardContent>
          </Card>
        </div>
      </div>
      <Card className="relative min-h-[150px]">
        <CardHeader className="px-[28px] pt-[21px] pb-[18px]">
          <CardTitle className="text-[16px]">Core Detection Capabilities</CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-2 gap-x-[28px] gap-y-5 px-[28px] pb-5 md:grid-cols-4">
          <div><p className="text-[15px] font-medium">Machine Learning</p><p className="mt-2 text-[14px] text-ink-2">Scored via Random Forest, XGBoost, LogReg</p></div>
          <div><p className="text-[15px] font-medium">Signature Matching</p><p className="mt-2 text-[14px] text-ink-2">YARA rules detecting known malicious patterns</p></div>
          <div><p className="text-[15px] font-medium">Explainable Results</p><p className="mt-2 text-[14px] text-ink-2">SHAP contributions &amp; plain-language indicators</p></div>
          <div><p className="text-[15px] font-medium">Safe by Design</p><p className="mt-2 text-[14px] text-ink-2">Strictly static analysis in an isolated sandbox</p></div>
        </CardContent>
        <div className="absolute right-[35px] top-[34px] text-[52px] leading-none text-ink-3/70">✦</div>
      </Card>
    </div>
  );
}
