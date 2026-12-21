import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, uploadFile } from "./api";

export type ScanPhase = "idle" | "uploading" | "analyzing" | "done" | "error";

const STAGE_LABEL: Record<string, string> = {
  queued: "Queued",
  identifying: "Identifying actual file type",
  validating: "Validating file",
  analyzing: "Extracting features & running signatures (isolated worker)",
  scoring: "Running ML model, explanations and risk scoring",
  saving: "Saving results",
  complete: "Complete",
  failed: "Failed",
};

/** Upload a file, then poll the backend until the scan finishes. */
export function useScan() {
  const [phase, setPhase] = useState<ScanPhase>("idle");
  const [uploadPct, setUploadPct] = useState(0);
  const [analysisPct, setAnalysisPct] = useState(0);
  const [stage, setStage] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [scanId, setScanId] = useState<string | null>(null);
  const timer = useRef<number | null>(null);

  useEffect(() => () => {
    if (timer.current) window.clearTimeout(timer.current);
  }, []);

  const poll = useCallback((id: string) => {
    const tick = async () => {
      try {
        const p = await api.progress(id);
        setAnalysisPct(p.progress);
        setStage(STAGE_LABEL[p.stage] ?? p.stage);
        if (p.status === "complete" || p.status === "failed") {
          setPhase("done");
          return;
        }
        timer.current = window.setTimeout(tick, 400);
      } catch (e) {
        setError(e instanceof ApiError ? e.message : "Lost connection to the backend");
        setPhase("error");
      }
    };
    tick();
  }, []);

  const start = useCallback(
    async (file: File) => {
      setError(null);
      setUploadPct(0);
      setAnalysisPct(0);
      setPhase("uploading");
      setStage("Uploading");
      try {
        const res = await uploadFile(file, setUploadPct);
        setScanId(res.id);
        setPhase("analyzing");
        poll(res.id);
      } catch (e) {
        setError(e instanceof ApiError ? e.message : "Upload failed");
        setPhase("error");
      }
    },
    [poll],
  );

  const reset = () => {
    setPhase("idle");
    setError(null);
    setScanId(null);
  };

  return { phase, uploadPct, analysisPct, stage, error, scanId, start, reset };
}
