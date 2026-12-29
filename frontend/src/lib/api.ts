/**
- Typed client for the FIleSentinel FastAPI backend.
- All requests go to /api (proxied to http://127.0.0.1:8000 in development).
 */

export type Classification = "Low Risk" | "Suspicious" | "High Risk" | "Inconclusive";
export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Indicator {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  source: "structure" | "yara" | "ml" | "context" | "url" | "privacy";
  evidence: string | null;
  count: number | null;
}

export interface Contribution {
  feature: string;
  label?: string;
  value?: number;
  contribution: number;
  direction: string;
}

export interface MLResult {
  applicable: boolean;
  available: boolean;
  predicted?: boolean;
  model?: string;
  version?: string;
  algorithm?: string;
  probability?: number;
  threshold?: number;
  label?: string;
  reason?: string;
  missing_features?: string[];
  inference_ms?: number;
  explanation?: {
    method: string;
    base_value?: number;
    output_space?: string;
    contributions: Contribution[];
    error?: string;
  };
}

export interface RiskInfo {
  score: number | null;
  classification: Classification;
  confidence: "high" | "medium" | "low";
  components: Record<string, { score: number; weight: number }>;
  explanation: string[];
  thresholds: { low_max: number; suspicious_max: number };
  note: string;
}

export interface YaraMatch {
  rule: string;
  description: string;
  severity: Severity;
  strings: string[];
}

export interface UrlReport {
  url: string;
  host: string;
  reasons: string[];
  score: number;
}

export interface ScanResultBody {
  file_format: string;
  risk: RiskInfo;
  indicators: Indicator[];
  yara_matches: YaraMatch[];
  ml: MLResult;
  metadata: Record<string, unknown> & { urls?: UrlReport[] };
  children: Array<Record<string, unknown>>;
  errors: string[];
  analysis_complete: boolean;
  recommendations: string[];
  scan_duration_ms?: number;
  file_type_detail?: string;
  features: Record<string, number>;
}

export interface ScanSummary {
  id: string;
  filename: string;
  file_format: string;
  file_size: number;
  sha256: string;
  scan_date: string;
  status: "queued" | "running" | "complete" | "failed";
  stage: string;
  classification: Classification | null;
  risk_score: number | null;
  scan_duration_ms: number | null;
  source: string;
  model_version: string | null;
  indicator_count: number;
  sanitized: boolean;
}

export interface ScanDetail extends ScanSummary {
  declared_extension: string;
  error: string | null;
  result: ScanResultBody;
  sanitizable: boolean;
  sanitizations: Array<Record<string, unknown>>;
}

export interface Progress {
  id: string;
  status: ScanSummary["status"];
  stage: string;
  progress: number;
  error: string | null;
}

export interface ModelStatus {
  key: string;
  available: boolean;
  reason?: string;
  algorithm?: string;
  version?: string;
  trained_at?: string;
  dataset?: Record<string, unknown> | string | null;
  threshold?: number;
  metrics?: ModelMetrics;
  comparison?: Array<{
    algorithm: string;
    validation: ModelMetrics;
    test: ModelMetrics;
    train_seconds: number;
    inference_ms_per_sample: number;
  }>;
  feature_importance?: Array<{ feature: string; importance: number }>;
  per_language?: Record<string, ModelMetrics> | null;
  temporal_holdout?: { description: string; rows: number; metrics: ModelMetrics } | null;
}

export interface ModelMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  false_positive_rate: number;
  roc_auc: number | null;
  support: number;
  confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
}

export interface Health {
  status: string;
  version: string;
  supported_formats: string[];
  max_upload_mb: number;
  isolated_workers: boolean;
  yara: { available: boolean; rules?: number };
  models: ModelStatus[];
}

export interface Dashboard {
  total: number;
  low_risk: number;
  suspicious: number;
  high_risk: number;
  inconclusive: number;
  sanitized_pdfs: number;
  avg_scan_ms: number | null;
  format_distribution: Array<{ format: string; count: number }>;
  threat_distribution: Array<{ classification: string; count: number }>;
  trend: Array<Record<string, string | number>>;
  recent: ScanSummary[];
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

const API_BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}/api${path}`, init);
  } catch {
    throw new ApiError(0, "Cannot reach the FIleSentinel backend. Is it running on port 8000?");
  }
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") msg = body.detail;
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, msg);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

/** Upload with real progress events (fetch cannot report upload progress). */
export function uploadFile(
  file: File,
  onProgress: (pct: number) => void,
): Promise<{ id: string; file_format: string; sha256: string; extension_mismatch: boolean }> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${API_BASE}/api/scans`);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onProgress(Math.round((e.loaded / e.total) * 100));
    };
    xhr.onload = () => {
      let body: { detail?: string } & Record<string, unknown> = {};
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        /* ignore */
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body as never);
      else reject(new ApiError(xhr.status, typeof body.detail === "string" ? body.detail : `Upload failed (${xhr.status})`));
    };
    xhr.onerror = () => reject(new ApiError(0, "Cannot reach the FIleSentinel backend. Is it running on port 8000?"));
    const form = new FormData();
    form.append("file", file);
    xhr.send(form);
  });
}

export interface PermissionRow {
  permission: string;
  short_name: string;
  classification: "Expected" | "Sensitive" | "Potentially unnecessary" | "Contextually suspicious" | "Unknown";
  group: string;
  protection_level: string;
  risk_weight: number;
  explanation: string;
}

export interface ApkContext {
  category: string | null;
  category_label: string;
  category_source: string;
  category_keywords: string[];
  permissions: PermissionRow[];
  counts: Record<string, number>;
  privacy_score: number;
  privacy_level: "Low" | "Medium" | "High";
  available_categories: Record<string, string>;
  note: string;
}

export interface SanitizeElement {
  key: string;
  label: string;
  count: number;
}

export interface SanitizeResult {
  id: string;
  status: "success" | "partial" | "failed";
  original_score: number | null;
  original_classification: Classification | null;
  sanitized_score: number | null;
  sanitized_classification: Classification | null;
  removed: string[];
  sanitized_sha256: string;
  download_url: string;
  details: {
    removed_counts: Record<string, number>;
    pages_before: number;
    pages_after: number;
    text_similarity: number;
    content_preserved: boolean;
    had_text: boolean;
    indicators_removed: string[];
    indicators_remaining: Array<{ id: string; title: string; severity: Severity }>;
    duration_ms: number;
    warnings: string[];
  };
}

export interface HistoryQuery {
  q?: string;
  file_format?: string;
  classification?: string;
  date_from?: string;
  date_to?: string;
  limit?: number;
  offset?: number;
}

export const api = {
  health: () => request<Health>("/health"),
  dashboard: () => request<Dashboard>("/dashboard"),
  models: () => request<{ models: ModelStatus[]; evaluation: Record<string, unknown> }>("/models"),
  progress: (id: string) => request<Progress>(`/scans/${id}/progress`),
  scan: (id: string) => request<ScanDetail>(`/scans/${id}`),
  history: (q: HistoryQuery) => {
    const params = new URLSearchParams();
    Object.entries(q).forEach(([k, v]) => v !== undefined && v !== "" && params.set(k, String(v)));
    return request<{ total: number; items: ScanSummary[] }>(`/scans?${params}`);
  },
  deleteScan: (id: string) => request<void>(`/scans/${id}`, { method: "DELETE" }),
  deleteAll: () => request<void>(`/scans?confirm=true`, { method: "DELETE" }),
  analyzeText: (text: string) =>
    request<ScanDetail>("/text/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    }),
  apkContext: (id: string, category: string) =>
    request<ScanDetail>(`/apk/${id}/context`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ category }),
    }),
  sanitizePreview: (id: string) =>
    request<{ scan: ScanDetail; elements: SanitizeElement[]; available: boolean; unavailable_reason: string | null; warnings: string[] }>(
      `/sanitize/${id}`,
    ),
  sanitize: (id: string, options: Record<string, boolean>) =>
    request<SanitizeResult>(`/sanitize/${id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(options),
    }),
};

export const SUPPORTED = [
  { ext: "PDF", desc: "Scripts, automatic actions, attachments, links" },
  { ext: "APK", desc: "Permissions, suspicious APIs, privacy risks" },
  { ext: "EXE", desc: "PE structure, imports, packers" },
  { ext: "TXT", desc: "Scam messages, phishing, URLs" },
  { ext: "DOCX", desc: "Macros, embedded objects, external links" },
  { ext: "ZIP", desc: "Disguised files, archive bombs, nested risks" },
  { ext: "EML", desc: "Phishing e-mails, spoofing, attachments" },
];