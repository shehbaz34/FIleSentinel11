import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RiskBadge, RiskGauge } from "@/components/risk";
import ResultsPage from "@/pages/ResultsPage";
import { formatBytes, formatMs, pct } from "@/lib/utils";

afterEach(() => vi.restoreAllMocks());

describe("utils", () => {
  it("formats values", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatMs(250)).toBe("250 ms");
    expect(formatMs(2500)).toBe("2.50 s");
    expect(pct(0.1234)).toBe("12.3%");
    expect(pct(null)).toBe("—");
  });
});

describe("risk components", () => {
  it("shows risk as text, not colour alone", () => {
    render(<RiskBadge value="High Risk" />);
    expect(screen.getByText("High Risk")).toBeInTheDocument();
  });

  it("gauge exposes an accessible label", () => {
    render(<RiskGauge score={42} classification="Suspicious" />);
    expect(screen.getByRole("img", { name: /risk score 42 out of 100, suspicious/i })).toBeInTheDocument();
  });
});

const scan = {
  id: "abc",
  filename: "invoice.pdf",
  file_format: "pdf",
  file_size: 2048,
  sha256: "a".repeat(64),
  scan_date: "2026-12-21T10:00:00",
  status: "complete",
  stage: "complete",
  classification: "Suspicious",
  risk_score: 55,
  scan_duration_ms: 300,
  source: "upload",
  model_version: null,
  indicator_count: 1,
  sanitized: false,
  declared_extension: "pdf",
  error: null,
  sanitizable: true,
  sanitizations: [],
  result: {
    file_format: "pdf",
    risk: {
      score: 55,
      classification: "Suspicious",
      confidence: "medium",
      components: { signature: { score: 0, weight: 0.5 }, structural: { score: 55, weight: 0.5 } },
      explanation: ["No YARA signatures matched."],
      thresholds: { low_max: 30, suspicious_max: 70 },
      note: "The risk score is a heuristic aggregate of evidence, not a calibrated malware probability.",
    },
    indicators: [
      { id: "pdf.javascript", title: "Embedded JavaScript", description: "Has JS", severity: "high", source: "structure", evidence: null, count: 1 },
    ],
    yara_matches: [],
    ml: { applicable: true, available: false, reason: "No trained model found." },
    metadata: { keyword_counts: { JS: 1 } },
    children: [],
    errors: [],
    analysis_complete: true,
    recommendations: ["Open with JavaScript disabled."],
    features: {},
  },
};

describe("ResultsPage", () => {
  it("renders a real scan result and an honest 'model unavailable' notice", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify(scan), { status: 200 }));
    render(
      <MemoryRouter initialEntries={["/results/abc"]}>
        <Routes>
          <Route path="/results/:id" element={<ResultsPage />} />
        </Routes>
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByRole("heading", { name: "invoice.pdf" })).toBeInTheDocument());
    expect(screen.getByText("Embedded JavaScript")).toBeInTheDocument();
    expect(screen.getByText("Model unavailable")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /sanitize pdf/i })).toHaveAttribute("href", "/sanitize/abc");
    expect(screen.getByRole("link", { name: /download report/i })).toHaveAttribute("href", "/api/reports/abc");
  });
});

describe("ScamPage", () => {
  it("shows the ML gating reason for an unsupported language instead of a prediction", async () => {
    const { default: ScamPage } = await import("@/pages/ScamPage");
    const textScan = {
      ...scan,
      id: "t1",
      file_format: "text",
      result: {
        ...scan.result,
        file_format: "text",
        ml: { applicable: true, available: true, predicted: false, reason: "The scam model has only been trained and evaluated on English." },
        metadata: {
          language: { code: "ml", name: "Malayalam", method: "Unicode script" },
          scam_categories: [{ category: "banking", label: "Banking / KYC scam", description: "Bank threats", matches: ["kyc"] }],
          urls: [],
          sensitive_requests: ["OTP"],
        },
      },
    };
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify(textScan), { status: 200 }));
    const { fireEvent } = await import("@testing-library/react");
    render(
      <MemoryRouter>
        <ScamPage />
      </MemoryRouter>,
    );
    fireEvent.change(screen.getByLabelText(/suspicious message/i), { target: { value: "ബാങ്ക് KYC" } });
    fireEvent.click(screen.getByRole("button", { name: /analyse text/i }));
    await waitFor(() => expect(screen.getByText("Malayalam")).toBeInTheDocument());
    expect(screen.getByText(/only been trained and evaluated on English/)).toBeInTheDocument();
    expect(screen.getByText("Banking / KYC scam")).toBeInTheDocument();
    expect(screen.getByText(/never ask for these/)).toBeInTheDocument();
  });
});

describe("ApkPage", () => {
  it("separates privacy risk from malware risk and lists permission classes as text", async () => {
    const { default: ApkPage } = await import("@/pages/ApkPage");
    const apk = {
      ...scan,
      id: "a1",
      filename: "calc.apk",
      file_format: "apk",
      result: {
        ...scan.result,
        file_format: "apk",
        indicators: [
          { id: "apk.context.READ_SMS", title: "SMS access", description: "x", severity: "high", source: "privacy", evidence: null, count: null },
          { id: "apk.send_sms", title: "Sends SMS from code", description: "y", severity: "high", source: "structure", evidence: null, count: null },
        ],
        metadata: {
          app_name: "Calculator", package: "com.demo.calc", signed: true, activities: 1, services: 0, receivers: 0,
          context: {
            category: "calculator", category_label: "Calculator", category_source: "detected from name", category_keywords: ["calc"],
            permissions: [{ permission: "android.permission.READ_SMS", short_name: "READ_SMS", classification: "Contextually suspicious", group: "SMS", protection_level: "dangerous", risk_weight: 0.9, explanation: "A calculator has no reason to read SMS." }],
            counts: { "Contextually suspicious": 1 }, privacy_score: 86.9, privacy_level: "High",
            available_categories: { calculator: "Calculator", banking: "Banking" }, note: "Privacy risk is not proof of malware.",
          },
        },
      },
    };
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify(apk), { status: 200 }));
    render(
      <MemoryRouter initialEntries={["/apk/a1"]}>
        <Routes>
          <Route path="/apk/:id" element={<ApkPage />} />
        </Routes>
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByText("READ_SMS")).toBeInTheDocument());
    expect(screen.getByText("High privacy risk")).toBeInTheDocument();
    expect(screen.getByText("Malware risk assessment")).toBeInTheDocument();
    expect(screen.getByText("Sends SMS from code")).toBeInTheDocument();
    expect(screen.queryByText("SMS access")).not.toBeInTheDocument(); // privacy indicators kept out of malware list
    expect(screen.getByText(/not available \(no trained APK model\)/)).toBeInTheDocument();
  });
});
