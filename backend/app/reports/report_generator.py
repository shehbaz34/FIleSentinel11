"""
Professional PDF security reports (ReportLab).

Every value in the report comes from the stored scan result — nothing is
invented. Sections that do not apply (e.g. permissions for a PDF) are omitted.
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

NAVY = colors.HexColor("#0f1b33")
BLUE = colors.HexColor("#2370cd")
INK = colors.HexColor("#1b2333")
MUTED = colors.HexColor("#5b6780")
LINE = colors.HexColor("#d5dbe7")
RISK = {"Low Risk": "#0a8a1c", "Suspicious": "#b87e00", "High Risk": "#c62f30", "Inconclusive": "#5f6b80"}

LIMITATIONS = [
    "FileGuard AI performs static analysis only. Files are not executed, so behaviour that appears only at run time is not observed.",
    "The risk score is a heuristic combination of machine-learning, signature and structural evidence. It is not a calibrated probability of maliciousness.",
    "A Low Risk result means no significant indicators were found. It is not a guarantee that the file is safe.",
    "Machine-learning models reflect their training datasets and may miss novel or deliberately evasive threats.",
    "Signature rules detect only the patterns they describe.",
]


def _styles():
    ss = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=ss["Title"], fontName="Helvetica-Bold", fontSize=20, textColor=colors.white,
                                alignment=TA_LEFT, spaceAfter=0, leading=24),
        "sub": ParagraphStyle("s", parent=ss["Normal"], fontSize=9, textColor=colors.HexColor("#c8d4ea"), leading=12),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=12.5, textColor=NAVY,
                             spaceBefore=12, spaceAfter=6),
        "body": ParagraphStyle("b", parent=ss["Normal"], fontSize=9.5, textColor=INK, leading=13),
        "small": ParagraphStyle("sm", parent=ss["Normal"], fontSize=8.5, textColor=MUTED, leading=11),
        "mono": ParagraphStyle("m", parent=ss["Normal"], fontName="Courier", fontSize=8, textColor=INK, leading=10),
        "cell": ParagraphStyle("c", parent=ss["Normal"], fontSize=8.5, textColor=INK, leading=11),
    }


def _p(text: Any, style) -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "—")), style)


def _table(rows, widths, header=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f8")),
                  ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
    t.setStyle(TableStyle(style))
    return t


def _header_footer(canvas, doc):
    canvas.saveState()
    w, h = A4
    canvas.setFillColor(MUTED)
    canvas.setFont("Helvetica", 7.5)
    canvas.drawString(18 * mm, 10 * mm, "FileGuard AI — static security analysis report")
    canvas.drawRightString(w - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_report(scan: dict) -> bytes:
    """Build a PDF report from the API's scan detail dictionary."""
    s = _styles()
    r = scan.get("result") or {}
    risk = r.get("risk") or {}
    cls = scan.get("classification") or "Inconclusive"
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=14 * mm,
                            bottomMargin=18 * mm, title=f"FileGuard AI report — {scan.get('filename')}",
                            author="FileGuard AI")
    W = A4[0] - 36 * mm
    story: list = []

    # --- Banner ------------------------------------------------------------
    banner = Table([[Paragraph("FileGuard AI", s["title"]),
                     Paragraph(f"Security Analysis Report<br/>Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
                               s["sub"])]], colWidths=[W * 0.55, W * 0.45])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NAVY), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                ("LEFTPADDING", (0, 0), (-1, -1), 12), ("TOPPADDING", (0, 0), (-1, -1), 12),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 12)]))
    story += [banner, Spacer(1, 10)]

    # --- Verdict -------------------------------------------------------------
    score = risk.get("score")
    verdict = Table([[
        Paragraph(f'<font size="26" color="{RISK.get(cls, "#000")}"><b>{"—" if score is None else round(score)}</b></font>'
                  f'<font size="9" color="#5b6780"> / 100</font>', s["body"]),
        Paragraph(f'<font size="15" color="{RISK.get(cls, "#000")}"><b>{escape(cls)}</b></font><br/>'
                  f'<font size="8.5" color="#5b6780">Confidence: {escape(str(risk.get("confidence", "—")))}. '
                  f'{escape(risk.get("note", ""))}</font>', s["body"]),
    ]], colWidths=[W * 0.25, W * 0.75])
    verdict.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.8, LINE), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                 ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                                 ("LEFTPADDING", (0, 0), (-1, -1), 10)]))
    story.append(verdict)

    # --- File information ---------------------------------------------------
    story.append(Paragraph("File information", s["h2"]))
    info = [
        ["Filename", scan.get("filename")],
        ["Detected format", f"{str(scan.get('file_format', '')).upper()} — {r.get('file_type_detail', '')}"],
        ["Declared extension", f".{scan.get('declared_extension') or '(none)'}"],
        ["File size", f"{scan.get('file_size', 0):,} bytes"],
        ["SHA-256", scan.get("sha256")],
        ["Scan date", scan.get("scan_date")],
        ["Scan duration", f"{scan.get('scan_duration_ms')} ms"],
        ["Model version", scan.get("model_version") or "No ML model applied"],
    ]
    story.append(_table([[_p(k, s["cell"]), _p(v, s["mono"] if k == "SHA-256" else s["cell"])] for k, v in info],
                        [W * 0.25, W * 0.75], header=False))

    # --- Score explanation --------------------------------------------------
    story.append(Paragraph("How the risk score was calculated", s["h2"]))
    comps = risk.get("components", {})
    if comps:
        rows = [["Component", "Score (0–100)", "Weight"]] + [
            [{"ml": "Machine learning", "signature": "Signature (YARA)", "structural": "Structural analysis"}.get(k, k),
             f"{v['score']:.1f}", f"{v['weight'] * 100:.0f}%"] for k, v in comps.items()]
        story.append(_table(rows, [W * 0.5, W * 0.25, W * 0.25]))
        story.append(Spacer(1, 4))
    story.append(Paragraph("Score = 0.6 × strongest component + 0.4 × weighted average of available components; "
                           "a critical indicator raises the score to at least 75. Thresholds: 0–30 Low Risk, "
                           "31–70 Suspicious, 71–100 High Risk.", s["small"]))
    for e in risk.get("explanation", []):
        story.append(Paragraph("• " + escape(e), s["body"]))

    # --- Indicators -----------------------------------------------------------
    inds = r.get("indicators", [])
    story.append(Paragraph(f"Detected indicators ({len(inds)})", s["h2"]))
    if inds:
        rows = [["Severity", "Indicator", "Source", "Explanation"]]
        for i in inds[:60]:
            desc = i.get("description", "")
            if i.get("evidence"):
                desc += f"  Evidence: {str(i['evidence'])[:200]}"
            rows.append([_p(i.get("severity", "").upper(), s["cell"]), _p(i.get("title"), s["cell"]),
                         _p(i.get("source"), s["cell"]), _p(desc, s["cell"])])
        story.append(_table(rows, [W * 0.12, W * 0.24, W * 0.13, W * 0.51]))
    else:
        story.append(_p("No threat indicators were detected.", s["body"]))

    # --- ML findings + XAI ---------------------------------------------------
    ml = r.get("ml", {})
    story.append(Paragraph("Machine-learning findings", s["h2"]))
    if ml.get("predicted"):
        story.append(_p(f"Model: {ml.get('algorithm')} ({ml.get('version')}). Predicted class: {ml.get('label')}. "
                        f"Probability of the positive class: {ml.get('probability', 0):.2%} "
                        f"(decision threshold {ml.get('threshold', 0.5):.0%}).", s["body"]))
        contribs = (ml.get("explanation") or {}).get("contributions", [])
        if contribs:
            story.append(Spacer(1, 4))
            story.append(_p(f"Explainable AI — {ml['explanation'].get('method')}. Top features influencing this prediction:",
                            s["small"]))
            rows = [["Feature", "Value", "Contribution", "Effect"]] + [
                [_p(c["feature"], s["cell"]), _p(c.get("value", "—"), s["cell"]), f"{c['contribution']:+.4f}",
                 _p(c.get("direction", ""), s["cell"])] for c in contribs[:10]]
            story.append(_table(rows, [W * 0.35, W * 0.15, W * 0.18, W * 0.32]))
    else:
        story.append(_p(ml.get("reason") or "No machine-learning model was applied to this file.", s["body"]))

    # --- Signatures ---------------------------------------------------------
    yara = r.get("yara_matches", [])
    story.append(Paragraph("Signature-based detection (YARA)", s["h2"]))
    if yara:
        rows = [["Rule", "Severity", "Description"]] + [
            [_p(m["rule"], s["mono"]), _p(m.get("severity"), s["cell"]), _p(m.get("description"), s["cell"])] for m in yara]
        story.append(_table(rows, [W * 0.32, W * 0.13, W * 0.55]))
    else:
        story.append(_p("No signatures matched.", s["body"]))

    # --- Format specific: APK context / sanitization ---------------------------
    ctx = (r.get("metadata") or {}).get("context")
    if ctx:
        story.append(Paragraph("Contextual permission analysis", s["h2"]))
        story.append(_p(f"Application category: {ctx.get('category')} ({ctx.get('category_source')}). "
                        f"Contextual privacy risk score: {ctx.get('privacy_score')}/100.", s["body"]))
        rows = [["Permission", "Classification", "Explanation"]] + [
            [_p(p["permission"], s["mono"]), _p(p["classification"], s["cell"]), _p(p.get("explanation"), s["cell"])]
            for p in ctx.get("permissions", [])[:60]]
        story.append(_table(rows, [W * 0.38, W * 0.2, W * 0.42]))

    for san in scan.get("sanitizations", []):
        story.append(Paragraph("PDF sanitization", s["h2"]))
        story.append(_p(f"Status: {san.get('status')}. Risk before: {san.get('original_score')} "
                        f"({san.get('original_classification')}); after: {san.get('sanitized_score')} "
                        f"({san.get('sanitized_classification')}).", s["body"]))
        for item in san.get("removed", []):
            story.append(_p(f"• Removed: {item}", s["body"]))
        story.append(_p("Sanitization reduces risk but cannot guarantee complete safety. Forms and digital signatures "
                        "may no longer work in the sanitized copy.", s["small"]))

    # --- Errors / limitations ----------------------------------------------------
    story.append(Paragraph("Security recommendations", s["h2"]))
    for rec in r.get("recommendations", []):
        story.append(Paragraph("• " + escape(rec), s["body"]))

    lim = [Paragraph("Analysis limitations", s["h2"])]
    for e in r.get("errors", []):
        lim.append(Paragraph("• " + escape(f"This scan: {e}"), s["body"]))
    for l in LIMITATIONS:
        lim.append(Paragraph("• " + escape(l), s["small"]))
    story.append(KeepTogether(lim))

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    return buf.getvalue()
