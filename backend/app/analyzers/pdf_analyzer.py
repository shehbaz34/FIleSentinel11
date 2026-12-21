"""
Static PDF analysis.

Extracts:
  * PDFiD-compatible keyword counts (ML features, see ml/features/pdf_features.py)
  * JavaScript, automatic actions, launch actions, embedded files, forms
  * Hyperlinks (analysed as strings — never visited)
  * Structural anomalies (header offset, data after EOF, obfuscated names, parse errors)

Never renders or executes the document.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from ..ml.features.pdf_features import header_version, pdfid_counts
from .base import AnalysisOutput, truncate
from .url_analysis import summarize_urls

_EOF_RE = re.compile(rb"%%EOF")
logging.getLogger("pypdf").setLevel(logging.ERROR)  # malformed input is expected


def _pikepdf_details(path: Path, out: AnalysisOutput) -> dict:
    """Walk objects with pikepdf to collect JS snippets, URIs, embedded files, actions."""
    import pikepdf

    info = {"javascript": [], "uris": [], "embedded_files": [], "launch": [], "general": {}}
    try:
        pdf = pikepdf.open(path)
    except pikepdf.PasswordError:
        out.add("pdf.password", "Password-protected PDF",
                "The document requires a password, so its content could not be fully inspected. "
                "Encryption is sometimes used to hide malicious content from scanners.", "medium")
        out.complete = False
        out.errors.append("PDF is password protected; deep inspection skipped")
        return info
    except Exception as exc:  # noqa: BLE001  - malformed input is expected
        out.errors.append(f"pikepdf could not parse the document: {exc.__class__.__name__}")
        # Object-level inspection is impossible, so hidden content cannot be ruled out.
        out.complete = False
        return info

    with pdf:
        g = info["general"]
        g["pages"] = len(pdf.pages)
        g["isEncrypted"] = 1 if pdf.is_encrypted else 0
        g["objects"] = len(pdf.objects)
        try:
            docinfo = pdf.docinfo
            g["title"] = str(docinfo.get("/Title", ""))[:200]
            g["producer"] = str(docinfo.get("/Producer", ""))[:200]
            g["creator"] = str(docinfo.get("/Creator", ""))[:200]
        except Exception:  # noqa: BLE001
            pass
        try:
            g["embedded files"] = len(pdf.attachments)
            info["embedded_files"] = [truncate(str(n), 120) for n in list(pdf.attachments.keys())[:50]]
        except Exception:  # noqa: BLE001
            g["embedded files"] = 0

        for obj in pdf.objects:
            if not isinstance(obj, pikepdf.Dictionary):
                continue
            try:
                if "/JS" in obj:
                    js = obj.JS
                    if isinstance(js, pikepdf.Stream):
                        code = js.read_bytes()[:4000].decode("latin-1", "replace")
                    else:
                        code = str(js)[:4000]
                    info["javascript"].append(truncate(code, 400))
                if obj.get("/S") == "/Launch":
                    target = obj.get("/F") or obj.get("/Win")
                    info["launch"].append(truncate(str(target), 200))
                if "/URI" in obj:
                    info["uris"].append(str(obj.URI)[:2000])
            except Exception:  # noqa: BLE001
                continue
    return info


def _text_sample(path: Path) -> tuple[str, bool]:
    """Extract a little text with pypdf (used for 'has text' and scam/URL checks)."""
    try:
        from pypdf import PdfReader

        reader = PdfReader(str(path), strict=False)
        chunks = []
        for page in reader.pages[:10]:
            chunks.append(page.extract_text() or "")
            if sum(map(len, chunks)) > 20000:
                break
        text = "\n".join(chunks)
        return text, bool(text.strip())
    except Exception:  # noqa: BLE001
        return "", False


def analyze(path: Path) -> AnalysisOutput:
    out = AnalysisOutput(format="pdf")
    data = path.read_bytes()

    # --- 1. PDFiD-compatible counts (ML features) ------------------------------
    counts, obfuscated = pdfid_counts(data)
    out.features.update({k: float(v) for k, v in counts.items()})
    out.features["header"] = header_version(data)

    # --- 2. Object-level inspection ------------------------------------------
    details = _pikepdf_details(path, out)
    general = details["general"]
    out.features["pages"] = float(general.get("pages", counts["pageno"]))
    out.features["isEncrypted"] = float(general.get("isEncrypted", 1 if counts["encrypt"] else 0))
    out.features["embedded files"] = float(general.get("embedded files", counts["EmbeddedFile"]))

    text, has_text = _text_sample(path)
    out.text = text[:20000] if text else None

    out.metadata = {
        "pdf_version": out.features["header"],
        "pages": general.get("pages"),
        "objects": general.get("objects"),
        "encrypted": bool(out.features["isEncrypted"]),
        "title": general.get("title"),
        "producer": general.get("producer"),
        "creator": general.get("creator"),
        "has_text": has_text,
        "keyword_counts": counts,
        "javascript_snippets": details["javascript"][:10],
        "embedded_files": details["embedded_files"],
        "launch_targets": details["launch"][:10],
    }

    # --- 3. Indicators ---------------------------------------------------------
    js_total = counts["JS"] + counts["Javascript"]
    if js_total:
        out.add("pdf.javascript", "Embedded JavaScript",
                "The PDF contains JavaScript. Legitimate documents rarely need scripts; "
                "malicious PDFs use them to exploit reader vulnerabilities or redirect users.",
                "high", count=js_total,
                evidence=details["javascript"][0] if details["javascript"] else None)
    if counts["OpenAction"] or counts["AA"]:
        sev = "high" if js_total or counts["launch"] else "medium"
        out.add("pdf.auto_action", "Automatic action on open",
                "The document defines actions (/OpenAction or /AA) that run automatically when "
                "it is opened or when pages/fields are viewed, without the user clicking anything.",
                sev, count=counts["OpenAction"] + counts["AA"])
    if counts["launch"]:
        out.add("pdf.launch", "Launch action",
                "A /Launch action asks the PDF reader to start an external program or open a file. "
                "This is a classic technique for running malware from a document.",
                "critical", count=counts["launch"],
                evidence=details["launch"][0] if details["launch"] else None)
    if counts["EmbeddedFile"] or general.get("embedded files"):
        out.add("pdf.embedded_file", "Embedded file attachment",
                "Files are hidden inside the PDF. Attackers use this to smuggle executables "
                "or scripts past e-mail filters.",
                "medium", count=max(counts["EmbeddedFile"], int(general.get("embedded files", 0))),
                evidence=", ".join(details["embedded_files"][:5]) or None)
    if counts["RichMedia"]:
        out.add("pdf.richmedia", "Rich media (Flash) content",
                "RichMedia annotations embed Flash or video, historically a common exploit vector.",
                "medium", count=counts["RichMedia"])
    if counts["JBIG2Decode"]:
        out.add("pdf.jbig2", "JBIG2 image compression",
                "JBIG2Decode filters have been abused in several reader exploits. Also used legitimately "
                "in scanned documents, so this is a weak signal.", "low", count=counts["JBIG2Decode"])
    if counts["XFA"]:
        out.add("pdf.xfa", "XFA form",
                "XML Forms Architecture can contain scripts and has had exploitable vulnerabilities.",
                "low", count=counts["XFA"])
    if counts["Acroform"]:
        out.add("pdf.acroform", "Interactive form",
                "The document contains an interactive form. Forms are common and usually benign, "
                "but can carry scripts or collect sensitive information.", "info", count=counts["Acroform"])
    if counts["ObjStm"]:
        out.add("pdf.objstm", "Compressed object streams",
                "Object streams compress PDF objects. Common in modern PDFs, but they also hide "
                "keywords from simple scanners.", "info", count=counts["ObjStm"])
    if counts["Colors"]:
        out.add("pdf.colors_overflow", "Abnormal /Colors value",
                "A /Colors value above 2^24 is a known trigger for an Adobe Reader integer-overflow exploit.",
                "high", count=counts["Colors"])
    obf_total = sum(obfuscated.values())
    if obf_total:
        names = [k for k, v in obfuscated.items() if v]
        out.add("pdf.obfuscated_names", "Obfuscated PDF keywords",
                "Keywords are written with hex escapes (e.g. /J#61vaScript) to evade detection. "
                "Legitimate PDF writers do not do this.", "high", count=obf_total,
                evidence=", ".join(names))
    if out.features["isEncrypted"]:
        out.add("pdf.encrypted", "Encrypted document",
                "The PDF is encrypted. Encryption can prevent scanners from seeing content.", "low")

    header_pos = data.find(b"%PDF-")
    if header_pos > 0:
        out.add("pdf.header_offset", "PDF header not at file start",
                f"The %PDF header starts at byte {header_pos}. Data placed before the header is a "
                "known trick for creating polyglot files.", "medium")
    last_eof = None
    for m in _EOF_RE.finditer(data):
        last_eof = m.end()
    if last_eof is None:
        out.add("pdf.no_eof", "Missing %%EOF marker",
                "The file has no end-of-file marker; it may be truncated or malformed.", "low")
    elif len(data) - last_eof > 1024 and data[last_eof:].strip(b"\r\n\x00 "):
        out.add("pdf.trailing_data", "Data after end of file",
                f"{len(data) - last_eof} bytes appear after the final %%EOF marker. "
                "Hidden payloads are sometimes appended this way.", "medium")

    # --- 4. Links -----------------------------------------------------------
    from .url_analysis import extract_urls

    urls = list(dict.fromkeys(details["uris"] + extract_urls(text or "")))[:100]
    url_report = summarize_urls(urls)
    out.metadata["urls"] = url_report
    risky = [u for u in url_report if u["score"] >= 0.35]
    if risky:
        out.add("pdf.suspicious_links", "Suspicious links",
                "Links in the document show phishing characteristics: "
                + "; ".join(risky[0]["reasons"][:3]) + ".",
                "medium" if len(risky) < 3 else "high", source="url", count=len(risky),
                evidence=truncate(risky[0]["url"], 200))
    elif urls:
        out.add("pdf.links", "External links", f"The document contains {len(urls)} external link(s).",
                "info", source="url", count=len(urls))

    if not general and not out.errors:
        out.errors.append("Object-level PDF parsing produced no data")
    if out.errors and not general:
        # Keyword counts still exist, but structural inspection failed: lower confidence.
        out.add("pdf.malformed", "Malformed PDF structure",
                "The PDF could not be parsed normally. Malformed structure can be accidental, "
                "but is also used to confuse security tools.", "medium")
    return out
