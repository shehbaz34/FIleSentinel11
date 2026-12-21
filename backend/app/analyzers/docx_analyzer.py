"""
DOCX (Office Open XML) analysis: macros (oletools/olevba), embedded OLE
objects, ActiveX, DDE fields, external relationships (remote templates,
linked objects, hyperlinks). The document is never opened in Word.
"""
from __future__ import annotations

import re
import zipfile
from pathlib import Path

from ..config import get_settings
from .base import AnalysisOutput, truncate
from .nested import EXECUTABLE_EXTS
from .url_analysis import extract_urls, summarize_urls

_REL = re.compile(rb"<Relationship\b[^>]*>", re.IGNORECASE)
_ATTR = re.compile(rb'(\w+)="([^"]*)"')
_TEXT = re.compile(rb"<w:t[^>]*>([^<]*)</w:t>")
_DDE = re.compile(rb"\b(DDEAUTO|DDE)\b", re.IGNORECASE)
_INSTR = re.compile(rb"<w:instrText[^>]*>([^<]*)</w:instrText>|w:instr=\"([^\"]*)\"", re.IGNORECASE)
MAX_PART = 20 * 1024 * 1024


def _read(zf: zipfile.ZipFile, name: str) -> bytes:
    info = zf.getinfo(name)
    if info.file_size > MAX_PART:
        return b""
    with zf.open(info) as fh:
        return fh.read(MAX_PART + 1)[:MAX_PART]


def _macro_analysis(data: bytes, out: AnalysisOutput) -> None:
    try:
        from oletools.olevba import VBA_Parser
    except ImportError:
        out.errors.append("oletools not installed: macro analysis skipped")
        return
    try:
        vp = VBA_Parser("document.docx", data=data)
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"olevba could not parse the document: {exc.__class__.__name__}")
        return
    try:
        if not vp.detect_vba_macros():
            return
        results = vp.analyze_macros() or []
        auto = sorted({kw for t, kw, _ in results if t == "AutoExec"})
        susp = sorted({kw for t, kw, _ in results if t == "Suspicious"})
        iocs = sorted({kw for t, kw, _ in results if t == "IOC"})
        obf = sorted({t for t, _, _ in results if t in ("Hex String", "Base64 String", "Dridex string", "VBA string")})
        modules = [truncate(code, 600) for (_, _, _, code) in list(vp.extract_macros())[:3]]
        out.metadata["macros"] = {"autoexec": auto, "suspicious": susp, "iocs": iocs[:20], "obfuscation": obf,
                                  "module_previews": modules}
        sev = "high" if auto and susp else "medium"
        out.add("docx.macro", "VBA macros present",
                "The document contains VBA macro code. Macros can run commands, download malware or steal data. "
                "A .docx file should not normally contain macros at all.", sev,
                evidence=("Auto-run: " + ", ".join(auto[:5])) if auto else None)
        if auto:
            out.add("docx.macro_autoexec", "Macro runs automatically",
                    "A macro is triggered when the document opens or closes.", "high", evidence=", ".join(auto[:5]))
        if susp:
            out.add("docx.macro_suspicious", "Suspicious macro behaviour",
                    "Macro code uses keywords associated with malware (shell execution, file download, "
                    "process creation, obfuscation).", "high", evidence=", ".join(susp[:8]))
        if obf:
            out.add("docx.macro_obfuscation", "Obfuscated macro strings",
                    "Encoded strings (hex/base64) hide what the macro really does.", "medium", evidence=", ".join(obf))
    finally:
        vp.close()


def analyze(path: Path) -> AnalysisOutput:
    out = AnalysisOutput(format="docx")
    data = path.read_bytes()
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        out.errors.append(f"Document container could not be opened: {exc.__class__.__name__}")
        out.complete = False
        return out

    s = get_settings()
    with zf:
        names = zf.namelist()
        if len(names) > s.max_archive_members or sum(i.file_size for i in zf.infolist()) > \
                s.max_archive_total_uncompressed_mb * 1024 * 1024:
            out.add("docx.oversized", "Abnormally large document container",
                    "The document expands to an unusually large size (possible decompression bomb).", "high")
            out.complete = False
            out.errors.append("Document exceeds decompression limits")
            return out

        embeddings = [n for n in names if n.startswith("word/embeddings/")]
        activex = [n for n in names if n.startswith("word/activeX/")]
        has_vba = any(n.lower().endswith("vbaproject.bin") for n in names)

        # --- Relationships -----------------------------------------------------
        external = []
        for rel_name in [n for n in names if n.endswith(".rels")]:
            for m in _REL.finditer(_read(zf, rel_name)):
                attrs = {k.decode(): v.decode("utf-8", "replace") for k, v in _ATTR.findall(m.group(0))}
                if attrs.get("TargetMode", "").lower() == "external":
                    external.append({"type": attrs.get("Type", "").rsplit("/", 1)[-1],
                                     "target": attrs.get("Target", "")[:500], "part": rel_name})

        # --- Text, fields ---------------------------------------------------------
        doc_xml = _read(zf, "word/document.xml") if "word/document.xml" in names else b""
        text = " ".join(t.decode("utf-8", "replace") for t in _TEXT.findall(doc_xml))
        instr = " ".join((a or b).decode("utf-8", "replace") for a, b in _INSTR.findall(doc_xml))
        dde = bool(_DDE.search(instr.encode()))

        embedded_names = []
        for n in embeddings[:20]:
            blob = _read(zf, n)
            fname = n.rsplit("/", 1)[-1]
            # OLE Package objects carry an original file name (e.g. invoice.exe)
            pkg = re.search(rb"([\w\- ]{1,80}\.(?:" + "|".join(e.encode() for e in EXECUTABLE_EXTS) + rb"))\x00",
                            blob[:4096], re.IGNORECASE)
            embedded_names.append({"part": fname, "size": len(blob),
                                   "packaged_file": pkg.group(1).decode("latin-1") if pkg else None})

    out.text = text[:20000] or None
    out.metadata = {"parts": len(names), "embeddings": embedded_names, "activex_parts": len(activex),
                    "external_relationships": external[:50], "has_vba_project": has_vba,
                    "word_count": len(text.split()), "text_preview": truncate(text, 500)}

    if has_vba:
        _macro_analysis(data, out)
    for e in external:
        if e["type"] == "attachedTemplate":
            out.add("docx.external_template", "Remote template injection",
                    "The document loads its template from a remote address when opened. Attackers use this to "
                    "fetch malicious macros after the file has passed security checks.", "high", source="url",
                    evidence=e["target"])
        elif e["type"] in ("oleObject", "frame", "subDocument"):
            out.add("docx.external_object", "Remote linked object",
                    f"A {e['type']} is loaded from an external location, which can trigger downloads or "
                    "credential leaks (NTLM) when the document opens.", "high", source="url", evidence=e["target"])
    if dde:
        out.add("docx.dde", "DDE field (command execution)",
                "Dynamic Data Exchange fields can launch programs when the document is opened.", "high",
                evidence=truncate(instr, 200))
    if embedded_names:
        risky = [e for e in embedded_names if e["packaged_file"]]
        out.add("docx.embedded_object", "Embedded objects",
                f"{len(embedded_names)} embedded object(s). Embedded files can hide executables inside documents.",
                "high" if risky else "low", count=len(embedded_names),
                evidence=", ".join(e["packaged_file"] for e in risky) or None)
    if activex:
        out.add("docx.activex", "ActiveX controls",
                "ActiveX controls can run code and have been used in document exploits.", "medium", count=len(activex))

    links = [e["target"] for e in external if e["type"] == "hyperlink"]
    urls = list(dict.fromkeys(links + extract_urls(text)))[:100]
    report = summarize_urls(urls)
    out.metadata["urls"] = report
    risky_urls = [u for u in report if u["score"] >= 0.35]
    if risky_urls:
        out.add("docx.suspicious_links", "Suspicious links",
                "Links show phishing characteristics: " + "; ".join(risky_urls[0]["reasons"][:3]) + ".",
                "medium", source="url", count=len(risky_urls), evidence=risky_urls[0]["url"][:200])
    elif urls:
        out.add("docx.links", "External links", f"{len(urls)} external link(s).", "info", source="url")
    return out
