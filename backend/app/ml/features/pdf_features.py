"""
PDF feature extraction — SINGLE SOURCE OF TRUTH for training and inference.

The trained PDF model uses features from the CIC-Evasive-PDFMal2022 dataset
(Issakhani et al., ICISSP 2022). That dataset's *structural* features are the
keyword counts produced by Didier Stevens' PDFiD tool; we re-implement the same
counting rules here so a live upload produces the same feature values the
model was trained on.

The dataset's *general* features (metadata size, image count, ...) were
extracted with PyMuPDF by the dataset authors and their exact procedure is not
fully documented, so by default the model only uses general features whose
meaning is unambiguous (pages, encryption, embedded file count, header version).
See docs/MACHINE_LEARNING.md -> "Feature compatibility".
"""
from __future__ import annotations

import re

# (feature name in the CIC CSV, PDFiD keyword)
PDFID_KEYWORDS: list[tuple[str, str]] = [
    ("obj", "obj"),
    ("endobj", "endobj"),
    ("stream", "stream"),
    ("endstream", "endstream"),
    ("xref", "xref"),
    ("trailer", "trailer"),
    ("startxref", "startxref"),
    ("pageno", "/Page"),
    ("encrypt", "/Encrypt"),
    ("ObjStm", "/ObjStm"),
    ("JS", "/JS"),
    ("Javascript", "/JavaScript"),
    ("AA", "/AA"),
    ("OpenAction", "/OpenAction"),
    ("Acroform", "/AcroForm"),
    ("JBIG2Decode", "/JBIG2Decode"),
    ("RichMedia", "/RichMedia"),
    ("launch", "/Launch"),
    ("EmbeddedFile", "/EmbeddedFile"),
    ("XFA", "/XFA"),
]
COLORS_FEATURE = "Colors"  # count of /Colors values > 2^24 (PDFiD heuristic)

# Default model feature set: PDFiD structure + unambiguous general features.
GENERAL_ROBUST = ["pages", "isEncrypted", "embedded files", "header"]
MODEL_FEATURES: list[str] = [name for name, _ in PDFID_KEYWORDS] + [COLORS_FEATURE] + GENERAL_ROBUST

_NAME_RE = re.compile(rb"/[^\s/<>\[\]()%{}]+")
_WORD_RE = re.compile(rb"(?<![A-Za-z0-9])(obj|endobj|stream|endstream|xref|trailer|startxref)(?![A-Za-z0-9])")
_HEX_ESC = re.compile(rb"#([0-9A-Fa-f]{2})")
_COLORS_RE = re.compile(rb"/Colors\s+(\d+)")
_HEADER_RE = re.compile(rb"%PDF-(\d)\.(\d)")


def _normalize_name(raw: bytes) -> tuple[str, bool]:
    """Decode #xx escapes in a PDF name. Returns (name, was_obfuscated)."""
    if b"#" not in raw:
        return raw.decode("latin-1"), False
    decoded = _HEX_ESC.sub(lambda m: bytes([int(m.group(1), 16)]), raw)
    return decoded.decode("latin-1"), decoded != raw


def pdfid_counts(data: bytes) -> tuple[dict[str, int], dict[str, int]]:
    """Return (counts by CIC feature name, obfuscated-name counts)."""
    wanted = {kw: feat for feat, kw in PDFID_KEYWORDS if kw.startswith("/")}
    counts = {feat: 0 for feat, _ in PDFID_KEYWORDS}
    obfuscated = {feat: 0 for feat, _ in PDFID_KEYWORDS}

    for m in _WORD_RE.finditer(data):
        counts[m.group(1).decode()] += 1

    for m in _NAME_RE.finditer(data):
        name, obf = _normalize_name(m.group(0))
        feat = wanted.get(name)
        if feat:
            counts[feat] += 1
            if obf:
                obfuscated[feat] += 1

    counts[COLORS_FEATURE] = sum(1 for m in _COLORS_RE.finditer(data) if int(m.group(1)) > 2**24)
    return counts, obfuscated


def header_version(data: bytes) -> float:
    m = _HEADER_RE.search(data[:1024])
    return float(f"{m.group(1).decode()}.{m.group(2).decode()}") if m else -1.0


def parse_cic_value(value) -> float:
    """Convert a raw CIC CSV cell (e.g. '3', '1(1)', 'Yes', '%PDF-1.7', '-1') to float."""
    if value is None:
        return -1.0
    if isinstance(value, (int, float)):
        return float(value)
    s = str(value).strip()
    low = s.lower()
    if low in ("yes", "true"):
        return 1.0
    if low in ("no", "false"):
        return 0.0
    if "%pdf" in low or low.startswith("pdf"):
        m = re.search(r"(\d)\.(\d)", s)
        return float(f"{m.group(1)}.{m.group(2)}") if m else -1.0
    m = re.match(r"^-?\d+(\.\d+)?", s)  # '1(1)' -> 1 (PDFiD 'count(obfuscated)')
    return float(m.group(0)) if m else -1.0
