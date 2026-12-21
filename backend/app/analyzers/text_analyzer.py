"""
TXT / message analysis: language identification, suspicious URL extraction,
rule-based scam category indicators. The ML scam classifier is applied later
by detection/hybrid.py (only for languages the model was evaluated on).

URLs are never visited.
"""
from __future__ import annotations

from pathlib import Path

from ..ml.features.text_features import detect_language
from .base import AnalysisOutput, truncate
from .scam_lexicon import match_categories, sensitive_requests
from .url_analysis import extract_urls, summarize_urls

MAX_CHARS = 200_000


def decode_bytes(data: bytes) -> tuple[str, str]:
    for enc in ("utf-8-sig", "utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig", "cp1252"):
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace"), "utf-8 (with replacement)"


def analyze_text(text: str, fmt: str = "txt") -> AnalysisOutput:
    out = AnalysisOutput(format=fmt)
    text = text[:MAX_CHARS]
    out.text = text
    lang = detect_language(text)
    urls = extract_urls(text)
    url_report = summarize_urls(urls)
    cats = match_categories(text, lang["code"])
    sens = sensitive_requests(text, lang["code"])

    out.metadata = {
        "language": lang, "characters": len(text), "words": len(text.split()),
        "urls": url_report, "scam_categories": cats, "sensitive_requests": sens,
        "preview": truncate(text, 600),
    }

    risky = [u for u in url_report if u["score"] >= 0.35]
    if risky:
        out.add("text.suspicious_url", "Suspicious link",
                f"{len(risky)} link(s) show phishing traits: " + "; ".join(risky[0]["reasons"][:3]) + ".",
                "high" if any(u["score"] >= 0.6 for u in risky) else "medium", source="url",
                count=len(risky), evidence=truncate(risky[0]["url"], 200))
    elif urls:
        out.add("text.links", "Contains links", f"{len(urls)} link(s) found. Verify before clicking.", "info",
                source="url", count=len(urls))

    if sens:
        out.add("text.sensitive_request", "Requests sensitive information",
                "The message mentions secrets such as OTPs, PINs or passwords. Legitimate organisations "
                "never ask you to share these.", "high", source="context", evidence=", ".join(sens))

    for c in cats:
        # Category hints are weak signals on their own; several together are stronger.
        sev = "medium" if c["category"] in ("credential", "lottery", "payment") else "low"
        out.add(f"text.category.{c['category']}", f"Rule-based hint: {c['label']}",
                c["description"], sev, source="context", evidence="Matched: " + ", ".join(c["matches"]))

    if not text.strip():
        out.errors.append("The text is empty")
        out.complete = False
    return out


def analyze(path: Path) -> AnalysisOutput:
    data = path.read_bytes()
    text, enc = decode_bytes(data[: MAX_CHARS * 4])
    out = analyze_text(text, "txt")
    out.metadata["encoding"] = enc
    return out
