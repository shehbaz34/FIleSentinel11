"""
E-mail (.eml) analysis: header authenticity checks, phishing content,
HTML link deception, and recursive attachment analysis (reusing the other
analyzers). Links are never visited; attachments are never opened.
"""
from __future__ import annotations

import html
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from pathlib import Path

from ..config import get_settings
from .base import AnalysisOutput, truncate
from .nested import analyze_item, extension_flags
from .text_analyzer import analyze_text
from .url_analysis import BRAND_KEYWORDS, BRAND_OFFICIAL_SUFFIXES

SUPPORTS_DEPTH = True
_TAG = re.compile(r"<[^>]+>")
_A = re.compile(r"<a\b[^>]*href\s*=\s*[\"']?([^\"' >]+)[^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL)
_LOOKALIKE = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "$": "s", "@": "a"})
MAX_ATTACHMENTS = 20


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def _html_to_text(h: str) -> str:
    h = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", h)
    return html.unescape(_TAG.sub(" ", h))


def analyze(path: Path, depth: int = 0) -> AnalysisOutput:
    s = get_settings()
    data = path.read_bytes()
    try:
        msg = BytesParser(policy=policy.default).parsebytes(data)
    except Exception as exc:  # noqa: BLE001
        out = AnalysisOutput(format="eml")
        out.errors.append(f"E-mail could not be parsed: {exc.__class__.__name__}")
        out.complete = False
        return out

    def header(name: str) -> str:
        try:
            return str(msg.get(name, "") or "")
        except Exception:  # noqa: BLE001  - malformed headers
            return ""

    from_name, from_addr = parseaddr(header("From"))
    reply_to = parseaddr(header("Reply-To"))[1]
    return_path = parseaddr(header("Return-Path"))[1]
    from_dom = _domain(from_addr)
    auth = header("Authentication-Results").lower()

    # --- Body ---------------------------------------------------------------------
    plain, html_body = "", ""
    attachments = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = part.get_content_disposition()
        fname = part.get_filename()
        if disp == "attachment" or fname:
            attachments.append(part)
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:  # noqa: BLE001
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", "replace")
        if ctype == "text/plain" and isinstance(content, str):
            plain += content + "\n"
        elif ctype == "text/html" and isinstance(content, str):
            html_body += content + "\n"

    body_text = plain or _html_to_text(html_body)
    subject = header("Subject")
    out = analyze_text(f"{subject}\n{body_text}", "eml")
    out.format = "eml"
    lang_meta = out.metadata
    # Re-prefix text indicators so recommendations/ids reflect e-mail context
    for ind in out.indicators:
        ind.id = ind.id.replace("text.", "eml.", 1)

    out.metadata = {
        "from": header("From")[:300], "from_domain": from_dom, "to": [a for _, a in getaddresses([header("To")])][:10],
        "reply_to": reply_to, "return_path": return_path, "subject": subject[:300], "date": header("Date"),
        "message_id": header("Message-ID")[:200], "received_hops": len(msg.get_all("Received", []) or []),
        "authentication_results": header("Authentication-Results")[:500],
        "language": lang_meta.get("language"), "urls": lang_meta.get("urls", []),
        "scam_categories": lang_meta.get("scam_categories", []), "sensitive_requests": lang_meta.get("sensitive_requests", []),
        "body_preview": truncate(body_text, 800), "has_html": bool(html_body), "attachments": [],
    }

    # --- Header checks ----------------------------------------------------------------
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", auth)
        if m and m.group(1) in ("fail", "softfail", "permerror"):
            out.add(f"eml.{mech}_fail", f"{mech.upper()} check failed",
                    f"The receiving server reported {mech.upper()}={m.group(1)}: the sender's domain did not "
                    "authorise this message. This is a strong sign of spoofing.", "high" if mech != "dkim" else "medium",
                    evidence=m.group(0))
    if reply_to and _domain(reply_to) and _domain(reply_to) != from_dom:
        out.add("eml.reply_to_mismatch", "Reply-To differs from sender",
                f"Replies go to {_domain(reply_to)} instead of the sender's domain {from_dom}. Scammers use this to "
                "receive answers while impersonating someone else.", "medium", evidence=reply_to)
    if return_path and _domain(return_path) and from_dom and _domain(return_path) != from_dom:
        out.add("eml.return_path_mismatch", "Return-Path differs from sender",
                "The envelope sender domain differs from the visible From domain.", "low", evidence=return_path)
    brand_in_name = [b for b in BRAND_KEYWORDS if b in from_name.lower() or b in from_dom.translate(_LOOKALIKE)]
    if brand_in_name and from_dom and not from_dom.endswith(BRAND_OFFICIAL_SUFFIXES):
        out.add("eml.brand_spoof", "Sender impersonates a known brand",
                f"The sender presents itself as '{brand_in_name[0]}' but writes from {from_dom}, which is not an "
                "official domain of that brand.", "high", evidence=header("From")[:200])
    if from_dom and from_dom.translate(_LOOKALIKE) != from_dom and any(
            b in from_dom.translate(_LOOKALIKE) for b in BRAND_KEYWORDS):
        out.add("eml.lookalike_domain", "Look-alike sender domain",
                f"'{from_dom}' replaces letters with digits/symbols to imitate a real brand.", "high", evidence=from_dom)

    # --- HTML deception ---------------------------------------------------------------
    if html_body:
        deceptive = []
        for href, label in _A.findall(html_body):
            shown = _TAG.sub("", label).strip()
            if re.match(r"(?i)https?://|www\.", shown):
                shown_host = re.sub(r"(?i)^https?://", "", shown).split("/")[0].lower()
                real_host = re.sub(r"(?i)^https?://", "", href).split("/")[0].lower()
                if shown_host and real_host and shown_host != real_host:
                    deceptive.append(f"shows {shown_host} → goes to {real_host}")
        if deceptive:
            out.add("eml.deceptive_link", "Link text hides the real destination",
                    "A link displays one web address but actually points to a different one.", "high",
                    count=len(deceptive), evidence=deceptive[0])
        if re.search(r"(?i)<form\b", html_body):
            out.add("eml.html_form", "Form inside the e-mail",
                    "The e-mail contains an input form; legitimate senders do not collect data inside e-mails.",
                    "medium")
        if re.search(r"(?i)<script\b", html_body):
            out.add("eml.html_script", "Script in HTML body", "The HTML body contains JavaScript.", "medium")

    # --- Attachments ---------------------------------------------------------------------
    for part in attachments[:MAX_ATTACHMENTS]:
        name = part.get_filename() or "attachment.bin"
        try:
            blob = part.get_payload(decode=True) or b""
        except Exception:  # noqa: BLE001
            blob = b""
        flags = extension_flags(name)
        out.metadata["attachments"].append({"name": name[:200], "size": len(blob), "content_type": part.get_content_type(),
                                            **flags})
        if flags["double_extension"]:
            out.add("eml.attachment_double_ext", "Disguised attachment",
                    f"'{name}' hides an executable type behind a document-like name.", "critical", evidence=name)
        elif flags["executable_ext"]:
            out.add("eml.attachment_executable", "Executable attachment",
                    f"'{name}' is an executable or script type, which is rarely sent legitimately.", "high", evidence=name)
        if len(blob) > s.max_archive_member_mb * 1024 * 1024:
            out.children.append({"name": name[:200], "size": len(blob), "skipped": "Exceeds size limit"})
            continue
        out.children.append(analyze_item(blob, name, depth))
    if len(attachments) > MAX_ATTACHMENTS:
        out.errors.append(f"Only the first {MAX_ATTACHMENTS} attachments were analysed")

    if not (subject or body_text.strip() or attachments):
        out.errors.append("The message has no readable content")
        out.complete = False
    return out
