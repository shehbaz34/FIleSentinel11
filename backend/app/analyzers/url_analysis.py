"""
Static URL heuristics shared by the PDF, DOCX, TXT and EML analyzers.

URLs are only parsed as strings. FileGuard AI NEVER visits, resolves or
fetches any extracted URL.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

URL_RE = re.compile(
    r"""(?ix)
    \b(
      (?:https?|ftp)://[^\s<>"'(){}\[\]]+          # explicit scheme
      |
      www\.[a-z0-9\-]+(?:\.[a-z0-9\-]+)+[^\s<>"'(){}\[\]]*   # bare www.
    )
    """
)

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id", "v.gd", "t.ly", "lnkd.in",
}

# TLDs frequently abused in phishing campaigns (source: Spamhaus/Interisle
# "most abused TLD" reports). Being on this list is a weak signal only.
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga",
    "work", "rest", "support", "loan", "win", "bid", "icu", "cyou", "sbs", "buzz",
}

# Brands commonly impersonated (global + Indian banking/payment brands).
BRAND_KEYWORDS = {
    "paypal", "apple", "microsoft", "office365", "outlook", "google", "amazon", "netflix",
    "facebook", "instagram", "whatsapp", "sbi", "onlinesbi", "hdfc", "icici", "axis",
    "kotak", "paytm", "phonepe", "gpay", "npci", "bhim", "irctc", "incometax", "uidai",
}
BRAND_OFFICIAL_SUFFIXES = (
    "paypal.com", "apple.com", "microsoft.com", "office.com", "live.com", "google.com",
    "amazon.com", "amazon.in", "netflix.com", "facebook.com", "instagram.com",
    "whatsapp.com", "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "kotak.com", "paytm.com", "phonepe.com", "npci.org.in", "irctc.co.in",
    "incometax.gov.in", "uidai.gov.in",
)
LURE_WORDS = ("login", "signin", "verify", "update", "secure", "account", "kyc", "wallet",
              "bank", "password", "confirm", "unlock", "reward", "prize", "claim")


def extract_urls(text: str, limit: int = 200) -> list[str]:
    seen: dict[str, None] = {}
    for m in URL_RE.finditer(text):
        url = m.group(1).rstrip(".,;:!?)'\"")
        if url not in seen:
            seen[url] = None
            if len(seen) >= limit:
                break
    return list(seen)


def analyze_url(url: str) -> dict:
    """Return {'url', 'host', 'reasons': [...], 'score': 0..1} for one URL."""
    raw = url if "://" in url else "http://" + url
    reasons: list[str] = []
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
    except ValueError:
        return {"url": url, "host": "", "reasons": ["Malformed URL"], "score": 0.4}

    score = 0.0
    try:
        ipaddress.ip_address(host)
        reasons.append("Uses a raw IP address instead of a domain name")
        score += 0.35
    except ValueError:
        pass

    if host in URL_SHORTENERS:
        reasons.append("URL shortener hides the real destination")
        score += 0.25
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("Punycode domain (possible look-alike characters)")
        score += 0.3
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        reasons.append(f"Top-level domain '.{tld}' is frequently abused")
        score += 0.15
    if "@" in (parts.netloc or ""):
        reasons.append("Contains '@' in the address, which can disguise the real host")
        score += 0.35
    if host.count(".") >= 4:
        reasons.append("Unusually many sub-domains")
        score += 0.1
    if parts.scheme == "http":
        reasons.append("Not encrypted (http instead of https)")
        score += 0.05
    if parts.port and parts.port not in (80, 443):
        reasons.append(f"Non-standard port {parts.port}")
        score += 0.1

    lowered = raw.lower()
    brands = [b for b in BRAND_KEYWORDS if b in host]
    if brands and not host.endswith(BRAND_OFFICIAL_SUFFIXES):
        reasons.append(f"Mentions brand '{brands[0]}' but is not its official domain")
        score += 0.35
    lures = [w for w in LURE_WORDS if w in lowered]
    if lures and score > 0:
        reasons.append(f"Contains lure words: {', '.join(lures[:3])}")
        score += 0.1
    if re.search(r"\.(exe|scr|apk|bat|cmd|js|vbs|ps1|msi|jar)(\?|$)", parts.path.lower()):
        reasons.append("Links directly to an executable / installable file")
        score += 0.3

    return {"url": url, "host": host, "reasons": reasons, "score": round(min(score, 1.0), 2)}


def summarize_urls(urls: list[str]) -> list[dict]:
    return [analyze_url(u) for u in urls]
