"""
Text preprocessing + language identification — shared by training and inference.

`normalize_text` is embedded inside the saved scikit-learn pipeline
(FunctionTransformer), so the exact same preprocessing runs at training and
scan time.
"""
from __future__ import annotations

import re
import unicodedata

_URL = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
_EMAIL = re.compile(r"(?i)\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_PHONE = re.compile(r"(?<!\d)(?:\+?\d[\d\s-]{8,}\d)(?!\d)")
_MONEY = re.compile(r"(?i)(?:₹|rs\.?|inr|\$|£|€)\s?\d[\d,]*(?:\.\d+)?|\d[\d,]*\s?(?:rupees|lakh|crore|dollars|pounds)")
_NUM = re.compile(r"\d+")
_SPACE = re.compile(r"\s+")


def normalize_one(text: str) -> str:
    """Lower-case, Unicode-normalise and replace volatile tokens with placeholders."""
    t = unicodedata.normalize("NFC", str(text))
    t = _URL.sub(" urltoken ", t)
    t = _EMAIL.sub(" emailtoken ", t)
    t = _MONEY.sub(" moneytoken ", t)
    t = _PHONE.sub(" phonetoken ", t)
    t = _NUM.sub(" numtoken ", t)
    return _SPACE.sub(" ", t.lower()).strip()


def normalize_text(texts):
    """Vectorised form used inside sklearn pipelines (module-level so it can be pickled)."""
    return [normalize_one(t) for t in texts]


# --- Language identification ------------------------------------------------
# Script detection for Malayalam / Devanagari (Hindi); romanised Malayalam
# ("Manglish") is detected with a lexicon of very common Malayalam words written
# in Latin script. English is the default for Latin text otherwise.
MANGLISH_WORDS = {
    "njan", "ningal", "ningalude", "ningalkku", "ente", "entha", "enthu", "enthanu", "aanu", "alla", "alle",
    "illa", "undo", "und", "venam", "venda", "cheyyuka", "cheyyu", "cheythu", "cheyyanam", "aakum", "aayi",
    "pinne", "sheri", "poyi", "vannu", "varum", "nammal", "avan", "aval", "avar", "evide", "eppol", "ippol",
    "udane", "paisa", "kittum", "kitti", "kollam", "mone", "mol", "chetta", "chechi", "ningalkk", "aakan",
    "ningale", "kodukkuka", "ayakkuka", "theerum", "nokku", "parayu", "ille", "athu", "ithu", "oru", "ee",
    "il", "kond", "kondu", "vendi", "aano", "allel", "ningalodu", "block", "cheyyum",
}
# Words that are also English; they only count when other Manglish words appear.
_AMBIGUOUS = {"il", "ee", "oru", "block", "und", "mol"}

LANG_NAMES = {"en": "English", "ml": "Malayalam", "hi": "Hindi", "manglish": "Manglish", "other": "Other / mixed"}


def detect_language(text: str) -> dict:
    letters = [c for c in text if c.isalpha()]
    n = len(letters) or 1
    mal = sum(1 for c in letters if "\u0d00" <= c <= "\u0d7f")
    dev = sum(1 for c in letters if "\u0900" <= c <= "\u097f")
    latin = sum(1 for c in letters if c.isascii())
    scripts = {"malayalam": round(mal / n, 3), "devanagari": round(dev / n, 3), "latin": round(latin / n, 3)}

    if mal / n >= 0.3:
        return {"code": "ml", "name": LANG_NAMES["ml"], "method": "Unicode script (Malayalam block)", "scripts": scripts}
    if dev / n >= 0.3:
        return {"code": "hi", "name": LANG_NAMES["hi"], "method": "Unicode script (Devanagari block)", "scripts": scripts}
    if latin / n >= 0.6:
        words = re.findall(r"[a-z]+", text.lower())
        hits = [w for w in words if w in MANGLISH_WORDS]
        strong = [w for w in hits if w not in _AMBIGUOUS]
        ratio = len(hits) / max(len(words), 1)
        if len(strong) >= 2 and ratio >= 0.12:
            return {"code": "manglish", "name": LANG_NAMES["manglish"],
                    "method": f"Romanised Malayalam lexicon ({len(hits)} of {len(words)} words)",
                    "scripts": scripts, "evidence": sorted(set(strong))[:8]}
        return {"code": "en", "name": LANG_NAMES["en"], "method": "Latin script, no Manglish lexicon match",
                "scripts": scripts}
    return {"code": "other", "name": LANG_NAMES["other"], "method": "No dominant supported script", "scripts": scripts}
