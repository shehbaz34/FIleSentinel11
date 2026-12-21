"""
Rule-based scam category lexicon (English, Malayalam, Hindi, Manglish).

These rules provide *explainable* category hints ("why might this be a
lottery scam?"). They are heuristics written for this project, not a trained
model, and are labelled as rule-based in the UI. Each category lists phrases
per language; matching is case-insensitive substring matching on the
normalised text.
"""
from __future__ import annotations

import re
from functools import lru_cache


@lru_cache(maxsize=2048)
def _pattern(phrase: str) -> re.Pattern:
    # Latin phrases match on word boundaries ("pin" must not match "shipping");
    # Indic-script phrases match as substrings because of agglutination.
    if phrase.isascii():
        return re.compile(r"(?<![a-z0-9])" + re.escape(phrase.lower()) + r"(?![a-z0-9])")
    return re.compile(re.escape(phrase))


def _contains(low: str, phrase: str) -> bool:
    return bool(_pattern(phrase).search(low))

CATEGORIES: dict[str, dict] = {
    "banking": {
        "label": "Banking / KYC scam",
        "description": "Claims your bank account, card or KYC needs urgent action.",
        "en": ["kyc", "account will be blocked", "account blocked", "account suspended", "debit card", "credit card",
               "net banking", "pan card", "aadhaar", "bank account", "update your account", "atm card", "cvv"],
        "ml": ["അക്കൗണ്ട്", "ബാങ്ക്", "ബ്ലോക്ക്", "കെവൈസി", "എടിഎം", "കാർഡ്"],
        "hi": ["खाता", "बैंक", "ब्लॉक", "केवाईसी", "एटीएम", "कार्ड", "पैन"],
        "manglish": ["account block", "bank account", "kyc update", "card block"],
    },
    "job": {
        "label": "Fake job offer",
        "description": "Offers easy income, work-from-home or a job in exchange for a fee or personal data.",
        "en": ["work from home", "part time job", "part-time job", "earn money", "daily income", "hiring",
               "job offer", "registration fee", "per day", "salary", "like youtube videos", "task based"],
        "ml": ["ജോലി", "ശമ്പളം", "വരുമാനം", "വീട്ടിലിരുന്ന്"],
        "hi": ["नौकरी", "वेतन", "घर से काम", "कमाई", "रजिस्ट्रेशन शुल्क"],
        "manglish": ["joli", "shambalam", "veetil irunnu", "varumanam"],
    },
    "lottery": {
        "label": "Lottery / prize scam",
        "description": "Says you won a prize or lottery you never entered, usually asking for a fee.",
        "en": ["you have won", "you won", "winner", "lottery", "prize", "congratulations", "lucky draw", "jackpot",
               "claim your", "reward", "gift card", "free entry"],
        "ml": ["ലോട്ടറി", "സമ്മാനം", "അഭിനന്ദനങ്ങൾ", "വിജയി"],
        "hi": ["लॉटरी", "इनाम", "बधाई", "जीता", "विजेता", "पुरस्कार"],
        "manglish": ["lottery adichu", "sammanam", "prize kitti"],
    },
    "payment": {
        "label": "Payment / UPI scam",
        "description": "Asks you to pay, scan a QR code or approve a UPI request (often to 'receive' money).",
        "en": ["upi", "upi pin", "scan the qr", "qr code", "processing fee", "pay now", "refund", "cashback",
               "transfer", "google pay", "phonepe", "paytm", "collect request"],
        "ml": ["പണം", "യുപിഐ", "ഫീസ്", "അടയ്ക്കുക"],
        "hi": ["भुगतान", "यूपीआई", "शुल्क", "जमा करें", "पैसे", "रिफंड"],
        "manglish": ["paisa ayakkuka", "fee adakkuka", "upi pin"],
    },
    "credential": {
        "label": "Credential theft / phishing",
        "description": "Tries to get your password, OTP, PIN or login details, often via a link.",
        "en": ["otp", "password", "verify your", "login", "log in", "sign in", "confirm your", "pin", "one time password",
               "credentials", "click the link", "click here", "verify account"],
        "ml": ["ഒടിപി", "പാസ്‌വേഡ്", "ലിങ്ക്", "ക്ലിക്ക്"],
        "hi": ["ओटीपी", "पासवर्ड", "लिंक", "क्लिक", "पिन"],
        "manglish": ["otp share", "otp parayu", "link il click", "password ayakkuka"],
    },
    "impersonation": {
        "label": "Impersonation",
        "description": "Pretends to be a bank, government office, police, courier or well-known company.",
        "en": ["customs", "police", "cbi", "income tax", "electricity", "courier", "fedex", "parcel", "rbi", "trai",
               "customer care", "official", "government", "department", "amazon", "flipkart"],
        "ml": ["പോലീസ്", "കസ്റ്റംസ്", "കൊറിയർ", "സർക്കാർ", "കെഎസ്ഇബി"],
        "hi": ["पुलिस", "कस्टम", "कूरियर", "सरकार", "आयकर", "बिजली"],
        "manglish": ["police", "courier", "kseb"],
    },
    "urgency": {
        "label": "Social engineering / urgency",
        "description": "Uses urgency, fear or secrecy to stop you thinking carefully.",
        "en": ["urgent", "immediately", "within 24 hours", "today only", "last chance", "act now", "expire",
               "suspended", "legal action", "do not share", "limited time", "final notice"],
        "ml": ["ഉടൻ", "ഇന്ന്", "അടിയന്തര", "നിയമനടപടി"],
        "hi": ["तुरंत", "आज ही", "अंतिम", "कानूनी कार्रवाई", "जल्दी"],
        "manglish": ["udane", "innu thanne", "ippol thanne"],
    },
}

SENSITIVE_REQUEST = {
    "en": ["otp", "pin", "password", "cvv", "bank details", "card number", "aadhaar"],
    "ml": ["ഒടിപി", "പിൻ", "പാസ്‌വേഡ്"],
    "hi": ["ओटीपी", "पिन", "पासवर्ड", "बैंक विवरण"],
    "manglish": ["otp", "pin", "password"],
}


def match_categories(text: str, lang: str) -> list[dict]:
    """Return categories with matched phrases. English phrases are always checked
    (scam messages frequently mix English banking terms into other languages)."""
    low = text.lower()
    out = []
    langs = ["en"] + ([lang] if lang in ("ml", "hi", "manglish") else [])
    for key, cat in CATEGORIES.items():
        hits = []
        for lg in langs:
            hits += [p for p in cat.get(lg, []) if _contains(low, p)]
        if hits:
            out.append({"category": key, "label": cat["label"], "description": cat["description"],
                        "matches": sorted(set(hits))[:8]})
    out.sort(key=lambda c: -len(c["matches"]))
    return out


def sensitive_requests(text: str, lang: str) -> list[str]:
    low = text.lower()
    langs = ["en"] + ([lang] if lang in SENSITIVE_REQUEST and lang != "en" else [])
    return sorted({p for lg in langs for p in SENSITIVE_REQUEST[lg] if _contains(low, p)})
