"""
Context-Aware APK permission analysis.

Decides whether each requested permission is appropriate for the app's
category and computes a *contextual privacy risk score* (0–100).

This score is deliberately kept SEPARATE from the malware risk score: an
unusual permission is a privacy concern, not proof of malware.

Privacy score = 100 × noisy-OR over requested permissions of
    risk_weight(permission) × factor(classification)
with factor: Contextually suspicious 0.6 · Potentially unnecessary 0.3 ·
Sensitive 0.12 · Unknown 0.05 · Expected 0.
"""
from __future__ import annotations

import re

from .permission_kb import CATEGORIES, COMMON_NORMAL, PERMISSIONS

FACTOR = {"Contextually suspicious": 0.6, "Potentially unnecessary": 0.3, "Sensitive": 0.12, "Unknown": 0.05,
          "Expected": 0.0}


def short_name(permission: str) -> str:
    return permission.rsplit(".", 1)[-1] if permission.startswith(("android.permission.", "com.android.")) else permission


def detect_category(package: str, label: str) -> tuple[str | None, str, list[str]]:
    """Guess the category from package name + app label keywords. Returns (key, source, matched words)."""
    text = f"{package} {label}".lower()
    tokens = set(re.split(r"[^a-z0-9]+", text))
    best, best_hits = None, []
    for key, cat in CATEGORIES.items():
        hits = [k for k in cat["keywords"] if (k in tokens) or (len(k) >= 5 and k in text)]
        if len(hits) > len(best_hits):
            best, best_hits = key, hits
    if best:
        return best, "detected from package name / app label", best_hits
    return None, "unknown (no category keywords matched)", []


def classify_permission(perm: str, category: str | None) -> tuple[str, str]:
    """Return (classification, explanation)."""
    name = short_name(perm)
    info = PERMISSIONS.get(name)
    if info is None:
        if perm.startswith("android.permission."):
            return "Unknown", "Android permission not in FileGuard's knowledge base."
        return "Unknown", "Custom or third-party permission defined by an app or library."
    group, level, weight, desc = info
    cat = CATEGORIES.get(category or "")
    cat_label = cat["label"] if cat else "this app"

    if cat and name in cat["expected"]:
        return "Expected", f"{desc}. Expected for a {cat_label.lower()} app."
    if level == "normal" and weight <= 0.15:
        return "Expected", f"{desc}. Low-risk permission granted automatically by Android."
    if cat is None:
        return "Sensitive", f"{desc}. Sensitive ({group}); the app category is unknown, so appropriateness cannot be judged."
    if name in cat["suspicious"]:
        return "Contextually suspicious", f"{desc}. A {cat_label.lower()} app has no clear reason to need this."
    if name in cat["justifiable"]:
        return "Sensitive", f"{desc}. Can be justified for some {cat_label.lower()} apps, but affects privacy."
    if name in COMMON_NORMAL:
        return "Expected", f"{desc}."
    return "Potentially unnecessary", f"{desc}. Not typically needed by a {cat_label.lower()} app."


def analyze_permissions(permissions: list[str], package: str, label: str,
                        category_override: str | None = None) -> dict:
    if category_override and category_override in CATEGORIES:
        category, source, hits = category_override, "selected by user", []
    else:
        category, source, hits = detect_category(package, label)

    rows = []
    p_safe = 1.0
    for perm in sorted(set(permissions)):
        cls, why = classify_permission(perm, category)
        info = PERMISSIONS.get(short_name(perm))
        weight = info[2] if info else 0.2
        p_safe *= 1 - weight * FACTOR[cls]
        rows.append({"permission": perm, "short_name": short_name(perm), "classification": cls,
                     "group": info[0] if info else "Other", "protection_level": info[1] if info else "unknown",
                     "risk_weight": weight, "explanation": why})

    order = {c: i for i, c in enumerate(["Contextually suspicious", "Potentially unnecessary", "Sensitive",
                                         "Unknown", "Expected"])}
    rows.sort(key=lambda r: (order[r["classification"]], -r["risk_weight"]))
    counts = {c: sum(1 for r in rows if r["classification"] == c) for c in order}
    score = round((1 - p_safe) * 100, 1)
    level = "High" if score > 70 else "Medium" if score > 30 else "Low"
    return {
        "category": category, "category_label": CATEGORIES[category]["label"] if category else "Unknown",
        "category_source": source, "category_keywords": hits,
        "permissions": rows, "counts": counts, "privacy_score": score, "privacy_level": level,
        "available_categories": {k: v["label"] for k, v in CATEGORIES.items()},
        "note": "Contextual privacy risk is separate from malware classification: an unusual permission "
                "is a reason for caution, not proof of malicious behaviour.",
    }
