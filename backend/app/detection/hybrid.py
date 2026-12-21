"""
Hybrid threat detection: combines the analyzer output (structure + YARA) with
the trained ML model for the format, produces explanations, a risk score and
recommendations.
"""
from __future__ import annotations

import time
from typing import Any

from ..ml import explain, registry
from .recommendations import build_recommendations
from .risk_scoring import compute_risk

# Which trained model applies to which detected format.
FORMAT_MODEL = {"pdf": "pdf", "apk": "apk", "exe": "exe", "txt": "text", "text": "text", "eml": "text"}

_CHILD_SEVERITY = {"High Risk": "high", "Suspicious": "medium", "Inconclusive": "low", "Low Risk": "info"}


def run_ml(fmt: str, analysis: dict) -> dict:
    """Return the ML section of a result. Never fabricates a prediction."""
    key = FORMAT_MODEL.get(fmt)
    if key is None:
        return {"applicable": False, "available": False,
                "reason": f"No dedicated ML model for {fmt.upper()}; structural and signature analysis are used."}
    model = registry.load(key)
    if model is None:
        return {"applicable": True, "available": False, "model": key, **registry.status(key)}

    t0 = time.perf_counter()
    if model.kind == "text":
        text = analysis.get("text") or ""
        if not text.strip():
            return {"applicable": True, "available": True, "model": key, "predicted": False,
                    "reason": "No text content to classify."}
        lang = ((analysis.get("metadata") or {}).get("language") or {}).get("code", "en")
        supported = model.metadata.get("languages", ["en"])
        if lang not in supported:
            from ..ml.features.text_features import LANG_NAMES

            return {"applicable": True, "available": True, "model": key, "predicted": False,
                    "version": model.version, "algorithm": model.metadata.get("algorithm"),
                    "supported_languages": supported,
                    "reason": f"The scam model has only been trained and evaluated on "
                              f"{', '.join(LANG_NAMES.get(l, l) for l in supported)} text. "
                              f"{LANG_NAMES.get(lang, lang)} text is assessed with rule-based indicators "
                              f"and link analysis only, so no ML prediction is made."}
        proba = float(model.model.predict_proba([text])[0, 1])
        xai = explain.explain_text(model, text)
        missing: list[str] = []
    else:
        feats = dict(analysis.get("features", {}))
        if fmt == "apk":  # Drebin-style columns are computed from the extracted atoms
            from ..ml.features.apk_features import compute

            feats.update(compute((analysis.get("metadata") or {}).get("ml_atoms", {}), model.feature_names))
        x, missing = model.vectorize(feats)
        proba = model.predict_proba(x)
        xai = explain.explain_tabular(model, x)
    label = "malicious" if proba >= model.threshold else "benign"
    if key == "text":
        label = "scam/spam" if proba >= model.threshold else "legitimate"
    return {
        "applicable": True, "available": True, "predicted": True, "model": key,
        "version": model.version, "algorithm": model.metadata.get("algorithm"),
        "probability": round(proba, 4), "threshold": model.threshold, "label": label,
        "missing_features": missing, "explanation": xai,
        "inference_ms": round((time.perf_counter() - t0) * 1000, 1),
    }


def evaluate(analysis: dict, depth: int = 0) -> dict[str, Any]:
    """Turn raw analyzer output into the full scan result."""
    fmt = analysis.get("format", "unknown")
    indicators = list(analysis.get("indicators", []))
    yara = analysis.get("yara_matches", [])
    for m in yara:
        indicators.append({"id": f"yara.{m['rule']}", "title": f"Signature: {m['rule']}",
                           "description": m.get("description", ""), "severity": m.get("severity", "medium"),
                           "source": "yara", "evidence": None, "count": None})

    # Nested results (ZIP members, e-mail attachments) are evaluated recursively.
    children_out = []
    for child in analysis.get("children", []):
        if "analysis" not in child:
            children_out.append(child)
            continue
        sub = evaluate(child["analysis"], depth + 1)
        entry = {k: v for k, v in child.items() if k != "analysis"}
        entry.update({"format": sub["file_format"], "risk": sub["risk"], "indicators": sub["indicators"],
                      "ml": sub["ml"]})
        children_out.append(entry)
        cls = sub["risk"]["classification"]
        if cls != "Low Risk":
            indicators.append({"id": f"{fmt}.child_risk", "title": (f"Item could not be fully analysed: {child.get('name', '?')}" if cls == "Inconclusive"
                                         else f"Risky item: {child.get('name', '?')}"),
                               "description": f"Contained item '{child.get('name')}' was classified as {cls} "
                                              f"(score {sub['risk']['score']}).",
                               "severity": _CHILD_SEVERITY[cls], "source": "structure",
                               "evidence": child.get("name"), "count": None})

    ml = run_ml(fmt, analysis)
    ml_prob = ml.get("probability") if ml.get("predicted") else None
    if ml_prob is not None and ml_prob >= ml.get("threshold", 0.5):
        indicators.append({"id": f"ml.{fmt}", "title": "Machine-learning detection",
                           "description": f"The {ml.get('algorithm')} model classified this file as "
                                          f"{ml['label']} ({ml_prob:.0%}).",
                           "severity": "high" if ml_prob >= 0.85 else "medium", "source": "ml",
                           "evidence": None, "count": None})

    risk = compute_risk(indicators, yara, ml_prob, bool(analysis.get("complete", True)))
    # A container (ZIP / e-mail) is at least as risky as its riskiest analysed item.
    child_scores = [(c["risk"]["score"], c.get("name")) for c in children_out
                    if c.get("risk") and c["risk"]["classification"] != "Inconclusive" and c["risk"]["score"] is not None]
    if child_scores and risk.classification != "Inconclusive":
        top, top_name = max(child_scores)
        if top > (risk.score or 0):
            from .risk_scoring import classify

            risk.score = round(top, 1)
            risk.classification = classify(top)
            risk.explanation.append(f"Score raised to {top:.1f} to match the riskiest contained item ('{top_name}').")
    metadata = {k: v for k, v in (analysis.get("metadata") or {}).items() if k != "ml_atoms"}
    recs = build_recommendations(risk.classification, indicators, yara, fmt)
    return {
        "file_format": fmt,
        "risk": risk.to_dict(),
        "indicators": sorted(indicators, key=lambda i: -["info", "low", "medium", "high", "critical"].index(
            i.get("severity", "info"))),
        "yara_matches": yara,
        "ml": ml,
        "metadata": metadata,
        "children": children_out,
        "errors": analysis.get("errors", []),
        "analysis_complete": bool(analysis.get("complete", True)),
        "recommendations": recs,
        "parse_ms": analysis.get("parse_ms"),
        "features": analysis.get("features", {}),
    }
