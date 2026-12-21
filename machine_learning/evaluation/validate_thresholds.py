"""
Validate the risk-score classification thresholds (Low ≤ 30 < Suspicious ≤ 70 < High).

For every trained model, scores held-out data that was never used for training or model selection and
measures what the two thresholds mean in practice:

  * "Flagged"  = score > 30 (Suspicious or High Risk), the point at which a user is warned.
  * "High"     = score > 70 (High Risk), the strong-evidence class.

Data used:
  pdf, apk : the exact test split of the training run (same loader, de-duplication, seed-42 split).
  exe      : EMBER's official test set (temporal hold-out).
             These datasets contain features only, so each sample is scored with the real
             compute_risk() as a live scan would be when YARA and structural checks find nothing
             (ML evidence only; currently 0.8 × 100 × probability). Live scans of real files add
             signature/structural evidence, which can only raise the score.
  text     : the SMS test split scored by the FULL hybrid pipeline (rules + YARA + ML).

A threshold sweep (5..95) is also recorded, including the threshold that maximises F1 for each model,
to show whether 30/70 are reasonable. Results: trained_models/evaluation/thresholds.json.

    .venv\\Scripts\\python machine_learning\\evaluation\\validate_thresholds.py [--skip-exe]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from app.detection.risk_scoring import LOW_MAX, SUSPICIOUS_MAX, compute_risk  # noqa: E402
from app.ml import registry  # noqa: E402
from machine_learning.common.trainer import deduplicate, split  # noqa: E402

SWEEP = list(range(5, 100, 5))
ML_ONLY = "live risk score with ML evidence only (no YARA/structural hits)"


def ml_only_scores(proba) -> list[float]:
    """Score each probability with the real risk formula, as a scan with no other evidence would."""
    return [compute_risk([], [], float(p), True).score for p in proba]


def at_threshold(y: np.ndarray, score: np.ndarray, t: float) -> dict:
    pred = score > t
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum()); tn = int((~pred & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"threshold": t, "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
            "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def summarise(name: str, data: str, y, score, scoring: str) -> dict:
    y, score = np.asarray(y).astype(int), np.asarray(score, dtype=float)
    sweep = [at_threshold(y, score, t) for t in SWEEP]
    best = max(sweep, key=lambda r: (r["f1"], -r["false_positive_rate"]))
    out = {
        "data": data, "scoring": scoring, "samples": int(len(y)), "positives": int(y.sum()),
        "flagged_at_30": at_threshold(y, score, LOW_MAX),
        "high_at_70": at_threshold(y, score, SUSPICIOUS_MAX),
        "best_f1_threshold": best,
        "suspicious_band_share": {
            "benign": round(float(((score > LOW_MAX) & (score <= SUSPICIOUS_MAX) & (y == 0)).mean() / max((y == 0).mean(), 1e-9)), 4),
            "malicious": round(float(((score > LOW_MAX) & (score <= SUSPICIOUS_MAX) & (y == 1)).mean() / max((y == 1).mean(), 1e-9)), 4),
        },
        "sweep": sweep,
    }
    f, h = out["flagged_at_30"], out["high_at_70"]
    print(f"{name:5s} n={len(y):6d} | >30: recall={f['recall']:.3f} FPR={f['false_positive_rate']:.3f} | "
          f">70: precision={h['precision']:.3f} recall={h['recall']:.3f} FPR={h['false_positive_rate']:.3f} | "
          f"best F1 at >{best['threshold']} (F1={best['f1']:.3f})")
    return out


def tabular(key: str, prepare) -> dict:
    m = registry.load(key)
    if m is None:
        raise SystemExit(f"No trained {key} model")
    X, y, *_ = prepare()
    X, y, _ = deduplicate(X, y)
    _, _, X_te, _, _, y_te = split(X, y)
    proba = m.model.predict_proba(X_te[m.feature_names].values)[:, 1]
    return summarise(key, "held-out test split of the training run", y_te, ml_only_scores(proba), ML_ONLY)


def exe_temporal() -> dict:
    from app.ml.features.exe_features import FEATURES, features_from_ember

    m = registry.load("exe")
    rows, labels = [], []
    with open(ROOT / "datasets" / "exe" / "ember2018" / "test_features.jsonl", encoding="utf-8") as fh:
        for line in fh:
            raw = json.loads(line)
            if raw.get("label") in (0, 1):
                rows.append([features_from_ember(raw)[f] for f in FEATURES])
                labels.append(raw["label"])
    order = [FEATURES.index(f) for f in m.feature_names]
    proba = m.model.predict_proba(np.asarray(rows)[:, order])[:, 1]
    return summarise("exe", "EMBER official test set (temporal hold-out)", labels, ml_only_scores(proba), ML_ONLY)


def text_hybrid() -> dict:
    from app.analyzers.text_analyzer import analyze_text
    from app.detection import yara_engine
    from app.detection.hybrid import evaluate
    from machine_learning.common.trainer import deduplicate_text
    from machine_learning.text.train_text import load

    df, _ = load()
    X, y, _ = deduplicate_text(df[["text", "language"]].reset_index(drop=True), df["y"].astype(int).reset_index(drop=True))
    _, _, X_te, _, _, y_te = split(X, y)
    scores = []
    for t in X_te["text"]:
        a = analyze_text(t, "txt").to_dict()
        a["yara_matches"] = yara_engine.scan_bytes(t.encode("utf-8", "replace"), "txt")
        scores.append(evaluate(a)["risk"]["score"])
    return summarise("text", "SMS Spam Collection held-out test split", y_te, scores, "full hybrid score")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-exe", action="store_true", help="skip the 200k-row EMBER test set (slow)")
    args = ap.parse_args()

    from machine_learning.apk.train_apk import prepare as prepare_apk
    from machine_learning.pdf.train_pdf import prepare as prepare_pdf

    results = {"pdf": tabular("pdf", prepare_pdf), "apk": tabular("apk", prepare_apk)}
    if not args.skip_exe:
        results["exe"] = exe_temporal()
    results["text"] = text_hybrid()

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "thresholds": {"low_max": LOW_MAX, "suspicious_max": SUSPICIOUS_MAX},
        "definitions": {"flagged": "score > 30 (Suspicious or High Risk)", "high": "score > 70 (High Risk)"},
        "models": {k: {kk: vv for kk, vv in v.items()} for k, v in results.items()},
        "notes": [
            "PDF/APK/EXE datasets contain features only, so their scores are computed with the real risk "
            "formula using ML evidence alone (score = 0.8 × 100 × probability). Live scans add YARA and "
            "structural evidence, which can only raise the score.",
            "The thresholds were fixed before this evaluation and were not changed in response to it.",
        ],
    }
    out = ROOT / "trained_models" / "evaluation" / "thresholds.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {out}")


if __name__ == "__main__":
    main()
