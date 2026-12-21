"""
Academic evaluation: rule/signature-based vs ML-only vs hybrid detection for text scams.

Uses exactly the held-out TEST split the deployed text model was evaluated on
(same loader, same de-duplication, same stratified split with seed 42), so no
test message was seen in training. For every test message:

  * Rules only   — scam lexicon + URL heuristics + YARA, scored with the hybrid
                   formula WITHOUT the ML component; positive if score > 30
                   (i.e. Suspicious or High Risk).
  * ML only      — the trained model's probability >= its threshold.
  * Hybrid       — the full FileGuard pipeline (rules + YARA + ML) score > 30.

Writes trained_models/evaluation/text_methods.json (shown on the Models page).

    .venv\\Scripts\\python machine_learning\\evaluation\\evaluate_text_methods.py
"""
from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from app.analyzers.text_analyzer import analyze_text  # noqa: E402
from app.detection import yara_engine  # noqa: E402
from app.detection.hybrid import evaluate  # noqa: E402
from app.detection.risk_scoring import compute_risk  # noqa: E402
from app.ml import registry  # noqa: E402
from machine_learning.common.trainer import deduplicate_text, metrics, split  # noqa: E402
from machine_learning.text.train_text import load  # noqa: E402

POSITIVE_ABOVE = 30.0  # Low Risk is 0-30


def main() -> None:
    model = registry.load("text")
    if model is None:
        raise SystemExit("No trained text model; run machine_learning/text/train_text.py first")
    df, _ = load()
    X = df[["text", "language"]].reset_index(drop=True)
    y = df["y"].astype(int).reset_index(drop=True)
    X, y, _ = deduplicate_text(X, y)
    _, _, X_te, _, _, y_te = split(X, y)
    texts, labels = X_te["text"].tolist(), list(y_te)

    scores = {"rules": [], "ml": [], "hybrid": []}
    timing = {"rules": 0.0, "hybrid": 0.0}
    for t in texts:
        t0 = time.perf_counter()
        analysis = analyze_text(t, "txt").to_dict()
        analysis["yara_matches"] = yara_engine.scan_bytes(t.encode("utf-8", "replace"), "txt")
        yara_inds = [{"id": f"yara.{m['rule']}", "severity": m.get("severity", "medium"), "source": "yara"}
                     for m in analysis["yara_matches"]]
        rules = compute_risk(analysis["indicators"] + yara_inds, analysis["yara_matches"], None, True)
        timing["rules"] += time.perf_counter() - t0
        t1 = time.perf_counter()
        res = evaluate(analysis)
        timing["hybrid"] += time.perf_counter() - t1 + (t1 - t0)
        scores["rules"].append(rules.score)
        scores["hybrid"].append(res["risk"]["score"])
        scores["ml"].append(res["ml"].get("probability") if res["ml"].get("predicted") else None)

    results = {}
    for name in ("rules", "ml", "hybrid"):
        if name == "ml":
            proba = [p if p is not None else 0.0 for p in scores["ml"]]
            m = metrics(labels, proba, model.threshold)
        else:
            # metrics() thresholds a probability; scale scores to 0..1 with the 30-point boundary.
            proba = [s / 100.0 for s in scores[name]]
            m = metrics(labels, proba, POSITIVE_ABOVE / 100.0 + 1e-9)
        results[name] = m
        print(f"{name:7s} acc={m['accuracy']:.4f} prec={m['precision']:.4f} rec={m['recall']:.4f} "
              f"f1={m['f1']:.4f} fpr={m['false_positive_rate']:.4f}")

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task": "Text scam/spam detection: rules vs ML vs hybrid",
        "dataset": model.metadata.get("dataset", {}).get("name"),
        "test_rows": len(labels), "positives": int(sum(labels)),
        "model_version": model.version,
        "decision_rule": {"rules": "risk score > 30", "ml": f"probability >= {model.threshold}",
                          "hybrid": "risk score > 30"},
        "methods": {
            "Rules + signatures": results["rules"],
            "ML only": results["ml"],
            "Hybrid (FileGuard)": results["hybrid"],
        },
        "avg_ms_per_message": {"rules": round(timing["rules"] / len(texts) * 1000, 2),
                               "hybrid": round(timing["hybrid"] / len(texts) * 1000, 2)},
        "notes": [
            "Same held-out test split as the deployed model (seed 42); English SMS only.",
            "ROC AUC for rules/hybrid is computed from the 0-100 risk score as a ranking.",
            "The rule set was written for scam messages generally, not tuned on this dataset.",
        ],
    }
    out = ROOT / "trained_models" / "evaluation" / "text_methods.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {out}")


if __name__ == "__main__":
    main()
