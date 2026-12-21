"""
Windows PE malware classifier — training pipeline (EMBER 2018 raw features).

Dataset: EMBER 2018 (Anderson & Roth, "EMBER: An Open Dataset for Training
Static PE Malware Machine Learning Models", arXiv:1804.04637).
  https://github.com/elastic/ember  ->  ember_dataset_2018_2.tar.bz2
  The archive is several GB; download only with approval. It contains
  pre-extracted *features* (JSON lines), not executable malware.

Extract the .jsonl files into datasets/exe/ember2018/ and run:
    .venv\\Scripts\\python machine_learning\\exe\\train_exe.py [--max-rows 300000]

Only labelled rows (label 0 = benign, 1 = malicious) are used; label -1 rows
are unlabelled and skipped.

Protocol:
  * Model selection and the reported test metrics use only EMBER's training files
    (train_features_*.jsonl) with the standard 70/15/15 stratified split.
  * EMBER's official test file (test_features.jsonl) contains samples first seen
    AFTER the training period. The selected model is additionally evaluated on it
    and reported as a "temporal hold-out" (newer-malware generalisation). Features are computed with the same definitions as
live scans (backend/app/ml/features/exe_features.py).
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from app.ml.features.exe_features import FEATURES, features_from_ember  # noqa: E402
from machine_learning.common import trainer  # noqa: E402
from machine_learning.common.trainer import gpu_available, metrics, standard_tabular_candidates, train_and_select  # noqa: E402

DATASET_DIR = ROOT / "datasets" / "exe" / "ember2018"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-rows", type=int, default=300_000,
                    help="Reservoir-sample at most this many labelled rows (RAM/time limit)")
    args = ap.parse_args()
    files = sorted(DATASET_DIR.glob("train_features_*.jsonl"))
    if not files:
        raise SystemExit(f"No EMBER train_features_*.jsonl files in {DATASET_DIR}. See datasets/exe/README.md")

    rng = random.Random(42)
    sample: list[tuple[dict, int]] = []
    seen = 0
    for f in files:
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                raw = json.loads(line)
                if raw.get("label") not in (0, 1):
                    continue
                seen += 1
                # Reservoir sampling; features are only computed for rows that are kept.
                if len(sample) < args.max_rows:
                    sample.append((features_from_ember(raw), raw["label"]))
                else:
                    j = rng.randrange(seen)
                    if j < args.max_rows:
                        sample[j] = (features_from_ember(raw), raw["label"])
        print(f"{f.name}: {seen} labelled rows seen so far")
    X = pd.DataFrame([s[0] for s in sample], columns=FEATURES).fillna(0.0)
    y = pd.Series([s[1] for s in sample])
    use_gpu = gpu_available()
    out = train_and_select(
        "exe", X, y, standard_tabular_candidates(use_gpu),
        dataset_info={"name": "EMBER 2018", "source": "https://github.com/elastic/ember",
                      "files": [f.name for f in files],
                      "labelled_rows_available": seen, "rows_sampled": len(sample),
                      "label_positive": "malicious"},
        feature_names=FEATURES,
    )

    # --- Temporal hold-out: EMBER's official (later) test set -----------------------
    test_file = DATASET_DIR / "test_features.jsonl"
    if test_file.exists():
        rows, labels = [], []
        with open(test_file, encoding="utf-8") as fh:
            for line in fh:
                raw = json.loads(line)
                if raw.get("label") in (0, 1):
                    rows.append(features_from_ember(raw))
                    labels.append(raw["label"])
        Xt = pd.DataFrame(rows, columns=FEATURES).fillna(0.0)
        proba = out["model"].predict_proba(Xt.values)[:, 1]
        m = metrics(labels, proba)
        print(f"[exe] temporal hold-out ({len(labels)} rows): F1={m['f1']:.4f} acc={m['accuracy']:.4f} "
              f"FPR={m['false_positive_rate']:.4f} AUC={m['roc_auc']}")
        meta_path = trainer.MODELS_DIR / "exe" / "metadata.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["temporal_holdout"] = {
            "description": "EMBER 2018 official test set (samples first seen after the training period); "
                           "never used for training or model selection.",
            "rows": len(labels), "metrics": m,
        }
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
