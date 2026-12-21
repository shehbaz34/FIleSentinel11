"""
Android malware classifier — training pipeline (Drebin-style binary features).

Supported dataset format: a CSV whose columns are binary (0/1) features named
after permissions, API calls, intents or command strings, plus a label column
("class" / "label" with values like S/B, malware/benign, 1/0). Examples:
  * Drebin-215 (S. Y. Yerima & S. Sezer, "DroidFusion", IEEE Trans. Cybernetics 2019)
    — 15,036 apps (5,560 malware from Drebin, 9,476 benign), 215 features.
    figshare: "Android malware dataset for machine learning" (CC BY 4.0).
  * The original Drebin dataset requires a request to its authors (TU Braunschweig).

Place the CSV in datasets/apk/ and run:
    .venv\\Scripts\\python machine_learning\\apk\\train_apk.py [--csv file]

Feature compatibility: each column name is mapped to Androguard output by
backend/app/ml/features/apk_features.py. Columns that the extractor cannot
interpret are reported and excluded, so the model only uses features that are
actually computed for uploaded APKs.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from machine_learning.common.trainer import gpu_available, standard_tabular_candidates, train_and_select  # noqa: E402

DATASET_DIR = ROOT / "datasets" / "apk"
LABEL_NAMES = ("class", "label", "Class", "Label", "malware")
POS = {"s", "malware", "malicious", "1", "m", "true"}
NEG = {"b", "benign", "goodware", "0", "false"}


def prepare(csv: Path | None = None) -> tuple[pd.DataFrame, pd.Series, list[Path]]:
    """Load the dataset and build (X, y) exactly as used for training (shared with evaluation scripts)."""
    files = [csv] if csv else sorted(DATASET_DIR.glob("*.csv"))
    if not files:
        raise SystemExit(f"No CSV in {DATASET_DIR}. See datasets/apk/README.md")
    df = pd.concat([pd.read_csv(f, low_memory=False) for f in files], ignore_index=True)
    label_col = next((c for c in LABEL_NAMES if c in df.columns), None)
    if label_col is None:
        raise SystemExit(f"No label column found (tried {LABEL_NAMES})")
    y = df[label_col].astype(str).str.strip().str.lower().map(lambda v: 1 if v in POS else (0 if v in NEG else None))
    keep = y.notna()
    df, y = df[keep], y[keep].astype(int)

    X = df.drop(columns=[label_col]).apply(pd.to_numeric, errors="coerce")
    bad_cols = [c for c in X.columns if X[c].isna().mean() > 0.2 or not set(X[c].dropna().unique()) <= {0, 1}]
    if bad_cols:
        print(f"Excluding {len(bad_cols)} non-binary/mostly-missing columns: {bad_cols[:10]}...")
    X = X.drop(columns=bad_cols).fillna(0)
    print(f"{len(X)} apps, {X.shape[1]} binary features")
    return X, y, files


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", type=Path)
    args = ap.parse_args()
    X, y, files = prepare(args.csv)

    use_gpu = gpu_available()
    train_and_select(
        "apk", X, y, standard_tabular_candidates(use_gpu),
        dataset_info={"name": ", ".join(f.name for f in files), "label_positive": "malware",
                      "feature_style": "Drebin-style binary (permissions / API calls / intents / commands)"},
        feature_names=list(X.columns),
    )


if __name__ == "__main__":
    main()
