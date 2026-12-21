"""
PDF malware classifier — training pipeline.

Dataset: CIC-Evasive-PDFMal2022 (Canadian Institute for Cybersecurity, UNB).
  https://www.unb.ca/cic/datasets/pdfmal-2022.html
  Download requires the CIC registration form, so it must be fetched manually.
  Place the CSV file(s) in:  datasets/pdf/
  Citation: M. Issakhani, P. Victor, A. Tekeoglu, A. Lashkari,
            "PDF Malware Detection Based on Stacking Learning", ICISSP 2022.

Only the pre-extracted feature CSV is used — no PDF malware samples are needed.

Usage:
    .venv\\Scripts\\python machine_learning\\pdf\\train_pdf.py [--csv path] [--feature-set robust|all]
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from app.ml.features.pdf_features import (COLORS_FEATURE, GENERAL_ROBUST, MODEL_FEATURES,  # noqa: E402
                                          PDFID_KEYWORDS, parse_cic_value)
from machine_learning.common.trainer import (gpu_available, standard_tabular_candidates,  # noqa: E402
                                             train_and_select)

DATASET_DIR = ROOT / "datasets" / "pdf"
ALL_GENERAL = ["pdfsize", "metadata size", "pages", "xref Length", "title characters", "isEncrypted",
               "embedded files", "images", "text", "header"]


def _norm(c: str) -> str:
    return re.sub(r"[^a-z0-9]", "", c.lower())


def dataset_files() -> list[Path]:
    """CSV files, or Parquet copies (e.g. a Kaggle mirror) of the same table."""
    return sorted(DATASET_DIR.glob("*.csv")) + sorted(DATASET_DIR.glob("*.parquet"))


def load_dataset(csv: Path | None) -> pd.DataFrame:
    files = [csv] if csv else dataset_files()
    if not files:
        raise SystemExit(
            f"No CSV found in {DATASET_DIR}.\n"
            "Download CIC-Evasive-PDFMal2022 from https://www.unb.ca/cic/datasets/pdfmal-2022.html "
            "(registration form) and copy the CSV there.")
    frames = [pd.read_parquet(f) if f.suffix == ".parquet" else pd.read_csv(f, low_memory=False) for f in files]
    df = pd.concat(frames, ignore_index=True)
    print(f"Loaded {len(df)} rows from {[f.name for f in files]}")
    return df


def map_columns(df: pd.DataFrame, wanted: list[str]) -> dict[str, str]:
    """Match dataset columns to our feature names, ignoring case/spaces/punctuation."""
    lookup = {_norm(c): c for c in df.columns}
    mapping, missing = {}, []
    for feat in wanted + ["Class"]:
        col = lookup.get(_norm(feat))
        if col is None:
            missing.append(feat)
        else:
            mapping[feat] = col
    if missing:
        raise SystemExit(f"Dataset is missing expected columns: {missing}\nColumns found: {list(df.columns)}")
    return mapping


def to_label(v) -> int | None:
    s = str(v).strip().lower()
    if s in ("malicious", "1", "malware", "mal"):
        return 1
    if s in ("benign", "0", "clean", "ben"):
        return 0
    return None


def prepare(csv: Path | None = None, feature_set: str = "robust",
            keep_failed_extractions: bool = False) -> tuple[pd.DataFrame, pd.Series, list[str], dict]:
    """Load the dataset and build (X, y) exactly as used for training (shared with evaluation scripts)."""
    features = MODEL_FEATURES if feature_set == "robust" else \
        [n for n, _ in PDFID_KEYWORDS] + [COLORS_FEATURE] + ALL_GENERAL
    df = load_dataset(csv)
    cols = map_columns(df, features)

    y = df[cols["Class"]].map(to_label)
    valid = y.notna()
    print(f"Dropping {int((~valid).sum())} rows with unrecognised labels")
    df, y = df[valid], y[valid].astype(int)

    X = pd.DataFrame({f: df[cols[f]].map(parse_cic_value) for f in features}).fillna(-1.0)

    # The dataset uses -1 where the authors' extractor failed on a file. Those failures are
    # strongly class-correlated (in CIC-Evasive-PDFMal2022 ~96% of PDFiD failures are malicious),
    # while FileGuard's own extractor always produces real counts. Keeping them would teach the
    # model a shortcut ("-1 => malicious") that never occurs at scan time and inflate test scores.
    # 'header' is exempt: an unparseable %PDF- header is a genuine property, and the live scanner
    # also yields -1 for it.
    failed = (X.drop(columns=["header"], errors="ignore") == -1).any(axis=1)
    excluded = {"rows": int(failed.sum()),
                "by_class": {("malicious" if k == 1 else "benign"): int(v)
                             for k, v in y[failed].value_counts().items()}}
    if keep_failed_extractions:
        excluded = {"rows": 0, "note": "kept (--keep-failed-extractions)"}
    else:
        X, y = X[~failed], y[~failed]
    print(f"Rows with failed feature extraction in the source dataset: {excluded}")
    return X, y, features, excluded


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", type=Path)
    ap.add_argument("--feature-set", choices=["robust", "all"], default="robust",
                    help="robust = PDFiD structure + unambiguous general features (default, matches live extraction)")
    ap.add_argument("--keep-failed-extractions", action="store_true",
                    help="keep rows whose features the dataset authors failed to extract (-1); not recommended")
    args = ap.parse_args()

    X, y, features, excluded = prepare(args.csv, args.feature_set, args.keep_failed_extractions)
    print("Feature summary (median):")
    print(X.median().to_string())

    use_gpu = gpu_available()
    print(f"XGBoost device: {'CUDA GPU' if use_gpu else 'CPU'}")
    train_and_select(
        "pdf", X, y, standard_tabular_candidates(use_gpu),
        dataset_info={"name": "CIC-Evasive-PDFMal2022", "source": "https://www.unb.ca/cic/datasets/pdfmal-2022.html",
                      "files": [str(p.name) for p in ([args.csv] if args.csv else dataset_files())],
                      "label_positive": "Malicious", "feature_set": args.feature_set,
                      "excluded_failed_extractions": excluded},
        feature_names=features,
    )


if __name__ == "__main__":
    main()
