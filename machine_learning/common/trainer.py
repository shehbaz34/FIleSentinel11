"""
Shared training / evaluation framework used by every pipeline.

Steps:
  1. duplicate removal (identical feature rows; conflicting labels dropped)
  2. stratified 70 / 15 / 15 train / validation / test split (seed 42)
  3. train every candidate algorithm on the training split
  4. select the best model by validation F1 (ties -> lower false-positive rate)
  5. report final metrics on the untouched test split
  6. save model + metadata to trained_models/<key>/

All numbers written to metadata.json come from real evaluation runs.
"""
from __future__ import annotations

import json
import platform
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[2]
MODELS_DIR = ROOT / "trained_models"
SEED = 42


def gpu_available() -> bool:
    """True if XGBoost can train on CUDA (RTX GPU); otherwise CPU fallback."""
    try:
        import xgboost as xgb

        d = xgb.DMatrix(np.random.rand(20, 3), label=np.random.randint(0, 2, 20))
        xgb.train({"device": "cuda", "tree_method": "hist", "verbosity": 0}, d, num_boost_round=1)
        return True
    except Exception:  # noqa: BLE001
        return False


def deduplicate(X: pd.DataFrame, y: pd.Series) -> tuple[pd.DataFrame, pd.Series, dict]:
    df = X.copy()
    df["__y"] = y.values
    n0 = len(df)
    df = df.drop_duplicates()
    feat_cols = [c for c in df.columns if c != "__y"]
    conflict_mask = df.duplicated(subset=feat_cols, keep=False)
    conflicts = int(conflict_mask.sum())
    df = df[~conflict_mask]
    info = {"rows_before": n0, "exact_duplicates_removed": n0 - len(df) - conflicts,
            "conflicting_label_rows_removed": conflicts, "rows_after": len(df)}
    return df[feat_cols].reset_index(drop=True), df["__y"].reset_index(drop=True), info


def deduplicate_text(X: pd.DataFrame, y: pd.Series) -> tuple[pd.DataFrame, pd.Series, dict]:
    """Text: X has a "text" column (plus metadata such as language). Drops exact duplicates and
    texts that appear with both labels."""
    df = X.copy()
    df["__y"] = y.values
    n0 = len(df)
    df = df.drop_duplicates(subset=["text", "__y"], keep="first")
    conflict = df.duplicated(subset=["text"], keep=False)
    n_conf = int(conflict.sum())
    df = df[~conflict]
    X, y = df.drop(columns="__y").reset_index(drop=True), df["__y"].reset_index(drop=True)
    return X, y, {"rows_before": n0, "exact_duplicates_removed": n0 - len(df) - n_conf,
                  "conflicting_label_rows_removed": n_conf, "rows_after": len(df)}


def split(X, y):
    X_tr, X_tmp, y_tr, y_tmp = train_test_split(X, y, test_size=0.30, stratify=y, random_state=SEED)
    X_va, X_te, y_va, y_te = train_test_split(X_tmp, y_tmp, test_size=0.50, stratify=y_tmp, random_state=SEED)
    return X_tr, X_va, X_te, y_tr, y_va, y_te


def metrics(y_true, proba, threshold: float = 0.5) -> dict[str, Any]:
    y_true = np.asarray(y_true).astype(int)
    pred = (np.asarray(proba) >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    out = {
        "accuracy": float(accuracy_score(y_true, pred)),
        "precision": float(precision_score(y_true, pred, zero_division=0)),
        "recall": float(recall_score(y_true, pred, zero_division=0)),
        "f1": float(f1_score(y_true, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "support": int(len(y_true)),
    }
    try:
        out["roc_auc"] = float(roc_auc_score(y_true, proba))
    except ValueError:
        out["roc_auc"] = None
    return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in out.items()}


def _time_per_sample(model, X, n: int = 200) -> float:
    sample = X[:n] if not hasattr(X, "iloc") else X.iloc[:n]
    t0 = time.perf_counter()
    for i in range(len(sample)):
        row = sample[i:i + 1] if not hasattr(sample, "iloc") else sample.iloc[i:i + 1]
        model.predict_proba(row)
    return round((time.perf_counter() - t0) / max(len(sample), 1) * 1000, 3)


def train_and_select(
    key: str,
    X: pd.DataFrame | pd.Series,
    y: pd.Series,
    candidates: dict[str, Callable[[], Any]],
    dataset_info: dict,
    kind: str = "tabular",
    feature_names: list[str] | None = None,
    dedupe: bool = True,
    extra_metadata: dict | None = None,
    to_input: Callable[[Any], Any] | None = None,
) -> dict:
    """Train candidates, pick the best, evaluate on the test set and save artifacts."""
    to_input = to_input or (lambda d: d.values if hasattr(d, "values") and kind == "tabular" else d)
    if dedupe and kind == "tabular":
        X, y, dd = deduplicate(X, y)
    elif dedupe:
        X, y, dd = deduplicate_text(X, y)
    else:
        dd = {"rows_after": len(X)}
    print(f"[{key}] dataset after de-duplication: {dd}")
    print(f"[{key}] class balance: {y.value_counts().to_dict()}")

    X_tr, X_va, X_te, y_tr, y_va, y_te = split(X, y)
    comparison = []
    fitted = {}
    for name, factory in candidates.items():
        model = factory()
        t0 = time.perf_counter()
        model.fit(to_input(X_tr), y_tr.values)
        train_s = time.perf_counter() - t0
        va = metrics(y_va, model.predict_proba(to_input(X_va))[:, 1])
        te = metrics(y_te, model.predict_proba(to_input(X_te))[:, 1])
        per_sample = _time_per_sample(model, to_input(X_te))
        comparison.append({"algorithm": name, "validation": va, "test": te,
                           "train_seconds": round(train_s, 2), "inference_ms_per_sample": per_sample})
        fitted[name] = model
        print(f"[{key}] {name:22s} val F1={va['f1']:.4f}  test F1={te['f1']:.4f}  "
              f"FPR={te['false_positive_rate']:.4f}  ({train_s:.1f}s)")

    best = max(comparison, key=lambda r: (r["validation"]["f1"], -r["validation"]["false_positive_rate"]))
    best_name = best["algorithm"]
    model = fitted[best_name]
    print(f"[{key}] selected: {best_name}")

    out_dir = MODELS_DIR / key
    out_dir.mkdir(parents=True, exist_ok=True)
    background = None
    if kind == "tabular":
        bg = to_input(X_tr)
        rng = np.random.default_rng(SEED)
        background = np.asarray(bg)[rng.choice(len(bg), size=min(100, len(bg)), replace=False)]
    joblib.dump({"model": model, "feature_names": feature_names or [], "kind": kind,
                 "background": background}, out_dir / "model.joblib", compress=3)

    version = datetime.now(timezone.utc).strftime("%Y%m%d%H%M")
    meta = {
        "key": key, "algorithm": best_name, "version": version, "kind": kind,
        "trained_at": datetime.now(timezone.utc).isoformat(), "threshold": 0.5,
        "feature_names": feature_names or [], "dataset": {**dataset_info, "deduplication": dd,
                                                          "split": {"train": len(X_tr), "validation": len(X_va),
                                                                    "test": len(X_te)},
                                                          "class_balance": {str(k): int(v) for k, v in
                                                                            y.value_counts().items()}},
        "metrics": best["test"], "validation_metrics": best["validation"],
        "inference_ms_per_sample": best["inference_ms_per_sample"],
        "comparison": comparison, "selection_rule": "highest validation F1, ties broken by lower FPR",
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        **(extra_metadata or {}),
    }
    (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[{key}] saved to {out_dir}")
    return {"meta": meta, "model": model, "splits": (X_tr, X_va, X_te, y_tr, y_va, y_te)}


def standard_tabular_candidates(use_gpu: bool) -> dict[str, Callable[[], Any]]:
    from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from xgboost import XGBClassifier

    return {
        "Logistic Regression": lambda: make_pipeline(StandardScaler(),
                                                     LogisticRegression(max_iter=2000, random_state=SEED)),
        "Random Forest": lambda: RandomForestClassifier(n_estimators=300, n_jobs=-1, random_state=SEED),
        "Gradient Boosting": lambda: GradientBoostingClassifier(random_state=SEED),
        "XGBoost": lambda: XGBClassifier(n_estimators=400, max_depth=6, learning_rate=0.1,
                                         subsample=0.9, colsample_bytree=0.9, eval_metric="logloss",
                                         tree_method="hist", device="cuda" if use_gpu else "cpu",
                                         random_state=SEED),
    }
