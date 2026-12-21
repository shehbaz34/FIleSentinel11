"""
Scam / spam text classifier — training pipeline (TF-IDF baselines).

Datasets
--------
1. SMS Spam Collection (English) — UCI, CC BY 4.0
   https://archive.ics.uci.edu/dataset/228/sms+spam+collection
   Almeida, T.A., Gómez Hidalgo, J.M., Yamakami, A. (2011). Contributions to the
   study of SMS spam filtering: new collection and results. ACM DocEng.
   Expected at: datasets/text/sms_spam/SMSSpamCollection

2. OPTIONAL labelled multilingual / phishing data (Malayalam, Hindi, Manglish, English):
   any CSV in datasets/text/multilingual/ with columns
       text,label,language          label: 1/scam/spam  or  0/ham/legit
                                    language: en | ml | hi | manglish
   Each language is evaluated separately; a language is marked "supported" only
   if it has at least MIN_TEST_PER_LANG samples in the held-out test split.

Positive class = spam/scam. Note that SMS "spam" includes marketing spam as well
as scams; the model therefore detects unsolicited/scam-like messages in general.

Usage:  .venv\\Scripts\\python machine_learning\\text\\train_text.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from app.ml.features.text_features import normalize_text  # noqa: E402
from machine_learning.common.trainer import MODELS_DIR, SEED, metrics, train_and_select  # noqa: E402

SMS_PATH = ROOT / "datasets" / "text" / "sms_spam" / "SMSSpamCollection"
MULTI_DIR = ROOT / "datasets" / "text" / "multilingual"
MIN_TEST_PER_LANG = 30
POS = {"1", "spam", "scam", "phishing", "fraud", "smishing"}
NEG = {"0", "ham", "legit", "legitimate", "normal", "benign"}


def load() -> tuple[pd.DataFrame, list[dict]]:
    frames, sources = [], []
    if SMS_PATH.exists():
        sms = pd.read_csv(SMS_PATH, sep="\t", header=None, names=["label", "text"], quoting=3, encoding="utf-8")
        sms["language"] = "en"
        frames.append(sms)
        sources.append({"name": "SMS Spam Collection", "rows": len(sms), "language": "en", "license": "CC BY 4.0",
                        "source": "https://archive.ics.uci.edu/dataset/228/sms+spam+collection"})
    for f in sorted(MULTI_DIR.glob("*.csv")) if MULTI_DIR.exists() else []:
        df = pd.read_csv(f, encoding="utf-8")
        missing = {"text", "label", "language"} - set(df.columns)
        if missing:
            raise SystemExit(f"{f.name} is missing columns {missing}")
        frames.append(df[["label", "text", "language"]])
        sources.append({"name": f.name, "rows": len(df), "languages": df["language"].value_counts().to_dict()})
    if not frames:
        raise SystemExit(f"No dataset found. Expected {SMS_PATH} (see datasets/text/README.md)")
    df = pd.concat(frames, ignore_index=True)
    df["label"] = df["label"].astype(str).str.strip().str.lower()
    df["y"] = df["label"].map(lambda v: 1 if v in POS else (0 if v in NEG else None))
    bad = df["y"].isna().sum()
    if bad:
        print(f"Dropping {bad} rows with unknown labels")
    df = df.dropna(subset=["y", "text"])
    df["text"] = df["text"].astype(str)
    df["language"] = df["language"].astype(str).str.lower().str.strip()
    return df, sources


def features():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import FeatureUnion

    return FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, max_features=50000)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=2, sublinear_tf=True,
                                 max_features=80000)),
    ])


def candidates():
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.linear_model import LogisticRegression
    from sklearn.naive_bayes import ComplementNB
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import FunctionTransformer
    from sklearn.svm import LinearSVC

    def pipe(clf):
        return lambda: Pipeline([("normalize", FunctionTransformer(normalize_text)), ("tfidf", features()),
                                 ("clf", clf())])

    return {
        "Logistic Regression": pipe(lambda: LogisticRegression(alpha=0.1, max_iter=3000, class_weight="balanced",
                                                               random_state=SEED)),
        "Complement Naive Bayes": pipe(lambda: ComplementNB(alpha=0.3)),
        "Linear SVM (calibrated)": pipe(lambda: CalibratedClassifierCV(LinearSVC(C=0.5, class_weight="balanced",
                                                                                 random_state=SEED), cv=3)),
    }


def main() -> None:
    df, sources = load()
    print(f"Loaded {len(df)} rows; languages: {df['language'].value_counts().to_dict()}")
    X = df[["text", "language"]].reset_index(drop=True)
    y = df["y"].astype(int).reset_index(drop=True)

    out = train_and_select(
        "text", X, y, candidates(),
        dataset_info={"name": " + ".join(s["name"] for s in sources), "sources": sources,
                      "label_positive": "spam / scam"},
        kind="text", feature_names=[], to_input=lambda d: d["text"].tolist(),
    )
    model, (_, _, X_te, _, _, y_te) = out["model"], out["splits"]

    # --- Per-language evaluation on the held-out test split ---------------------
    per_lang, supported = {}, []
    proba = model.predict_proba(X_te["text"].tolist())[:, 1]
    for lang in sorted(X_te["language"].unique()):
        mask = (X_te["language"] == lang).values
        m = metrics(y_te[mask], proba[mask])
        m["sufficient_data"] = bool(mask.sum() >= MIN_TEST_PER_LANG and len(set(y_te[mask])) == 2)
        per_lang[lang] = m
        if m["sufficient_data"]:
            supported.append(lang)
        print(f"[text] {lang}: n={mask.sum()} F1={m['f1']:.4f} acc={m['accuracy']:.4f}"
              f"{'' if m['sufficient_data'] else '  (insufficient test data — not claimed as supported)'}")

    meta_path = MODELS_DIR / "text" / "metadata.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["per_language"] = per_lang
    meta["languages"] = supported
    meta["note"] = ("The ML classifier is applied only to languages listed in 'languages'. Other languages "
                    "use rule-based indicators until labelled data is added.")
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[text] supported languages for ML: {supported}")


if __name__ == "__main__":
    main()
