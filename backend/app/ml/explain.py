"""
Explainable AI.

* Tree models (Random Forest, XGBoost, Gradient Boosting): SHAP TreeExplainer.
* Linear models (Logistic Regression): SHAP LinearExplainer with the stored
  training background sample.
* TF-IDF + linear text models: exact per-term contributions (coef x tf-idf),
  which equal the linear model's SHAP values relative to an empty document.

All explanations are computed from the actual model and the actual file.
"""
from __future__ import annotations

from typing import Any

import numpy as np

from .registry import LoadedModel


def _split_pipeline(model: Any):
    if hasattr(model, "steps") and len(model.steps) > 1:
        from sklearn.pipeline import Pipeline

        return Pipeline(model.steps[:-1]), model.steps[-1][1]
    if hasattr(model, "steps"):
        return None, model.steps[-1][1]
    return None, model


def _get_explainer(m: LoadedModel):
    if m.explainer is not None:
        return m.explainer
    import shap

    pre, final = _split_pipeline(m.model)
    if hasattr(final, "coef_"):
        bg = m.background if m.background is not None else np.zeros((1, len(m.feature_names)))
        bg_t = pre.transform(bg) if pre is not None else bg
        m.explainer = ("linear", pre, shap.LinearExplainer(final, bg_t))
    else:
        m.explainer = ("tree", pre, shap.TreeExplainer(final))
    return m.explainer


def _positive_class_values(sv: Any) -> np.ndarray:
    """Normalise the different SHAP output shapes to a 1-D array for class 1."""
    if isinstance(sv, list):          # older shap, binary RF -> [class0, class1]
        sv = sv[1]
    sv = np.asarray(sv)
    if sv.ndim == 3:                  # (n, features, classes)
        sv = sv[..., 1]
    return sv[0]


def explain_tabular(m: LoadedModel, x: np.ndarray, top_k: int = 10) -> dict:
    try:
        kind, pre, explainer = _get_explainer(m)
        xt = pre.transform(x) if pre is not None else x
        values = _positive_class_values(explainer.shap_values(xt))
        base = explainer.expected_value
        if isinstance(base, (list, np.ndarray)) and np.size(base) > 1:
            base = np.asarray(base).ravel()[1]
        order = np.argsort(-np.abs(values))[:top_k]
        binary = m.key == "apk"  # Drebin-style 0/1 indicators: say whether the app has the feature
        contribs = [
            {"feature": m.feature_names[i], "value": float(x[0, i]), "contribution": float(values[i]),
             "direction": "towards malicious" if values[i] > 0 else "towards benign",
             **({"label": f"{m.feature_names[i]} ({'present' if x[0, i] >= 1 else 'absent'})"} if binary else {})}
            for i in order if abs(values[i]) > 1e-9
        ]
        return {"method": f"SHAP {kind} explainer", "base_value": float(np.asarray(base).ravel()[0]),
                "output_space": "log-odds" if kind == "linear" or "XGB" in type(m.model).__name__ else "model output",
                "contributions": contribs}
    except Exception as exc:  # noqa: BLE001
        return {"method": "unavailable", "error": f"Explanation failed: {exc.__class__.__name__}", "contributions": []}


def explain_text(m: LoadedModel, text: str, top_k: int = 12) -> dict:
    pre, final = _split_pipeline(m.model)
    if pre is None or not hasattr(final, "coef_"):
        return {"method": "unavailable", "contributions": []}
    vec = pre.transform([text])
    if hasattr(vec, "tocsr"):
        vec = vec.tocsr()
        idx, vals = vec.indices, vec.data
    else:
        arr = np.asarray(vec)[0]
        idx = np.nonzero(arr)[0]
        vals = arr[idx]
    coef = final.coef_[0]
    names = _feature_names(pre)
    contrib = [(names[i] if names is not None else str(i), float(coef[i] * v)) for i, v in zip(idx, vals)]
    contrib.sort(key=lambda t: -abs(t[1]))
    return {
        "method": "Linear term contributions (coefficient × TF-IDF weight)",
        "base_value": float(final.intercept_[0]),
        "output_space": "log-odds",
        "contributions": [
            {"feature": n, "contribution": c,
             "direction": "towards scam" if c > 0 else "towards legitimate"}
            for n, c in contrib[:top_k] if abs(c) > 1e-6
        ],
    }


def _feature_names(pre) -> list[str] | None:
    """Feature names of the last transformer (FunctionTransformer steps have none)."""
    last = pre.steps[-1][1] if hasattr(pre, "steps") else pre
    try:
        names = list(last.get_feature_names_out())
    except Exception:  # noqa: BLE001
        return None
    # FeatureUnion prefixes: word__term / char__ngram  ->  readable labels
    return [n.split("__", 1)[1] if n.startswith("word__") else
            (f'"{n.split("__", 1)[1]}" (chars)' if n.startswith("char__") else n) for n in names]


def global_importance(m: LoadedModel, top_k: int = 15) -> list[dict]:
    """Model-level feature importance (shown on the Model Performance page)."""
    _, final = _split_pipeline(m.model)
    if hasattr(final, "feature_importances_"):
        imp = np.asarray(final.feature_importances_)
    elif hasattr(final, "coef_"):
        imp = np.abs(np.asarray(final.coef_)[0])
    else:
        return []
    names = m.feature_names if len(m.feature_names) == len(imp) else (_feature_names(_split_pipeline(m.model)[0]) or [])
    if len(names) != len(imp):
        return []
    order = np.argsort(-imp)[:top_k]
    return [{"feature": names[i], "importance": float(imp[i])} for i in order]
