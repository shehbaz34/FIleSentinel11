"""
Loads trained models from trained_models/<key>/ produced by the training
pipelines in machine_learning/. If a model has not been trained, its status
is reported as 'unavailable' and NO prediction is made — predictions are
never faked.

Artifact layout (written by machine_learning/common/artifacts.py):
    trained_models/<key>/model.joblib   {"model", "feature_names", "kind", "background"}
    trained_models/<key>/metadata.json  algorithm, version, dataset, metrics, comparison...
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from ..config import get_settings

MODEL_KEYS = ("pdf", "apk", "exe", "text")
_lock = threading.Lock()
_cache: dict[str, "LoadedModel | None"] = {}


@dataclass
class LoadedModel:
    key: str
    model: Any
    feature_names: list[str]
    kind: str                        # tabular | text
    metadata: dict
    background: np.ndarray | None = None
    explainer: Any = field(default=None, repr=False)

    @property
    def version(self) -> str:
        return f"{self.key}-{self.metadata.get('algorithm', '?')}-{self.metadata.get('version', '?')}"

    @property
    def threshold(self) -> float:
        return float(self.metadata.get("threshold", 0.5))

    def vectorize(self, features: dict[str, float]) -> tuple[np.ndarray, list[str]]:
        """Order features exactly as during training. Missing features -> -1 (same as training NA)."""
        missing = [f for f in self.feature_names if f not in features]
        row = np.array([[float(features.get(f, -1.0)) for f in self.feature_names]], dtype=float)
        return row, missing

    def predict_proba(self, x) -> float:
        return float(self.model.predict_proba(x)[0, 1])


def _model_dir(key: str) -> Path:
    return get_settings().models_dir / key


def load(key: str, force: bool = False) -> LoadedModel | None:
    with _lock:
        if not force and key in _cache:
            return _cache[key]
        d = _model_dir(key)
        mpath, meta_path = d / "model.joblib", d / "metadata.json"
        loaded = None
        if mpath.exists() and meta_path.exists():
            import joblib

            art = joblib.load(mpath)
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            model = art["model"]
            _force_cpu(model)
            loaded = LoadedModel(key, model, list(art.get("feature_names", [])),
                                 art.get("kind", "tabular"), meta, art.get("background"))
        _cache[key] = loaded
        return loaded


def _force_cpu(model: Any) -> None:
    """Models trained on the GPU are switched to CPU for single-sample inference."""
    final = model.steps[-1][1] if hasattr(model, "steps") else model
    if final.__class__.__name__.startswith("XGB"):
        try:
            final.set_params(device="cpu")
        except Exception:  # noqa: BLE001
            pass


def reload_all() -> None:
    with _lock:
        _cache.clear()


def status(key: str) -> dict:
    m = load(key)
    if m is None:
        return {"key": key, "available": False,
                "reason": f"No trained model found in trained_models/{key}/. "
                          f"Run the training pipeline (see docs/MACHINE_LEARNING.md)."}
    meta = m.metadata
    return {"key": key, "available": True, "algorithm": meta.get("algorithm"),
            "version": m.version, "trained_at": meta.get("trained_at"),
            "dataset": meta.get("dataset", {}).get("name"), "threshold": m.threshold}


def all_status() -> list[dict]:
    return [status(k) for k in MODEL_KEYS]


def metadata(key: str) -> dict | None:
    p = _model_dir(key) / "metadata.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
