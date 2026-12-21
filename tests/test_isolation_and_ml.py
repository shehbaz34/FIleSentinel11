"""
Isolation worker and ML plumbing tests.

The ML test trains a tiny model on SYNTHETIC data inside a temporary folder
purely to check that saving, loading, prediction and SHAP explanation work.
These synthetic models and numbers are never used by the application.
"""
import numpy as np
import pandas as pd

from app.analyzers.worker import AnalysisTimeout, run_analysis


def test_isolated_worker_analyzes_pdf(demo_dir):
    res = run_analysis(demo_dir / "javascript_openaction_demo.pdf", "pdf", timeout=60, isolated=True)
    assert res["format"] == "pdf"
    assert any(i["id"] == "pdf.javascript" for i in res["indicators"])
    assert any(m["rule"] == "PDF_OpenAction_JavaScript" for m in res["yara_matches"])


def test_network_disabled_in_worker():
    import socket

    from app.analyzers import worker

    orig = (socket.socket.connect, socket.create_connection, socket.getaddrinfo)
    try:
        worker._disable_network()
        try:
            socket.create_connection(("127.0.0.1", 9))
            raise AssertionError("network should be blocked")
        except OSError as exc:
            assert "disabled" in str(exc)
    finally:
        socket.socket.connect, socket.create_connection, socket.getaddrinfo = orig


def test_timeout_is_enforced(demo_dir):
    try:
        run_analysis(demo_dir / "clean_report.pdf", "pdf", timeout=0, isolated=True)
    except AnalysisTimeout:
        return
    raise AssertionError("expected timeout")


def test_training_pipeline_and_explanations(tmp_root, monkeypatch):
    from machine_learning.common import trainer

    from app.ml import explain, registry
    from app.ml.features.pdf_features import MODEL_FEATURES

    monkeypatch.setattr(trainer, "MODELS_DIR", tmp_root / "models")
    rng = np.random.default_rng(0)
    X = pd.DataFrame(rng.integers(0, 5, size=(400, len(MODEL_FEATURES))).astype(float), columns=MODEL_FEATURES)
    y = pd.Series((X["JS"] + X["OpenAction"] > 4).astype(int))
    out = trainer.train_and_select("pdf", X, y, trainer.standard_tabular_candidates(False),
                                   {"name": "synthetic-test"}, feature_names=MODEL_FEATURES)
    assert out["meta"]["metrics"]["support"] > 0
    assert len(out["meta"]["comparison"]) == 4

    registry.reload_all()
    m = registry.load("pdf")
    assert m is not None
    x, missing = m.vectorize({f: 4.0 for f in MODEL_FEATURES})
    assert not missing
    p = m.predict_proba(x)
    assert 0 <= p <= 1
    exp = explain.explain_tabular(m, x)
    assert exp["contributions"], exp
    assert explain.global_importance(m)

    # Clean up so API tests keep seeing 'no model'
    import shutil

    shutil.rmtree(tmp_root / "models" / "pdf")
    registry.reload_all()
