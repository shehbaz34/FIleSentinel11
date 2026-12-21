"""Health, dashboard statistics and model performance endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..core.rate_limit import rate_limited
from ..core.file_type import SUPPORTED_FORMATS
from ..database import get_db
from ..ml import explain, registry
from ..models import SanitizationRecord, Scan

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/health", summary="Application health check")
def health(db: Session = Depends(get_db)):
    settings = get_settings()
    db.execute(select(1))
    try:
        from ..detection.yara_engine import rule_count

        yara = {"available": True, "rules": rule_count()}
    except Exception as exc:  # noqa: BLE001
        yara = {"available": False, "error": exc.__class__.__name__}
    return {
        "status": "ok", "app": settings.app_name, "version": settings.version,
        "supported_formats": SUPPORTED_FORMATS, "max_upload_mb": settings.max_upload_mb,
        "isolated_workers": settings.isolated_workers, "yara": yara, "models": registry.all_status(),
    }


@router.get("/dashboard", summary="Dashboard statistics from the database")
def dashboard(db: Session = Depends(get_db)):
    total = db.scalar(select(func.count(Scan.id))) or 0
    by_class = dict(db.execute(select(Scan.classification, func.count()).group_by(Scan.classification)).all())
    by_format = dict(db.execute(select(Scan.file_format, func.count()).group_by(Scan.file_format)).all())
    sanitized = db.scalar(select(func.count(SanitizationRecord.id)).where(
        SanitizationRecord.status.in_(("success", "partial")))) or 0
    avg_ms = db.scalar(select(func.avg(Scan.scan_duration_ms)).where(Scan.status == "complete"))
    recent = db.scalars(select(Scan).order_by(Scan.scan_date.desc()).limit(8)).all()
    # Daily trend (last 14 days with activity)
    day = func.date(Scan.scan_date)
    trend_rows = db.execute(select(day, Scan.classification, func.count()).group_by(day, Scan.classification)
                            .order_by(day.desc()).limit(200)).all()
    trend: dict[str, dict] = {}
    for d, cls, n in trend_rows:
        trend.setdefault(str(d), {"date": str(d)})[cls or "Pending"] = n
    from .scans import scan_summary

    return {
        "total": total,
        "low_risk": by_class.get("Low Risk", 0), "suspicious": by_class.get("Suspicious", 0),
        "high_risk": by_class.get("High Risk", 0), "inconclusive": by_class.get("Inconclusive", 0),
        "sanitized_pdfs": sanitized,
        "avg_scan_ms": round(avg_ms) if avg_ms else None,
        "format_distribution": [{"format": k, "count": v} for k, v in sorted(by_format.items(), key=lambda t: -t[1])],
        "threat_distribution": [{"classification": k, "count": v} for k, v in by_class.items() if k],
        "trend": sorted(trend.values(), key=lambda r: r["date"])[-14:],
        "recent": [scan_summary(s) for s in recent],
    }


@router.get("/models", summary="Status and evaluation metrics of all ML models")
def models_overview():
    out = []
    for key in registry.MODEL_KEYS:
        st = registry.status(key)
        meta = registry.metadata(key)
        if meta:
            st["metrics"] = meta.get("metrics")
            st["comparison"] = meta.get("comparison", [])
            st["dataset"] = meta.get("dataset")
            st["per_language"] = meta.get("per_language")
            st["temporal_holdout"] = meta.get("temporal_holdout")
            m = registry.load(key)
            st["feature_importance"] = explain.global_importance(m) if m else []
        out.append(st)
    return {"models": out, "evaluation": _evaluation_reports()}


def _evaluation_reports() -> dict:
    """Comparison reports written by machine_learning/evaluation scripts, if they exist."""
    import json

    d = get_settings().models_dir / "evaluation"
    reports = {}
    if d.exists():
        for p in d.glob("*.json"):
            try:
                reports[p.stem] = json.loads(p.read_text(encoding="utf-8"))
            except ValueError:
                continue
    return reports


@router.post("/models/reload", summary="Reload trained models from disk", dependencies=[Depends(rate_limited)])
def reload_models():
    registry.reload_all()
    return {"models": registry.all_status()}


@router.get("/models/{key}", summary="Full metadata for one model")
def model_detail(key: str):
    if key not in registry.MODEL_KEYS:
        raise HTTPException(404, "Unknown model")
    meta = registry.metadata(key)
    if meta is None:
        return registry.status(key)
    return meta
