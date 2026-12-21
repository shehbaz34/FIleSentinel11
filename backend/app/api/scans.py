"""File upload, scan progress, results and history endpoints."""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..core.rate_limit import rate_limited
from ..core.storage import UploadTooLarge, safe_display_name, save_upload, secure_delete
from ..database import get_db
from ..models import Scan
from ..services.scan_service import STAGES, UnsupportedFileType, identify, submit_scan

router = APIRouter(prefix="/api/scans", tags=["scans"])


def scan_summary(s: Scan) -> dict:
    return {
        "id": s.id, "filename": s.filename, "file_format": s.file_format, "file_size": s.file_size,
        "sha256": s.sha256, "scan_date": s.scan_date.isoformat() if s.scan_date else None,
        "status": s.status, "stage": s.stage, "classification": s.classification,
        "risk_score": s.risk_score, "scan_duration_ms": s.scan_duration_ms, "source": s.source,
        "model_version": s.model_version, "indicator_count": len(s.indicators or []),
        "sanitized": bool(s.sanitizations),
    }


def scan_detail(s: Scan) -> dict:
    d = scan_summary(s)
    d.update({
        "declared_extension": s.declared_extension, "error": s.error, "result": s.result or {},
        "sanitizable": s.file_format == "pdf" and s.temp_file is not None and s.status == "complete",
        "sanitizations": [
            {"id": r.id, "created_at": r.created_at.isoformat(), "status": r.status,
             "original_score": r.original_score, "sanitized_score": r.sanitized_score,
             "original_classification": r.original_classification,
             "sanitized_classification": r.sanitized_classification, "removed": r.removed,
             "options": r.options, "details": r.details, "downloadable": r.output_name is not None,
             "download_url": f"/api/sanitize/download/{r.id}" if r.output_name else None}
            for r in s.sanitizations
        ],
    })
    return d


@router.post("", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(rate_limited)],
             summary="Upload a file and start a scan")
async def upload_and_scan(file: UploadFile = File(...), db: Session = Depends(get_db)):
    settings = get_settings()
    display = safe_display_name(file.filename)
    try:
        path, size, sha = await save_upload(file, settings.max_upload_bytes)
    except UploadTooLarge:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE,
                            f"File exceeds the {settings.max_upload_mb} MB limit")
    if size == 0:
        secure_delete(path)
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The uploaded file is empty")
    try:
        ft = identify(path, display)
    except UnsupportedFileType as exc:
        secure_delete(path)
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                            f"Unsupported file type: {exc}. Supported: PDF, APK, EXE, TXT, DOCX, ZIP, EML.")

    scan = Scan(filename=display, declared_extension=ft.declared_extension, file_format=ft.detected,
                file_size=size, sha256=sha, status="queued", stage="identifying")
    db.add(scan)
    db.commit()
    submit_scan(scan.id, path, ft)
    return {"id": scan.id, "status": scan.status, "file_format": ft.detected, "sha256": sha,
            "extension_mismatch": ft.extension_mismatch}


@router.get("/{scan_id}/progress", summary="Poll scan progress")
def scan_progress(scan_id: str, db: Session = Depends(get_db)):
    s = db.get(Scan, scan_id)
    if s is None:
        raise HTTPException(404, "Scan not found")
    idx = STAGES.index(s.stage) if s.stage in STAGES else 0
    return {"id": s.id, "status": s.status, "stage": s.stage,
            "progress": 100 if s.status in ("complete", "failed") else round(idx / (len(STAGES) - 1) * 100),
            "error": s.error}


@router.get("/{scan_id}", summary="Get full scan result")
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    s = db.get(Scan, scan_id)
    if s is None:
        raise HTTPException(404, "Scan not found")
    return scan_detail(s)


@router.get("", summary="Scan history with search and filters")
def list_scans(
    db: Session = Depends(get_db),
    q: str | None = Query(None, max_length=200, description="Search filename or SHA-256"),
    file_format: str | None = Query(None, pattern="^(pdf|apk|exe|txt|docx|zip|eml|text)$"),
    classification: str | None = Query(None, pattern="^(Low Risk|Suspicious|High Risk|Inconclusive)$"),
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    stmt = select(Scan)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Scan.filename.ilike(like), Scan.sha256.ilike(like)))
    if file_format:
        stmt = stmt.where(Scan.file_format == file_format)
    if classification:
        stmt = stmt.where(Scan.classification == classification)
    if date_from:
        stmt = stmt.where(Scan.scan_date >= date_from)
    if date_to:
        stmt = stmt.where(Scan.scan_date <= date_to)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(Scan.scan_date.desc()).limit(limit).offset(offset)).all()
    return {"total": total, "items": [scan_summary(s) for s in rows]}


@router.delete("/{scan_id}", status_code=204, summary="Delete one scan record")
def delete_scan(scan_id: str, db: Session = Depends(get_db)):
    s = db.get(Scan, scan_id)
    if s is None:
        raise HTTPException(404, "Scan not found")
    _remove_files(s)
    db.delete(s)
    db.commit()


@router.delete("", status_code=204, summary="Delete the entire scan history")
def delete_all(db: Session = Depends(get_db), confirm: bool = Query(False)):
    if not confirm:
        raise HTTPException(400, "Pass confirm=true to delete all scan history")
    for s in db.scalars(select(Scan)).all():
        _remove_files(s)
        db.delete(s)
    db.commit()


def _remove_files(s: Scan) -> None:
    settings = get_settings()
    if s.temp_file:
        secure_delete(settings.temp_dir / s.temp_file)
    for r in s.sanitizations:
        if r.output_name:
            secure_delete(settings.sanitized_dir / r.output_name)
