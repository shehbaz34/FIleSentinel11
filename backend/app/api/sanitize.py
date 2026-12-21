"""Intelligent PDF Sanitization endpoints."""
from __future__ import annotations

import re
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..analyzers.worker import AnalysisFailed, AnalysisTimeout, run_analysis, run_task
from ..config import get_settings
from ..core.rate_limit import rate_limited
from ..core.storage import sha256_file
from ..database import get_db
from ..detection.hybrid import evaluate
from ..models import SanitizationRecord, Scan
from .scans import scan_detail

router = APIRouter(prefix="/api/sanitize", tags=["sanitization"])

WARNINGS = [
    "Sanitization reduces risk but cannot guarantee that the document is completely safe.",
    "Interactive forms that rely on scripts may stop working.",
    "Digital signatures become invalid because the document is modified.",
    "The original file is never modified; a separate sanitized copy is created.",
]


class SanitizeOptions(BaseModel):
    remove_javascript: bool = True
    remove_auto_actions: bool = True
    remove_launch_actions: bool = True
    remove_embedded_files: bool = True
    remove_rich_media: bool = True
    remove_xfa: bool = True
    remove_external_links: bool = False


def _get_pdf_scan(db: Session, scan_id: str) -> Scan:
    s = db.get(Scan, scan_id)
    if s is None:
        raise HTTPException(404, "Scan not found")
    if s.file_format != "pdf":
        raise HTTPException(400, "Only PDF scans can be sanitized")
    return s


@router.get("/{scan_id}", summary="Sanitizable elements detected in a scanned PDF")
def preview(scan_id: str, db: Session = Depends(get_db)):
    s = _get_pdf_scan(db, scan_id)
    meta = (s.result or {}).get("metadata", {})
    kc = meta.get("keyword_counts", {}) or {}
    urls = meta.get("urls", []) or []
    elements = [
        {"key": "remove_javascript", "label": "JavaScript", "count": kc.get("JS", 0) + kc.get("Javascript", 0)},
        {"key": "remove_auto_actions", "label": "Automatic actions (/OpenAction, /AA)",
         "count": kc.get("OpenAction", 0) + kc.get("AA", 0)},
        {"key": "remove_launch_actions", "label": "Launch actions", "count": kc.get("launch", 0)},
        {"key": "remove_embedded_files", "label": "Embedded files", "count": kc.get("EmbeddedFile", 0)},
        {"key": "remove_rich_media", "label": "Rich media (Flash/3D/video)", "count": kc.get("RichMedia", 0)},
        {"key": "remove_xfa", "label": "XFA forms", "count": kc.get("XFA", 0)},
        {"key": "remove_external_links", "label": "External links (optional)", "count": len(urls)},
    ]
    return {"scan": scan_detail(s), "elements": elements, "available": s.temp_file is not None,
            "unavailable_reason": None if s.temp_file else
            "The original upload has been deleted (retention period expired). Please upload the PDF again.",
            "warnings": WARNINGS}


@router.post("/{scan_id}", summary="Create a sanitized copy and rescan it", dependencies=[Depends(rate_limited)])
def sanitize(scan_id: str, options: SanitizeOptions, db: Session = Depends(get_db)):
    settings = get_settings()
    s = _get_pdf_scan(db, scan_id)
    if s.status != "complete":
        raise HTTPException(409, "Scan has not finished")
    src = settings.temp_dir / (s.temp_file or "")
    if not s.temp_file or not src.exists():
        raise HTTPException(410, "The original upload is no longer available. Please upload the PDF again.")

    out_name = f"{secrets.token_hex(16)}.pdf"
    dst = settings.sanitized_dir / out_name
    record = SanitizationRecord(scan_id=s.id, options=options.model_dump(), status="pending",
                                original_score=s.risk_score, original_classification=s.classification)
    t0 = time.perf_counter()
    try:
        report = run_task("app.sanitization.pdf_sanitizer", "sanitize_pdf",
                          {"src": str(src), "dst": str(dst), "options": options.model_dump()},
                          settings.analysis_timeout_seconds, isolated=settings.isolated_workers)
        rescan = evaluate(run_analysis(dst, "pdf", settings.analysis_timeout_seconds, settings.isolated_workers))
    except (AnalysisTimeout, AnalysisFailed) as exc:
        record.status = "failed"
        record.details = {"error": str(exc)}
        db.add(record)
        db.commit()
        if dst.exists():
            dst.unlink()
        raise HTTPException(422, f"Sanitization failed: {exc}")

    before_ids = {i["id"] for i in (s.result or {}).get("indicators", [])}
    after_ids = {i["id"] for i in rescan["indicators"]}
    remaining = [i for i in rescan["indicators"] if i["severity"] != "info"]
    record.status = "success" if not [i for i in remaining if i["source"] != "url"] else "partial"
    record.sanitized_score = rescan["risk"]["score"]
    record.sanitized_classification = rescan["risk"]["classification"]
    record.removed = report["removed"]
    record.output_name = out_name
    record.sanitized_sha256 = sha256_file(dst)
    record.details = {
        **{k: report[k] for k in ("removed_counts", "pages_before", "pages_after", "text_similarity",
                                  "content_preserved", "had_text")},
        "indicators_removed": sorted(before_ids - after_ids),
        "indicators_remaining": [{"id": i["id"], "title": i["title"], "severity": i["severity"]} for i in remaining],
        "sanitized_risk": rescan["risk"], "duration_ms": int((time.perf_counter() - t0) * 1000),
        "warnings": WARNINGS,
    }
    db.add(record)
    db.commit()
    return {"id": record.id, "status": record.status, "original_score": record.original_score,
            "original_classification": record.original_classification, "sanitized_score": record.sanitized_score,
            "sanitized_classification": record.sanitized_classification, "removed": record.removed,
            "details": record.details, "sanitized_sha256": record.sanitized_sha256,
            "download_url": f"/api/sanitize/download/{record.id}"}


@router.get("/download/{record_id}", summary="Download a sanitized PDF")
def download(record_id: str, db: Session = Depends(get_db)):
    r = db.get(SanitizationRecord, record_id)
    if r is None or not r.output_name:
        raise HTTPException(404, "Sanitized file not found")
    path = get_settings().sanitized_dir / r.output_name
    if not path.exists():
        raise HTTPException(410, "The sanitized copy has expired. Please sanitize the PDF again.")
    stem = re.sub(r"[^A-Za-z0-9_-]+", "_", r.scan.filename.rsplit(".", 1)[0])[:60] or "document"
    return FileResponse(path, media_type="application/pdf", filename=f"{stem}_sanitized.pdf")
