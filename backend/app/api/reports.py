"""Downloadable PDF security reports."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Scan
from ..reports.report_generator import build_report
from .scans import scan_detail

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("/{scan_id}", summary="Download the PDF security report for a scan",
            response_class=Response, responses={200: {"content": {"application/pdf": {}}}})
def download_report(scan_id: str, db: Session = Depends(get_db)):
    s = db.get(Scan, scan_id)
    if s is None:
        raise HTTPException(404, "Scan not found")
    if s.status not in ("complete", "failed"):
        raise HTTPException(409, "Scan has not finished yet")
    pdf = build_report(scan_detail(s))
    stem = re.sub(r"[^A-Za-z0-9_-]+", "_", s.filename.rsplit(".", 1)[0])[:60] or "scan"
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="FileGuard_report_{stem}.pdf"'})
