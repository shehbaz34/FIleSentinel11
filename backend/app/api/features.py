"""Endpoints for the innovative features: multilingual text analysis and APK context."""
from __future__ import annotations

import hashlib
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from ..analyzers.text_analyzer import analyze_text
from ..config import get_settings
from ..contextual.apk_context import analyze_permissions
from ..contextual.permission_kb import CATEGORIES
from ..core.rate_limit import rate_limited
from ..database import get_db
from ..detection.hybrid import evaluate
from ..models import Scan
from .scans import scan_detail

router = APIRouter(prefix="/api", tags=["features"])


class TextIn(BaseModel):
    text: str = Field(..., min_length=1, description="Message to analyse (English, Malayalam, Hindi or Manglish)")


@router.post("/text/analyze", summary="Analyse a pasted message for scams", dependencies=[Depends(rate_limited)])
def analyze_message(body: TextIn, db: Session = Depends(get_db)):
    settings = get_settings()
    text = body.text.strip()
    if not text:
        raise HTTPException(400, "Text is empty")
    if len(text) > settings.max_text_chars:
        raise HTTPException(413, f"Text exceeds {settings.max_text_chars} characters")
    t0 = time.perf_counter()
    # Pasted text is only processed with regular expressions and the text model, so it
    # does not need the file-parsing isolation worker.
    analysis = analyze_text(text, "text").to_dict()
    analysis["yara_matches"] = []
    result = evaluate(analysis)
    result["file_type_detail"] = "Pasted text"
    duration = int((time.perf_counter() - t0) * 1000)
    result["scan_duration_ms"] = duration
    raw = text.encode("utf-8")
    scan = Scan(filename="Pasted message", declared_extension="", file_format="text", file_size=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(), status="complete", stage="complete", source="text",
                classification=result["risk"]["classification"], risk_score=result["risk"]["score"],
                indicators=[{"id": i["id"], "title": i["title"], "severity": i["severity"]} for i in result["indicators"]],
                result=result, model_version=result["ml"].get("version"), scan_duration_ms=duration)
    db.add(scan)
    db.commit()
    return scan_detail(scan)


@router.get("/apk/categories", summary="App categories in the permission knowledge base")
def apk_categories():
    return {k: {"label": v["label"], "expected": v["expected"], "justifiable": v["justifiable"],
                "suspicious": v["suspicious"]} for k, v in CATEGORIES.items()}


class CategoryIn(BaseModel):
    category: str = Field(..., description="One of the keys returned by /api/apk/categories")


@router.post("/apk/{scan_id}/context", summary="Re-evaluate APK permissions for a chosen app category",
             dependencies=[Depends(rate_limited)])
def apk_context(scan_id: str, body: CategoryIn, db: Session = Depends(get_db)):
    s = db.get(Scan, scan_id)
    if s is None:
        raise HTTPException(404, "Scan not found")
    if s.file_format != "apk" or s.status != "complete":
        raise HTTPException(400, "Scan is not a completed APK analysis")
    if body.category not in CATEGORIES:
        raise HTTPException(422, f"Unknown category. Choose from: {', '.join(CATEGORIES)}")
    meta = s.result.get("metadata", {})
    ctx = analyze_permissions(meta.get("permissions", []), meta.get("package", ""), meta.get("app_name", ""),
                              body.category)
    # Replace privacy indicators to reflect the new category (malware score is unaffected by design).
    inds = [i for i in s.result.get("indicators", []) if i.get("source") != "privacy"]
    for row in ctx["permissions"]:
        if row["classification"] == "Contextually suspicious":
            inds.append({"id": f"apk.context.{row['short_name'].lower()}",
                         "title": f"Unexpected permission: {row['short_name']}", "description": row["explanation"],
                         "severity": "medium" if row["risk_weight"] >= 0.6 else "low", "source": "privacy",
                         "evidence": row["permission"], "count": None})
    s.result["metadata"]["context"] = ctx
    s.result["indicators"] = inds
    flag_modified(s, "result")
    db.commit()
    return scan_detail(s)
