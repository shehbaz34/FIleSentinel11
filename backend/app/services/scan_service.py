"""
Scan orchestration: validation -> type detection -> isolated analysis ->
hybrid detection -> persistence -> temp-file cleanup.

Scans run on a small background thread pool so the upload request returns
immediately; the frontend polls /api/scans/{id}/progress.
"""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..analyzers.worker import AnalysisFailed, AnalysisTimeout, run_analysis
from ..config import get_settings
from ..core.file_type import SUPPORTED_FORMATS, detect_file_type
from ..core.storage import secure_delete
from ..database import SessionLocal
from ..detection.hybrid import evaluate
from ..models import Scan

log = logging.getLogger("fileguard.scan")
_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scan")

STAGES = ["queued", "validating", "identifying", "analyzing", "scoring", "saving", "complete"]


class UnsupportedFileType(Exception):
    pass


def _set_stage(scan_id: str, stage: str, **fields) -> None:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        scan.stage = stage
        for k, v in fields.items():
            setattr(scan, k, v)
        db.commit()


def identify(path: Path, original_name: str):
    """Synchronous type check so unsupported files are rejected in the upload response."""
    ft = detect_file_type(path, original_name)
    if ft.detected not in SUPPORTED_FORMATS:
        raise UnsupportedFileType(ft.detail)
    return ft


def submit_scan(scan_id: str, path: Path, ft, options: dict | None = None):
    return _executor.submit(_run_scan, scan_id, path, ft, options or {})


def _run_scan(scan_id: str, path: Path, ft, options: dict) -> None:
    settings = get_settings()
    t0 = time.perf_counter()
    keep_file = False
    try:
        _set_stage(scan_id, "analyzing", status="running")
        try:
            analysis = run_analysis(path, ft.detected, settings.analysis_timeout_seconds,
                                    isolated=settings.isolated_workers, options=options)
        except (AnalysisTimeout, AnalysisFailed) as exc:
            # The file could not be analysed: record an honest Inconclusive result.
            analysis = {"format": ft.detected, "indicators": [], "features": {}, "metadata": {},
                        "children": [], "errors": [str(exc)], "complete": False, "yara_matches": []}

        if ft.extension_mismatch:
            analysis["indicators"].append({
                "id": "file.extension_mismatch", "title": "File extension does not match content",
                "description": f"The file is named '.{ft.declared_extension or '(none)'}' but its content is "
                               f"{ft.detected.upper()}. Disguising file types is a common way to trick users.",
                "severity": "medium", "source": "structure", "evidence": ft.detail, "count": None})

        _set_stage(scan_id, "scoring")
        result = evaluate(analysis)
        result["file_type_detail"] = ft.detail
        duration = int((time.perf_counter() - t0) * 1000)
        result["scan_duration_ms"] = duration

        keep_file = ft.detected == "pdf" and analysis.get("complete", False)
        _set_stage(
            scan_id, "complete", status="complete",
            classification=result["risk"]["classification"], risk_score=result["risk"]["score"],
            indicators=[{"id": i["id"], "title": i["title"], "severity": i["severity"]} for i in result["indicators"]],
            result=result, model_version=result["ml"].get("version"), scan_duration_ms=duration,
            temp_file=path.name if keep_file else None,
        )
    except Exception as exc:  # noqa: BLE001
        log.exception("Scan %s failed", scan_id)
        _set_stage(scan_id, "failed", status="failed", classification="Inconclusive",
                   error=f"Internal error during analysis: {exc.__class__.__name__}")
    finally:
        if not keep_file:
            secure_delete(path)
