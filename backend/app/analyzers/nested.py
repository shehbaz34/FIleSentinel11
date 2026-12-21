"""
Safe analysis of nested items (ZIP members, e-mail attachments).

Each item is written to a private temporary directory under a random name,
its real type is identified from content, and — if it is a supported format
and the nesting limit allows — it is analysed with the existing analyzer for
that format (reusing PDF/APK/EXE/TXT/DOCX/ZIP/EML modules).
"""
from __future__ import annotations

import os
import secrets
import tempfile
from pathlib import Path, PurePosixPath

from ..config import get_settings
from ..core.file_type import SUPPORTED_FORMATS, detect_file_type
from ..core.storage import safe_display_name

EXECUTABLE_EXTS = {"exe", "scr", "com", "bat", "cmd", "pif", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
                   "ps1", "msi", "jar", "dll", "cpl", "lnk", "reg", "apk", "iso", "img", "xll"}
DECOY_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "gif", "txt", "mp3", "mp4", "zip"}


def extension_flags(name: str) -> dict:
    base = PurePosixPath(name.replace("\\", "/")).name.lower()
    parts = base.split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    double = len(parts) >= 3 and parts[-2] in DECOY_EXTS and ext in EXECUTABLE_EXTS
    return {"extension": ext, "executable_ext": ext in EXECUTABLE_EXTS, "double_extension": double,
            "rtlo": "\u202e" in name}


def analyze_item(data: bytes, name: str, depth: int) -> dict:
    """Return a child entry; includes 'analysis' when the item was analysed recursively."""
    settings = get_settings()
    display = safe_display_name(name)
    entry: dict = {"name": display, "size": len(data), **extension_flags(name)}
    tmpdir = tempfile.mkdtemp(prefix="fg_nested_")
    path = Path(tmpdir) / secrets.token_hex(8)
    try:
        path.write_bytes(data)
        ft = detect_file_type(path, display)
        entry["detected_format"] = ft.detected
        entry["extension_mismatch"] = ft.extension_mismatch
        if ft.detected not in SUPPORTED_FORMATS:
            entry["skipped"] = "Unsupported content type (not analysed further)"
        elif depth + 1 > settings.max_nesting_depth:
            entry["skipped"] = f"Maximum nesting depth ({settings.max_nesting_depth}) reached"
        else:
            from .worker import analyze_in_process

            entry["analysis"] = analyze_in_process(path, ft.detected, depth + 1)
    except Exception as exc:  # noqa: BLE001
        entry["skipped"] = f"Analysis failed: {exc.__class__.__name__}"
    finally:
        try:
            os.remove(path)
            os.rmdir(tmpdir)
        except OSError:
            pass
    return entry
