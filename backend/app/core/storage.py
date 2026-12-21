"""
Secure temporary storage for untrusted uploads.

* Files are written under a random name (never the user's filename) so
  path-traversal and name-collision tricks are impossible.
* Size is enforced while streaming, before the whole file is on disk.
* Everything is deleted after analysis; a periodic sweep removes leftovers.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import time
from pathlib import Path

from fastapi import UploadFile

from ..config import get_settings

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._\- ()\[\]]+")


class UploadTooLarge(Exception):
    pass


def safe_display_name(name: str | None) -> str:
    """Strip directories and odd characters from a client-supplied filename (display only)."""
    name = (name or "upload").replace("\\", "/").split("/")[-1]
    name = _SAFE_NAME.sub("_", name).strip(" .") or "upload"
    return name[:200]


def random_temp_path(suffix: str = ".bin") -> Path:
    settings = get_settings()
    path = (settings.temp_dir / f"{secrets.token_hex(16)}{suffix}").resolve()
    # Defence in depth: the resolved path must stay inside temp_dir.
    if settings.temp_dir.resolve() not in path.parents:
        raise RuntimeError("Temporary path escaped the upload directory")
    return path


async def save_upload(upload: UploadFile, max_bytes: int) -> tuple[Path, int, str]:
    """Stream an upload to a random temp file. Returns (path, size, sha256)."""
    path = random_temp_path()
    sha = hashlib.sha256()
    size = 0
    try:
        with open(path, "wb") as out:
            while chunk := await upload.read(1024 * 1024):
                size += len(chunk)
                if size > max_bytes:
                    raise UploadTooLarge()
                sha.update(chunk)
                out.write(chunk)
    except BaseException:
        secure_delete(path)
        raise
    return path, size, sha.hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def secure_delete(path: Path | None) -> None:
    if path is None:
        return
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except OSError:
        pass  # will be retried by the periodic sweep


def cleanup_expired() -> int:
    """Delete temp uploads and sanitized outputs older than their retention period."""
    settings = get_settings()
    now = time.time()
    removed = 0
    for folder, minutes in (
        (settings.temp_dir, settings.temp_retention_minutes),
        (settings.sanitized_dir, settings.sanitized_retention_minutes),
    ):
        for p in folder.glob("*"):
            try:
                if p.is_file() and now - p.stat().st_mtime > minutes * 60:
                    p.unlink()
                    removed += 1
            except OSError:
                continue
    return removed
