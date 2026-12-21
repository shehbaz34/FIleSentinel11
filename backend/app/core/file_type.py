"""
Actual file-type identification from content (magic bytes + structure),
independent of the user-supplied extension.

Supported formats: pdf, apk, exe, txt, docx, zip, eml.
Anything else is reported as 'unknown' and rejected by the scanner.
"""
from __future__ import annotations

import re
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

SUPPORTED_FORMATS = ("pdf", "apk", "exe", "txt", "docx", "zip", "eml")

# RFC 5322 header names that strongly indicate an e-mail message.
_EMAIL_HEADERS = re.compile(
    rb"^(from|to|subject|date|received|message-id|mime-version|return-path|"
    rb"delivered-to|reply-to|content-type|x-[a-z0-9-]+):",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass
class FileTypeResult:
    detected: str               # one of SUPPORTED_FORMATS or 'unknown'
    declared_extension: str     # lower-case extension without dot ('' if none)
    extension_mismatch: bool
    detail: str                 # human readable explanation


def _is_pe(head: bytes) -> bool:
    if len(head) < 0x40 or head[:2] != b"MZ":
        return False
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    if e_lfanew <= 0 or e_lfanew + 4 > len(head):
        return False
    return head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"


def _classify_zip(path: Path) -> tuple[str, str]:
    """Distinguish APK / DOCX / plain ZIP by looking at member names only."""
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist()[:5000])
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return "zip", f"ZIP signature present but archive is corrupted ({exc.__class__.__name__})"
    if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
        return "apk", "ZIP container with AndroidManifest.xml and DEX bytecode (Android package)"
    if "[Content_Types].xml" in names and any(n.startswith("word/") for n in names):
        return "docx", "Office Open XML container with word/ part (Word document)"
    return "zip", "ZIP archive"


def _looks_like_text(sample: bytes) -> tuple[bool, str]:
    if not sample:
        return True, "utf-8"
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            sample.decode("utf-16")
            return True, "utf-16"
        except UnicodeDecodeError:
            return False, ""
    if b"\x00" in sample:
        return False, ""
    try:
        # Allow a truncated multi-byte character at the end of the sample.
        sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.start < len(sample) - 4:
            try:
                sample.decode("cp1252")  # legacy Windows text
            except UnicodeDecodeError:
                return False, ""
            enc = "cp1252"
        else:
            enc = "utf-8"
    else:
        enc = "utf-8"
    control = sum(1 for b in sample if b < 32 and b not in (9, 10, 12, 13))
    return control / max(len(sample), 1) < 0.01, enc


def detect_file_type(path: Path, original_name: str) -> FileTypeResult:
    ext = Path(original_name).suffix.lower().lstrip(".")
    with open(path, "rb") as fh:
        head = fh.read(8192)

    detected, detail = "unknown", "Unrecognised or unsupported content"

    if b"%PDF-" in head[:1024]:
        detected, detail = "pdf", "PDF header (%PDF-) found"
    elif head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        detected, detail = _classify_zip(path)
    elif _is_pe(head):
        detected, detail = "exe", "MZ/PE executable header found"
    elif head[:2] == b"MZ":
        detected, detail = "exe", "MZ header found but PE header is missing or malformed"
    else:
        is_text, enc = _looks_like_text(head)
        if is_text:
            header_hits = len(_EMAIL_HEADERS.findall(head[:4096]))
            if header_hits >= 3:
                detected, detail = "eml", f"Text with {header_hits} RFC 5322 e-mail headers"
            else:
                detected, detail = "txt", f"Plain text ({enc})"

    # Formats that legitimately share containers with others.
    equivalent = {"txt": {"txt", "log", "csv", "md", ""}, "eml": {"eml", "msg", "txt"}}
    allowed_ext = equivalent.get(detected, {detected})
    mismatch = detected != "unknown" and ext not in allowed_ext
    return FileTypeResult(detected, ext, mismatch, detail)
