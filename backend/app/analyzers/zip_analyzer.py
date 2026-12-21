"""
ZIP archive analysis with decompression-bomb protection.

Limits (config): member count, total uncompressed size, per-member size,
compression ratio, nesting depth. Members are read in memory with a hard
byte cap — never extracted to their own names, so path traversal is impossible.
"""
from __future__ import annotations

import zipfile
from pathlib import Path, PurePosixPath

from ..config import get_settings
from .base import AnalysisOutput
from .nested import analyze_item

SUPPORTS_DEPTH = True


def _read_capped(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int) -> bytes | None:
    """Read a member but stop if it inflates beyond `cap` bytes (lying headers)."""
    out = bytearray()
    with zf.open(info) as fh:
        while chunk := fh.read(65536):
            out += chunk
            if len(out) > cap:
                return None
    return bytes(out)


def analyze(path: Path, depth: int = 0) -> AnalysisOutput:
    s = get_settings()
    out = AnalysisOutput(format="zip")
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        out.errors.append(f"Archive could not be opened: {exc.__class__.__name__}")
        out.complete = False
        out.add("zip.corrupted", "Corrupted archive", "The archive structure is damaged and could not be read.",
                "low")
        return out

    with zf:
        infos = zf.infolist()
        members = [i for i in infos if not i.is_dir()]
        total_uncompressed = sum(i.file_size for i in members)
        total_compressed = sum(i.compress_size for i in members) or 1
        out.metadata = {"members": len(members), "directories": len(infos) - len(members),
                        "total_uncompressed": total_uncompressed, "total_compressed": total_compressed,
                        "compression_ratio": round(total_uncompressed / total_compressed, 1), "depth": depth,
                        "listing": [{"name": i.filename[:200], "size": i.file_size, "compressed": i.compress_size,
                                     "encrypted": bool(i.flag_bits & 0x1)} for i in members[:200]]}

        # --- Bomb / abuse checks --------------------------------------------------
        bomb = False
        if len(members) > s.max_archive_members:
            out.add("zip.too_many_members", "Excessive number of files",
                    f"{len(members)} files exceed the limit of {s.max_archive_members}; only the first ones are inspected.",
                    "medium")
        if total_uncompressed > s.max_archive_total_uncompressed_mb * 1024 * 1024:
            bomb = True
            out.add("zip.bomb_size", "Possible decompression bomb",
                    f"Declared uncompressed size {total_uncompressed:,} bytes exceeds the safety limit. "
                    "Decompression bombs are designed to exhaust disk or memory.", "high")
        if total_uncompressed / total_compressed > s.max_compression_ratio and total_uncompressed > 10 * 1024 * 1024:
            bomb = True
            out.add("zip.bomb_ratio", "Extreme compression ratio",
                    f"Compression ratio {total_uncompressed / total_compressed:.0f}:1 is typical of decompression bombs.",
                    "high")

        traversal = [i.filename for i in members
                     if i.filename.startswith(("/", "\\")) or ".." in PurePosixPath(i.filename.replace("\\", "/")).parts
                     or (len(i.filename) > 1 and i.filename[1] == ":")]
        if traversal:
            out.add("zip.path_traversal", "Path traversal entries",
                    "Some entries use '../' or absolute paths to write files outside the extraction folder "
                    "(the 'Zip Slip' attack). FileGuard never extracts using these names.", "high",
                    count=len(traversal), evidence=", ".join(traversal[:3]))
        encrypted = [i for i in members if i.flag_bits & 0x1]
        if encrypted:
            out.add("zip.encrypted", "Password-protected content",
                    f"{len(encrypted)} file(s) are encrypted and cannot be inspected. Attackers encrypt archives "
                    "to bypass e-mail scanners (the password is usually in the message).", "medium",
                    count=len(encrypted))
            if len(encrypted) == len(members):
                out.complete = False
                out.errors.append("All archive members are encrypted; contents could not be analysed")

        if bomb:
            out.complete = False
            out.errors.append("Archive exceeds decompression safety limits; members were not extracted")
            return out

        # --- Member analysis ---------------------------------------------------------
        per_member_cap = s.max_archive_member_mb * 1024 * 1024
        budget = s.max_archive_total_uncompressed_mb * 1024 * 1024
        for info in members[: s.max_archive_members]:
            if info.flag_bits & 0x1:
                out.children.append({"name": info.filename[:200], "size": info.file_size, "skipped": "Encrypted"})
                continue
            if info.file_size > per_member_cap:
                out.children.append({"name": info.filename[:200], "size": info.file_size,
                                     "skipped": "Exceeds per-file size limit"})
                continue
            try:
                data = _read_capped(zf, info, min(per_member_cap, budget))
            except (zipfile.BadZipFile, OSError, RuntimeError, EOFError, ValueError) as exc:
                out.children.append({"name": info.filename[:200], "size": info.file_size,
                                     "skipped": f"Unreadable ({exc.__class__.__name__})"})
                continue
            if data is None:
                out.add("zip.size_lie", "Member larger than declared",
                        f"'{info.filename[:80]}' inflates beyond its declared size — a decompression-bomb trick.",
                        "high")
                out.complete = False
                break
            budget -= len(data)
            out.children.append(analyze_item(data, info.filename, depth))

    # --- Disguised / risky member names -----------------------------------------------
    for c in out.children:
        if c.get("double_extension"):
            out.add("zip.double_extension", "Disguised file name",
                    f"'{c['name']}' uses a double extension to look like a harmless document while actually being "
                    "an executable type.", "high", evidence=c["name"])
        elif c.get("executable_ext"):
            out.add("zip.executable_member", "Executable file in archive",
                    f"'{c['name']}' is an executable or script type.", "medium", evidence=c["name"])
        if c.get("rtlo"):
            out.add("zip.rtlo", "Right-to-left override in file name",
                    "The name contains an invisible Unicode character that reverses text to disguise the real "
                    "extension.", "high", evidence=c["name"])
        if c.get("extension_mismatch"):
            out.add("zip.content_mismatch", "Content does not match extension",
                    f"'{c['name']}' is named .{c.get('extension')} but contains {str(c.get('detected_format')).upper()} data.",
                    "medium", evidence=c["name"])
    return out
