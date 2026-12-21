"""YARA signature scanning (rules in detection/yara_rules/*.yar)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

RULES_DIR = Path(__file__).parent / "yara_rules"


@lru_cache(maxsize=1)
def _compiled():
    import yara

    files = {p.stem: str(p) for p in sorted(RULES_DIR.glob("*.yar"))}
    return yara.compile(filepaths=files)


def rule_count() -> int:
    return sum(1 for _ in _compiled())


def scan_bytes(data: bytes, file_format: str, timeout: int = 20) -> list[dict]:
    """Scan raw bytes. Rules whose 'format' meta does not apply are ignored."""
    matches = _compiled().match(data=data, timeout=timeout)
    results = []
    for m in matches:
        fmt = str(m.meta.get("format", "any"))
        if fmt != "any" and file_format not in fmt.split(","):
            continue
        results.append({
            "rule": m.rule,
            "namespace": m.namespace,
            "description": m.meta.get("description", ""),
            "severity": m.meta.get("severity", "medium"),
            "strings": sorted({s.identifier for s in m.strings})[:10],
        })
    return results


def scan_file(path: Path, file_format: str) -> list[dict]:
    return scan_bytes(path.read_bytes(), file_format)
