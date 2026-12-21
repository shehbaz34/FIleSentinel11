"""
Isolated analysis worker.

Parsing untrusted files is the riskiest step (parser bugs, decompression
bombs, pathological inputs). It therefore runs in a separate, short-lived
process that:

  * has outbound network access disabled (socket functions are replaced),
  * is killed if it exceeds the analysis timeout,
  * returns only JSON-serialisable data through a pipe,
  * runs at below-normal priority so the UI stays responsive.

The main API process never parses the uploaded bytes itself.
"""
from __future__ import annotations

import importlib
import multiprocessing as mp
import os
import socket
import time
import traceback
from pathlib import Path
from typing import Any

ANALYZER_MODULES = {
    "pdf": "app.analyzers.pdf_analyzer",
    "apk": "app.analyzers.apk_analyzer",
    "exe": "app.analyzers.exe_analyzer",
    "txt": "app.analyzers.text_analyzer",
    "docx": "app.analyzers.docx_analyzer",
    "zip": "app.analyzers.zip_analyzer",
    "eml": "app.analyzers.eml_analyzer",
}


def _disable_network() -> None:
    def _blocked(*_a, **_k):
        raise OSError("Network access is disabled inside the FileGuard analysis worker")

    socket.socket.connect = _blocked          # type: ignore[assignment]
    socket.socket.connect_ex = _blocked       # type: ignore[assignment]
    socket.create_connection = _blocked       # type: ignore[assignment]
    socket.getaddrinfo = _blocked             # type: ignore[assignment]
    socket.gethostbyname = _blocked           # type: ignore[assignment]


def _lower_priority() -> None:
    try:
        if os.name == "nt":
            import ctypes

            BELOW_NORMAL = 0x00004000
            ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), BELOW_NORMAL)
        else:
            os.nice(5)
    except Exception:  # noqa: BLE001
        pass


def analyze_in_process(path: Path, fmt: str, depth: int = 0, options: dict | None = None) -> dict[str, Any]:
    """Run the analyzer for `fmt` plus YARA, in the *current* process."""
    from ..detection import yara_engine

    modname = ANALYZER_MODULES.get(fmt)
    if modname is None:
        raise ValueError(f"Unsupported format: {fmt}")
    try:
        module = importlib.import_module(modname)
    except ModuleNotFoundError:
        return {
            "format": fmt, "indicators": [], "features": {}, "metadata": {}, "children": [],
            "errors": [f"The {fmt.upper()} analyzer is not implemented yet"],
            "complete": False, "text": None, "yara_matches": [],
        }

    t0 = time.perf_counter()
    kwargs: dict[str, Any] = {}
    if getattr(module, "SUPPORTS_DEPTH", False):
        kwargs["depth"] = depth
    if getattr(module, "SUPPORTS_OPTIONS", False):
        kwargs["options"] = options or {}
    out = module.analyze(Path(path), **kwargs)
    result = out.to_dict()

    try:
        result["yara_matches"] = yara_engine.scan_file(Path(path), fmt)
    except Exception as exc:  # noqa: BLE001
        result["yara_matches"] = []
        result["errors"].append(f"YARA scan failed: {exc.__class__.__name__}")
    result["parse_ms"] = int((time.perf_counter() - t0) * 1000)
    return result


def _child_main(conn, path: str, fmt: str, options: dict | None) -> None:
    _disable_network()
    _lower_priority()
    try:
        conn.send(("ok", analyze_in_process(Path(path), fmt, 0, options)))
    except Exception as exc:  # noqa: BLE001
        conn.send(("error", f"{exc.__class__.__name__}: {exc}", traceback.format_exc(limit=3)))
    finally:
        conn.close()


class AnalysisTimeout(Exception):
    pass


# Tasks other than analysis that must also parse untrusted files in isolation.
ALLOWED_TASKS = {("app.sanitization.pdf_sanitizer", "sanitize_pdf")}


def _task_main(conn, modname: str, fn: str, kwargs: dict) -> None:
    _disable_network()
    _lower_priority()
    try:
        func = getattr(importlib.import_module(modname), fn)
        conn.send(("ok", func(**kwargs)))
    except Exception as exc:  # noqa: BLE001
        conn.send(("error", f"{exc.__class__.__name__}: {exc}", traceback.format_exc(limit=3)))
    finally:
        conn.close()


def run_task(modname: str, fn: str, kwargs: dict, timeout: int, isolated: bool = True):
    """Run an allow-listed function in an isolated process (same guarantees as analysis)."""
    if (modname, fn) not in ALLOWED_TASKS:
        raise ValueError("Task not allowed")
    if not isolated:
        return getattr(importlib.import_module(modname), fn)(**kwargs)
    ctx = mp.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_task_main, args=(child, modname, fn, kwargs), daemon=True)
    proc.start()
    child.close()
    try:
        if not parent.poll(timeout):
            raise AnalysisTimeout(f"Task exceeded {timeout} seconds and was stopped")
        try:
            msg = parent.recv()
        except EOFError as exc:
            raise AnalysisFailed("Worker crashed while processing the file") from exc
    finally:
        if proc.is_alive():
            proc.kill()
        proc.join(5)
        parent.close()
    if msg[0] == "ok":
        return msg[1]
    raise AnalysisFailed(msg[1])


class AnalysisFailed(Exception):
    pass


def run_analysis(path: Path, fmt: str, timeout: int, isolated: bool = True,
                 options: dict | None = None) -> dict[str, Any]:
    """Analyse a file, isolated in a subprocess by default."""
    if not isolated:
        return analyze_in_process(path, fmt, 0, options)

    ctx = mp.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_child_main, args=(child, str(path), fmt, options), daemon=True)
    proc.start()
    child.close()
    try:
        if not parent.poll(timeout):
            raise AnalysisTimeout(f"Analysis exceeded {timeout} seconds and was stopped")
        try:
            msg = parent.recv()
        except EOFError as exc:
            raise AnalysisFailed("Analysis worker crashed while parsing the file") from exc
    finally:
        if proc.is_alive():
            proc.kill()
        proc.join(5)
        parent.close()

    if msg[0] == "ok":
        return msg[1]
    raise AnalysisFailed(msg[1])
