"""
Test configuration: every test session uses an isolated temporary database,
upload folder and model folder so real data is never touched.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_TMP = Path(tempfile.mkdtemp(prefix="fileguard_test_"))

os.environ["FILEGUARD_DATABASE_URL"] = f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["FILEGUARD_TEMP_DIR"] = str(_TMP / "uploads")
os.environ["FILEGUARD_SANITIZED_DIR"] = str(_TMP / "sanitized")
os.environ["FILEGUARD_MODELS_DIR"] = str(_TMP / "models")
os.environ["FILEGUARD_ISOLATED_WORKERS"] = "false"   # isolation itself is tested separately
os.environ["FILEGUARD_RATE_LIMIT_PER_MINUTE"] = "1000"

sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))


@pytest.fixture(scope="session")
def demo_dir() -> Path:
    import make_demo_files

    out = _TMP / "demo"
    out.mkdir(exist_ok=True)
    make_demo_files.OUT = out
    make_demo_files.main()
    return out


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture()
def tmp_root() -> Path:
    return _TMP


def wait_for_scan(client, scan_id: str, timeout: float = 60) -> dict:
    t0 = time.time()
    while time.time() - t0 < timeout:
        p = client.get(f"/api/scans/{scan_id}/progress").json()
        if p["status"] in ("complete", "failed"):
            return client.get(f"/api/scans/{scan_id}").json()
        time.sleep(0.1)
    raise TimeoutError(scan_id)


def upload(client, path: Path, name: str | None = None) -> dict:
    with open(path, "rb") as fh:
        r = client.post("/api/scans", files={"file": (name or path.name, fh, "application/octet-stream")})
    return r
