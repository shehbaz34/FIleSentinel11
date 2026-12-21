"""Phase 6: Intelligent PDF Sanitization."""
import hashlib

from conftest import upload, wait_for_scan

from app.analyzers import pdf_analyzer
from app.sanitization.pdf_sanitizer import sanitize_pdf


def test_sanitizer_removes_active_content(demo_dir, tmp_path):
    src = demo_dir / "launch_attachment_demo.pdf"
    before_hash = hashlib.sha256(src.read_bytes()).hexdigest()
    dst = tmp_path / "out.pdf"
    rep = sanitize_pdf(str(src), str(dst))
    assert hashlib.sha256(src.read_bytes()).hexdigest() == before_hash  # original untouched
    assert any("Launch" in r for r in rep["removed"]) and any("Embedded file" in r for r in rep["removed"])
    assert rep["content_preserved"] and rep["pages_after"] == rep["pages_before"] == 2
    after = pdf_analyzer.analyze(dst)
    assert after.features["launch"] == 0 and after.features["EmbeddedFile"] == 0
    assert not {"pdf.launch", "pdf.embedded_file", "pdf.auto_action"} & {i.id for i in after.indicators}


def test_sanitizer_javascript_and_obfuscation(demo_dir, tmp_path):
    for name in ("javascript_openaction_demo.pdf", "obfuscated_keyword_demo.pdf"):
        dst = tmp_path / name
        sanitize_pdf(str(demo_dir / name), str(dst))
        f = pdf_analyzer.analyze(dst).features
        assert f["JS"] == 0 and f["Javascript"] == 0 and f["OpenAction"] == 0


def test_options_keep_links_by_default_and_remove_when_asked(demo_dir, tmp_path):
    src = str(demo_dir / "javascript_openaction_demo.pdf")
    keep = tmp_path / "keep.pdf"
    sanitize_pdf(src, str(keep))
    assert pdf_analyzer.analyze(keep).metadata["urls"]
    drop = tmp_path / "drop.pdf"
    rep = sanitize_pdf(src, str(drop), {"remove_external_links": True})
    assert "External link" in rep["removed"]
    # The clickable link action is gone; the URL may still appear as visible page text (content is preserved).
    assert b"/URI" not in drop.read_bytes() and b"/URI" in keep.read_bytes()


def test_clean_pdf_unchanged_content(demo_dir, tmp_path):
    rep = sanitize_pdf(str(demo_dir / "clean_report.pdf"), str(tmp_path / "c.pdf"))
    assert rep["removed"] == [] and rep["text_similarity"] == 1.0


def test_sanitize_api_flow(client, demo_dir):
    scan = wait_for_scan(client, upload(client, demo_dir / "javascript_openaction_demo.pdf").json()["id"])
    prev = client.get(f"/api/sanitize/{scan['id']}").json()
    assert prev["available"] and any(e["key"] == "remove_javascript" and e["count"] > 0 for e in prev["elements"])
    r = client.post(f"/api/sanitize/{scan['id']}", json={})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["sanitized_score"] < body["original_score"]
    assert "pdf.javascript" in body["details"]["indicators_removed"]
    dl = client.get(body["download_url"])
    assert dl.status_code == 200 and dl.content.startswith(b"%PDF")
    assert hashlib.sha256(dl.content).hexdigest() == body["sanitized_sha256"]
    detail = client.get(f"/api/scans/{scan['id']}").json()
    assert detail["sanitized"] and detail["sanitizations"][0]["download_url"]
    assert client.get("/api/dashboard").json()["sanitized_pdfs"] >= 1
    # report includes the sanitization section
    assert client.get(f"/api/reports/{scan['id']}").status_code == 200


def test_sanitize_rejects_non_pdf_and_expired(client, demo_dir, tmp_root):
    res = client.post("/api/text/analyze", json={"text": "hello"}).json()
    assert client.post(f"/api/sanitize/{res['id']}", json={}).status_code == 400
    scan = wait_for_scan(client, upload(client, demo_dir / "clean_report.pdf").json()["id"])
    from app.config import get_settings

    from app.database import SessionLocal
    from app.models import Scan

    with SessionLocal() as db:
        s = db.get(Scan, scan["id"])
        (get_settings().temp_dir / s.temp_file).unlink()
    assert client.post(f"/api/sanitize/{scan['id']}", json={}).status_code == 410
