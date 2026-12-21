from conftest import upload, wait_for_scan


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["yara"]["available"]
    assert all(not m["available"] for m in body["models"])  # no models in the test model folder


def test_clean_pdf_scan(client, demo_dir):
    r = upload(client, demo_dir / "clean_report.pdf")
    assert r.status_code == 202
    res = wait_for_scan(client, r.json()["id"])
    assert res["status"] == "complete"
    assert res["file_format"] == "pdf" and len(res["sha256"]) == 64
    assert res["classification"] == "Low Risk"
    assert res["result"]["ml"]["available"] is False       # never faked
    assert res["result"]["recommendations"]
    assert res["sanitizable"] is True


def test_javascript_pdf_is_flagged(client, demo_dir):
    res = wait_for_scan(client, upload(client, demo_dir / "javascript_openaction_demo.pdf").json()["id"])
    assert res["classification"] in ("Suspicious", "High Risk")
    assert res["risk_score"] > 30
    assert any(i["id"] == "pdf.javascript" for i in res["result"]["indicators"])


def test_launch_pdf_is_high_risk(client, demo_dir):
    res = wait_for_scan(client, upload(client, demo_dir / "launch_attachment_demo.pdf").json()["id"])
    assert res["classification"] == "High Risk"


def test_extension_mismatch(client, demo_dir):
    res = wait_for_scan(client, upload(client, demo_dir / "disguised_pdf_as.txt").json()["id"])
    assert res["file_format"] == "pdf"
    assert any(i["id"] == "file.extension_mismatch" for i in res["result"]["indicators"])


def test_corrupted_pdf_completes(client, demo_dir):
    res = wait_for_scan(client, upload(client, demo_dir / "corrupted.pdf").json()["id"])
    assert res["status"] == "complete"
    assert res["result"]["errors"]
    assert res["classification"] == "Inconclusive"


def test_unsupported_file(client, tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(bytes(range(256)) * 4)
    assert upload(client, p).status_code == 415


def test_empty_file(client, tmp_path):
    p = tmp_path / "e.pdf"
    p.write_bytes(b"")
    assert upload(client, p).status_code == 400


def test_oversized_file(client, tmp_path, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "max_upload_mb", 1)
    p = tmp_path / "big.txt"
    p.write_bytes(b"a" * (1024 * 1024 + 10))
    assert upload(client, p).status_code == 413


def test_temp_upload_removed_for_non_pdf(client, tmp_path):
    from app.config import get_settings

    p = tmp_path / "note.txt"
    p.write_text("hello world")
    before = set(get_settings().temp_dir.iterdir())
    wait_for_scan(client, upload(client, p).json()["id"])
    assert set(get_settings().temp_dir.iterdir()) <= before


def test_history_filters_and_delete(client, demo_dir):
    sid = wait_for_scan(client, upload(client, demo_dir / "clean_report.pdf", "findme.pdf").json()["id"])["id"]
    items = client.get("/api/scans", params={"q": "findme"}).json()["items"]
    assert any(i["id"] == sid for i in items)
    assert client.get("/api/scans", params={"file_format": "pdf", "classification": "Low Risk"}).status_code == 200
    assert client.get("/api/scans", params={"file_format": "evil"}).status_code == 422
    assert client.delete(f"/api/scans/{sid}").status_code == 204
    assert client.get(f"/api/scans/{sid}").status_code == 404


def test_dashboard(client):
    d = client.get("/api/dashboard").json()
    assert d["total"] >= 1
    assert d["total"] == d["low_risk"] + d["suspicious"] + d["high_risk"] + d["inconclusive"] + \
        sum(x["count"] for x in d["threat_distribution"] if x["classification"] not in
            ("Low Risk", "Suspicious", "High Risk", "Inconclusive"))


def test_unknown_scan_404(client):
    assert client.get("/api/scans/doesnotexist").status_code == 404


def test_delete_all_requires_confirm(client):
    assert client.delete("/api/scans").status_code == 400


def test_report_download(client, demo_dir):
    sid = wait_for_scan(client, upload(client, demo_dir / "javascript_openaction_demo.pdf").json()["id"])["id"]
    r = client.get(f"/api/reports/{sid}")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF")
    # The report must contain the actual scan values.
    from pypdf import PdfReader
    import io

    text = "".join(p.extract_text() for p in PdfReader(io.BytesIO(r.content)).pages)
    assert "Embedded JavaScript" in text and "SHA-256" in text


def test_report_unknown_scan(client):
    assert client.get("/api/reports/nope").status_code == 404


def test_rejects_foreign_host_header(client):
    """DNS-rebinding protection: only localhost host names are served."""
    assert client.get("/api/health", headers={"Host": "attacker.example"}).status_code == 400
    assert client.get("/api/health", headers={"Host": "127.0.0.1:8000"}).status_code == 200
