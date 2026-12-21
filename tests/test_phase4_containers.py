"""Phase 4: DOCX, ZIP and EML analysis (including nested analysis and archive safety limits)."""
import io
import zipfile
from email.message import EmailMessage

from conftest import upload, wait_for_scan

from app.analyzers import docx_analyzer, eml_analyzer, zip_analyzer
from app.analyzers.worker import analyze_in_process
from app.detection.hybrid import evaluate


def ids(out):
    return {i.id for i in out.indicators}


def _zip(path, members: dict, compression=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", compression) as zf:
        for n, d in members.items():
            zf.writestr(n, d)
    return path


# ------------------------------------------------------------------ DOCX
def test_docx_clean(demo_dir):
    out = docx_analyzer.analyze(demo_dir / "clean_letter.docx")
    assert out.complete and not [i for i in out.indicators if i.severity != "info"]
    assert "exam timetable" in out.text


def test_docx_remote_template(demo_dir):
    out = docx_analyzer.analyze(demo_dir / "remote_template_demo.docx")
    assert "docx.external_template" in ids(out)
    assert any(".invalid/" in e["target"] for e in out.metadata["external_relationships"])


def test_docx_dde(demo_dir):
    assert "docx.dde" in ids(docx_analyzer.analyze(demo_dir / "dde_field_demo.docx"))


def test_docx_corrupted(tmp_path):
    p = tmp_path / "bad.docx"
    p.write_bytes(b"PK\x03\x04garbage")
    assert not docx_analyzer.analyze(p).complete


# ------------------------------------------------------------------ ZIP
def test_zip_demo_nested_and_traversal(demo_dir):
    res = evaluate(analyze_in_process(demo_dir / "archive_demo.zip", "zip"))
    inds = {i["id"] for i in res["indicators"]}
    assert {"zip.path_traversal", "zip.double_extension"} <= inds
    pdf_child = next(c for c in res["children"] if c["name"] == "invoice.pdf")
    assert pdf_child["risk"]["classification"] == "High Risk"
    # container inherits the riskiest analysed member
    assert res["risk"]["classification"] == "High Risk"
    assert res["risk"]["score"] >= pdf_child["risk"]["score"]


def test_zip_bomb_ratio_not_extracted(tmp_path):
    p = _zip(tmp_path / "bomb.zip", {"zeros.bin": b"\x00" * (30 * 1024 * 1024)})
    out = zip_analyzer.analyze(p)
    assert "zip.bomb_ratio" in ids(out)
    assert not out.complete and not out.children


def test_zip_member_limit(tmp_path, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "max_archive_members", 3)
    p = _zip(tmp_path / "many.zip", {f"f{i}.txt": "x" for i in range(6)})
    out = zip_analyzer.analyze(p)
    assert "zip.too_many_members" in ids(out) and len(out.children) == 3


def test_zip_encrypted_members(tmp_path):
    p = tmp_path / "enc.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("secret.txt", b"not really encrypted")
    # zipfile cannot write encrypted entries, so set the "encrypted" flag bit directly in the
    # local header (offset 6) and the central directory header (offset 8). Content is never read.
    data = bytearray(buf.getvalue())
    data[6] |= 0x1
    cd = data.find(b"PK\x01\x02")
    data[cd + 8] |= 0x1
    p.write_bytes(bytes(data))
    out = zip_analyzer.analyze(p)
    assert "zip.encrypted" in ids(out)
    assert not out.complete  # nothing could be inspected


def test_zip_nesting_depth_limit(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("deep.txt", "hello")
    level2 = io.BytesIO()
    with zipfile.ZipFile(level2, "w") as zf:
        zf.writestr("inner.zip", inner.getvalue())
    p = _zip(tmp_path / "outer.zip", {"level2.zip": level2.getvalue()})
    out = analyze_in_process(p, "zip")
    l2 = out["children"][0]["analysis"]          # depth 1
    l3 = l2["children"][0]["analysis"]           # depth 2
    assert "skipped" in l3["children"][0] and "depth" in l3["children"][0]["skipped"]


def test_zip_content_mismatch(tmp_path):
    p = _zip(tmp_path / "m.zip", {"report.txt": b"%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF"})
    assert "zip.content_mismatch" in ids(zip_analyzer.analyze(p))


# ------------------------------------------------------------------ EML
def test_eml_phishing_demo(demo_dir):
    out = eml_analyzer.analyze(demo_dir / "phishing_demo.eml")
    found = ids(out)
    assert {"eml.spf_fail", "eml.reply_to_mismatch", "eml.brand_spoof", "eml.attachment_double_ext",
            "eml.suspicious_url"} <= found
    assert out.metadata["language"]["code"] == "en"
    assert out.children and out.children[0]["name"] == "invoice.pdf.exe"


def test_eml_attachment_is_analysed_recursively(tmp_path, demo_dir):
    msg = EmailMessage()
    msg["From"] = "colleague@example.com"
    msg["To"] = "me@example.com"
    msg["Subject"] = "Invoice"
    msg.set_content("Please see the attached invoice.")
    msg.add_attachment((demo_dir / "launch_attachment_demo.pdf").read_bytes(), maintype="application",
                       subtype="pdf", filename="invoice.pdf")
    p = tmp_path / "m.eml"
    p.write_bytes(bytes(msg))
    res = evaluate(analyze_in_process(p, "eml"))
    child = res["children"][0]
    assert child["format"] == "pdf" and child["risk"]["classification"] == "High Risk"
    assert res["risk"]["classification"] == "High Risk"


def test_eml_html_deceptive_link(tmp_path):
    msg = EmailMessage()
    msg["From"] = "it@example.com"
    msg["To"] = "me@example.com"
    msg["Subject"] = "Password expiry"
    msg.set_content("text")
    msg.add_alternative('<p>Reset at <a href="http://evil.example.net/x">https://portal.example.com</a></p>'
                        '<form action="http://evil.example.net"><input type="password"></form>', subtype="html")
    p = tmp_path / "h.eml"
    p.write_bytes(bytes(msg))
    found = ids(eml_analyzer.analyze(p))
    assert {"eml.deceptive_link", "eml.html_form"} <= found


def test_upload_zip_and_eml_api(client, demo_dir):
    for name, fmt in (("archive_demo.zip", "zip"), ("phishing_demo.eml", "eml"), ("remote_template_demo.docx", "docx")):
        res = wait_for_scan(client, upload(client, demo_dir / name).json()["id"])
        assert res["status"] == "complete" and res["file_format"] == fmt
        assert res["classification"] in ("Suspicious", "High Risk")
