from app.analyzers import pdf_analyzer
from app.analyzers.url_analysis import analyze_url, extract_urls
from app.detection import yara_engine
from app.ml.features.pdf_features import MODEL_FEATURES, parse_cic_value, pdfid_counts


def ids(out):
    return {i.id for i in out.indicators}


def test_clean_pdf(demo_dir):
    out = pdf_analyzer.analyze(demo_dir / "clean_report.pdf")
    assert out.complete
    assert not ids(out) & {"pdf.javascript", "pdf.launch", "pdf.auto_action"}
    assert out.features["pages"] == 2
    assert set(MODEL_FEATURES) <= set(out.features)


def test_javascript_pdf(demo_dir):
    out = pdf_analyzer.analyze(demo_dir / "javascript_openaction_demo.pdf")
    assert {"pdf.javascript", "pdf.auto_action", "pdf.suspicious_links"} <= ids(out)
    assert out.features["OpenAction"] >= 1
    assert any("app.alert" in s for s in out.metadata["javascript_snippets"])


def test_launch_and_attachment(demo_dir):
    out = pdf_analyzer.analyze(demo_dir / "launch_attachment_demo.pdf")
    assert {"pdf.launch", "pdf.embedded_file", "pdf.auto_action"} <= ids(out)


def test_obfuscated_names(demo_dir):
    out = pdf_analyzer.analyze(demo_dir / "obfuscated_keyword_demo.pdf")
    assert "pdf.obfuscated_names" in ids(out)
    assert out.features["Javascript"] >= 1  # counted after #xx decoding, like PDFiD


def test_corrupted_pdf_does_not_crash(demo_dir):
    out = pdf_analyzer.analyze(demo_dir / "corrupted.pdf")
    assert out.errors


def test_pdfid_counting():
    counts, obf = pdfid_counts(b"1 0 obj << /Type /Page /Pages 2 0 R /J#53 (x) >> endobj")
    assert counts["obj"] == 1 and counts["endobj"] == 1
    assert counts["pageno"] == 1           # /Pages is not /Page
    assert counts["JS"] == 1 and obf["JS"] == 1


def test_parse_cic_value():
    assert parse_cic_value("3") == 3
    assert parse_cic_value("1(1)") == 1
    assert parse_cic_value("Yes") == 1
    assert parse_cic_value("%PDF-1.7") == 1.7
    assert parse_cic_value("garbage") == -1


def test_yara_pdf_rules():
    data = b"%PDF-1.5\n/OpenAction 3 0 R\n<< /S /JavaScript /JS (eval(unescape('%u9090'))) >>"
    rules = {m["rule"] for m in yara_engine.scan_bytes(data, "pdf")}
    assert {"PDF_JavaScript_Obfuscation", "PDF_OpenAction_JavaScript"} <= rules


def test_yara_format_filter():
    data = b"%PDF-1.5\n/OpenAction <</S /JavaScript>>"
    assert not yara_engine.scan_bytes(data, "exe")


def test_url_heuristics():
    assert "http://192.168.1.1/login" in extract_urls("go to http://192.168.1.1/login now")
    assert analyze_url("http://192.168.1.1/login")["score"] >= 0.35
    assert analyze_url("https://sbi-kyc.xyz/verify")["score"] >= 0.35
    assert analyze_url("https://www.onlinesbi.sbi/")["score"] < 0.35
