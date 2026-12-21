"""
Generate HARMLESS demonstration / test files in demo_files/.

These files contain the *structures* that FileGuard AI detects (JavaScript,
automatic actions, launch actions, embedded attachments, phishing text) but no
working malicious payload:
  * JavaScript only calls app.alert() with a demo message.
  * The /Launch action points at a program name that does not exist.
  * The embedded attachment is a short text file.

No live malware is ever downloaded or created.

Usage:  .venv\\Scripts\\python scripts\\make_demo_files.py
"""
from __future__ import annotations

import io
import sys
import zipfile
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "demo_files"


def _base_pdf(title: str, lines: list[str]) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setTitle(title)
    y = 800
    c.setFont("Helvetica-Bold", 16)
    c.drawString(60, y, title)
    c.setFont("Helvetica", 11)
    for line in lines:
        y -= 22
        c.drawString(60, y, line)
    c.showPage()
    c.drawString(60, 800, "Page 2 - additional readable content for sanitization preservation tests.")
    c.showPage()
    c.save()
    return buf.getvalue()


def make_pdfs() -> list[Path]:
    import pikepdf

    created = []
    clean = OUT / "clean_report.pdf"
    clean.write_bytes(_base_pdf("Quarterly Report (clean demo)",
                                ["This is a harmless demonstration document.",
                                 "It contains only text, no scripts or actions.",
                                 "Reference: https://www.example.com/annual-report"]))
    created.append(clean)

    # --- JavaScript + OpenAction (harmless alert) ---------------------------
    pdf = pikepdf.open(io.BytesIO(_base_pdf("Invoice (JavaScript demo)",
                                            ["FileGuard demo: this PDF runs a harmless alert on open.",
                                             "Please verify your account at http://192.168.10.5/secure-login"])))
    js = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Action, S=pikepdf.Name.JavaScript,
        JS=pikepdf.String("app.alert('FileGuard AI demo: harmless JavaScript');")))
    pdf.Root.OpenAction = js
    pdf.Root.Names = pikepdf.Dictionary(JavaScript=pikepdf.Dictionary(
        Names=pikepdf.Array([pikepdf.String("demo"), js])))
    annot = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot, Subtype=pikepdf.Name.Link, Rect=[60, 740, 400, 760],
        A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String("http://192.168.10.5/secure-login"))))
    pdf.pages[0].Annots = pdf.make_indirect(pikepdf.Array([annot]))
    p = OUT / "javascript_openaction_demo.pdf"
    pdf.save(p)
    created.append(p)

    # --- Launch action + embedded attachment ------------------------------
    pdf = pikepdf.open(io.BytesIO(_base_pdf("Shipping Notice (launch demo)",
                                            ["FileGuard demo: launch action and attachment.",
                                             "The launch target below does not exist."])))
    launch = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Action, S=pikepdf.Name.Launch,
        F=pikepdf.String("fileguard_demo_nonexistent_program.exe")))
    pdf.pages[0].AA = pikepdf.Dictionary(O=launch)
    pdf.attachments["readme_demo.txt"] = pikepdf.AttachedFileSpec(
        pdf, b"FileGuard AI harmless embedded attachment demo.\n", mime_type="text/plain")
    p = OUT / "launch_attachment_demo.pdf"
    pdf.save(p)
    created.append(p)

    # --- Obfuscated keyword (hex-escaped /JavaScript name) ---------------
    raw = _base_pdf("Obfuscation demo", ["Contains a hex-escaped /J#61vaScript keyword."])
    pdf = pikepdf.open(io.BytesIO(raw))
    pdf.Root.OpenAction = pdf.make_indirect(pikepdf.Dictionary(
        S=pikepdf.Name.JavaScript, JS=pikepdf.String("app.alert('demo');")))
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False, object_stream_mode=pikepdf.ObjectStreamMode.disable)
    data = buf.getvalue().replace(b"/S /JavaScript", b"/S /J#61vaScript", 1)
    p = OUT / "obfuscated_keyword_demo.pdf"
    p.write_bytes(data)
    created.append(p)

    # --- Misnamed file: a PDF disguised as .txt -------------------------
    p = OUT / "disguised_pdf_as.txt"
    p.write_bytes(clean.read_bytes())
    created.append(p)

    # --- Corrupted PDF -------------------------------------------------
    p = OUT / "corrupted.pdf"
    p.write_bytes(b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R\n" + b"\x00garbage" * 50)
    created.append(p)
    return created


def make_texts() -> list[Path]:
    created = []
    samples = {
        "scam_english.txt": (
            "Dear Customer, your SBI account will be BLOCKED today. Update your KYC immediately at "
            "http://sbi-kyc-update.xyz/login and enter your OTP to avoid suspension."),
        "legit_english.txt": "Hi Anu, the team meeting moved to 3 pm tomorrow. See you in the seminar hall.",
        "scam_malayalam.txt": (
            "പ്രിയ ഉപഭോക്താവേ, നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ട് ഇന്ന് ബ്ലോക്ക് ചെയ്യും. ഉടൻ KYC അപ്ഡേറ്റ് ചെയ്യാൻ "
            "http://bit.ly/kyc-update സന്ദർശിച്ച് OTP നൽകുക."),
        "scam_hindi.txt": (
            "बधाई हो! आपने 25 लाख रुपये की लॉटरी जीती है। इनाम पाने के लिए 5000 रुपये प्रोसेसिंग शुल्क "
            "जमा करें और अपना बैंक विवरण भेजें।"),
        "scam_manglish.txt": (
            "Ningalude account block aakum. Udane ee link il click cheythu OTP share cheyyuka: "
            "http://tinyurl.com/acct-verify"),
    }
    for name, text in samples.items():
        p = OUT / name
        p.write_text(text, encoding="utf-8")
        created.append(p)
    return created


def make_email() -> list[Path]:
    msg = EmailMessage()
    msg["From"] = "\"Security Team\" <security@paypa1-support.xyz>"
    msg["To"] = "student@example.com"
    msg["Reply-To"] = "collect@freemail-demo.top"
    msg["Subject"] = "URGENT: Your account has been suspended"
    msg["Message-ID"] = "<demo-0001@paypa1-support.xyz>"
    msg["Received"] = "from unknown (HELO demo) by mx.example.com"
    msg["Authentication-Results"] = "mx.example.com; spf=fail smtp.mailfrom=paypa1-support.xyz; dkim=none"
    msg.set_content("We detected unusual activity. Verify your password within 24 hours at "
                    "http://paypal-account-verify.xyz/login or your account will be closed.")
    msg.add_attachment(b"FileGuard demo attachment - not a real invoice.\n", maintype="application",
                       subtype="octet-stream", filename="invoice.pdf.exe")
    p = OUT / "phishing_demo.eml"
    p.write_bytes(bytes(msg))
    return [p]


def make_zip() -> list[Path]:
    p = OUT / "archive_demo.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("notes.txt", "Harmless notes inside an archive.")
        zf.writestr("photo.jpg.exe", b"MZ" + b"\x00" * 62)  # inert: not a valid program
        zf.write(OUT / "javascript_openaction_demo.pdf", "docs/invoice.pdf")
        zf.writestr("../../escape_attempt.txt", "path traversal demo entry")
    return [p]


def make_apks() -> list[Path]:
    """Inert APKs (no executable code) for the context-aware permission feature."""
    from apk_fixture import build_apk

    specs = {
        "calculator_with_sms.apk": ("com.demo.simplecalculator", "Simple Calculator",
                                    ["android.permission.SEND_SMS", "android.permission.RECEIVE_SMS",
                                     "android.permission.READ_CONTACTS", "android.permission.INTERNET"],
                                    [("Landroid/telephony/SmsManager;", "sendTextMessage"),
                                     ("Landroid/telephony/TelephonyManager;", "getDeviceId")]),
        "flashlight_with_contacts.apk": ("com.demo.brighttorch", "Bright Flashlight",
                                         ["android.permission.CAMERA", "android.permission.READ_CONTACTS",
                                          "android.permission.ACCESS_FINE_LOCATION", "android.permission.INTERNET"],
                                         [("Landroid/hardware/camera2/CameraManager;", "setTorchMode")]),
        "navigation_app.apk": ("com.demo.citymaps.navigation", "City Maps Navigation",
                               ["android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
                                "android.permission.INTERNET"],
                               [("Landroid/location/LocationManager;", "requestLocationUpdates")]),
        "camera_app.apk": ("com.demo.snapcamera", "Snap Camera",
                           ["android.permission.CAMERA", "android.permission.READ_MEDIA_IMAGES",
                            "android.permission.INTERNET"],
                           [("Landroid/hardware/camera2/CameraManager;", "openCamera")]),
    }
    created = []
    for name, (pkg, label, perms, apis) in specs.items():
        p = OUT / name
        p.write_bytes(build_apk(pkg, label, perms, apis))
        created.append(p)
    return created


def _docx(path: Path, body_xml: str, doc_rels: str = "", settings_rels: str = "") -> Path:
    ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
          '<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/></Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
    wrap = lambda inner: ('<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                          '<Relationship Id="rIdS" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>'
                          + inner + '</Relationships>')
    doc = ('<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
           'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>' + body_xml + '</w:body></w:document>')
    settings = ('<?xml version="1.0" encoding="UTF-8"?><w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                + ('<w:attachedTemplate r:id="rIdT"/>' if settings_rels else '') + '</w:settings>')
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", ct)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc)
        zf.writestr("word/_rels/document.xml.rels", wrap(doc_rels))
        zf.writestr("word/settings.xml", settings)
        if settings_rels:
            zf.writestr("word/_rels/settings.xml.rels",
                        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                        + settings_rels + '</Relationships>')
    return path


def make_docx() -> list[Path]:
    """Harmless DOCX files. Remote targets use the reserved .invalid TLD (cannot resolve)."""
    para = lambda t: f'<w:p><w:r><w:t>{t}</w:t></w:r></w:p>'
    clean = _docx(OUT / "clean_letter.docx", para("Dear student, the exam timetable is attached to the notice board.")
                  + para("Regards, Exam Cell"))
    template = _docx(OUT / "remote_template_demo.docx",
                     para("FileGuard demo: this document references a remote template on a non-existent host.")
                     + para("Please verify your account at http://paypal-secure-login.xyz/verify"),
                     doc_rels='<Relationship Id="rIdH" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
                              'Target="http://paypal-secure-login.xyz/verify" TargetMode="External"/>',
                     settings_rels='<Relationship Id="rIdT" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
                                   'Target="http://templates.fileguard-demo.invalid/report.dotm" TargetMode="External"/>')
    dde = _docx(OUT / "dde_field_demo.docx",
                para("FileGuard demo: DDE field that refers to a harmless command name.")
                + '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> DDEAUTO fileguard_demo "not_a_real_program" </w:instrText></w:r>'
                  '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
    return [clean, template, dde]


def main() -> int:
    OUT.mkdir(exist_ok=True)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    files = make_pdfs() + make_texts() + make_email() + make_zip() + make_apks() + make_docx()
    for f in files:
        print(f"created {f.name}  ({f.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
