import io
import struct
import zipfile

from app.core.file_type import detect_file_type
from app.core.storage import safe_display_name


def _write(tmp_path, name, data: bytes):
    p = tmp_path / "f.bin"
    p.write_bytes(data)
    return detect_file_type(p, name)


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n, d in members.items():
            zf.writestr(n, d)
    return buf.getvalue()


def _pe() -> bytes:
    head = bytearray(b"MZ" + b"\x00" * 0x3E)
    struct.pack_into("<I", head, 0x3C, 0x40)
    return bytes(head) + b"PE\x00\x00" + b"\x00" * 200


def test_pdf(tmp_path):
    r = _write(tmp_path, "a.pdf", b"%PDF-1.7\n%...")
    assert r.detected == "pdf" and not r.extension_mismatch


def test_pdf_with_wrong_extension(tmp_path):
    r = _write(tmp_path, "holiday.jpg", b"%PDF-1.4\n")
    assert r.detected == "pdf" and r.extension_mismatch


def test_exe(tmp_path):
    assert _write(tmp_path, "setup.exe", _pe()).detected == "exe"


def test_exe_disguised_as_txt(tmp_path):
    r = _write(tmp_path, "readme.txt", _pe())
    assert r.detected == "exe" and r.extension_mismatch


def test_zip_docx_apk(tmp_path):
    assert _write(tmp_path, "a.zip", _zip({"x.txt": b"hi"})).detected == "zip"
    assert _write(tmp_path, "a.docx", _zip({"[Content_Types].xml": b"<x/>", "word/document.xml": b"<x/>"})).detected == "docx"
    assert _write(tmp_path, "a.apk", _zip({"AndroidManifest.xml": b"\x03\x00", "classes.dex": b"dex\n035"})).detected == "apk"


def test_text_and_email(tmp_path):
    assert _write(tmp_path, "m.txt", "Hello, നമസ്കാരം, नमस्ते".encode()).detected == "txt"
    eml = b"From: a@b.com\r\nTo: c@d.com\r\nSubject: hi\r\nMessage-ID: <1@b>\r\n\r\nbody"
    assert _write(tmp_path, "m.eml", eml).detected == "eml"


def test_unknown_binary(tmp_path):
    assert _write(tmp_path, "x.bin", bytes(range(256)) * 10).detected == "unknown"


def test_corrupted_zip_still_identified(tmp_path):
    r = _write(tmp_path, "bad.zip", b"PK\x03\x04" + b"\x00" * 50)
    assert r.detected == "zip"


def test_safe_display_name_blocks_traversal():
    assert safe_display_name("../../etc/passwd") == "passwd"
    assert safe_display_name("..\\..\\windows\\system32\\evil.exe") == "evil.exe"
    assert "/" not in safe_display_name("a/b/c<>|.pdf")
    assert safe_display_name("") == "upload"
