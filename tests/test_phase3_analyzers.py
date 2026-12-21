"""Phase 3: TXT / APK / EXE analyzers, context-aware permissions, text-model language gating."""
import shutil
import struct
from pathlib import Path

import pandas as pd
import pytest

from conftest import upload, wait_for_scan

from app.analyzers import apk_analyzer, exe_analyzer, text_analyzer
from app.analyzers.scam_lexicon import match_categories, sensitive_requests
from app.contextual.apk_context import analyze_permissions, classify_permission, detect_category
from app.detection.risk_scoring import compute_risk
from app.ml.features.apk_features import compute as apk_compute
from app.ml.features.exe_features import FEATURES, features_from_ember
from app.ml.features.text_features import detect_language, normalize_one

NOTEPAD = Path("C:/Windows/System32/notepad.exe")


# ------------------------------------------------------------------ text
@pytest.mark.parametrize("text,code", [
    ("Your account will be blocked today", "en"),
    ("നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ട് ബ്ലോക്ക് ചെയ്യും", "ml"),
    ("आपने लॉटरी जीती है", "hi"),
    ("Ningalude account block aakum, udane OTP share cheyyuka", "manglish"),
    ("Meeting moved to 3pm, see you in the hall", "en"),
])
def test_language_detection(text, code):
    assert detect_language(text)["code"] == code


def test_normalization_placeholders():
    t = normalize_one("Pay Rs. 5,000 now at http://x.y/z or call +91 98765 43210")
    assert "moneytoken" in t and "urltoken" in t and "phonetoken" in t


def test_lexicon_word_boundaries():
    assert not sensitive_requests("Free shipping on your opinion survey", "en")  # 'pin' inside words
    assert "pin" in sensitive_requests("Share your PIN to continue", "en")
    cats = {c["category"] for c in match_categories("Congratulations! You have won a lottery prize", "en")}
    assert "lottery" in cats


def test_text_analyzer_demo_files(demo_dir):
    scam = text_analyzer.analyze(demo_dir / "scam_english.txt")
    ids = {i.id for i in scam.indicators}
    assert {"text.suspicious_url", "text.sensitive_request"} <= ids
    legit = text_analyzer.analyze(demo_dir / "legit_english.txt")
    assert not [i for i in legit.indicators if i.severity in ("medium", "high", "critical")]
    ml = text_analyzer.analyze(demo_dir / "scam_malayalam.txt")
    assert ml.metadata["language"]["code"] == "ml"
    assert any(i.id.startswith("text.category.") for i in ml.indicators)


def test_text_api_without_model(client):
    r = client.post("/api/text/analyze", json={"text": "URGENT: verify your SBI KYC at http://sbi-kyc.xyz/login and share OTP"})
    assert r.status_code == 200
    d = r.json()
    assert d["source"] == "text" and d["classification"] in ("Suspicious", "High Risk")
    assert d["result"]["ml"]["available"] is False


def test_text_api_validation(client):
    assert client.post("/api/text/analyze", json={"text": ""}).status_code == 422
    assert client.post("/api/text/analyze", json={"text": "   "}).status_code == 400
    assert client.post("/api/text/analyze", json={"text": "a" * 30000}).status_code == 413


def test_text_model_language_gating(tmp_root, monkeypatch):
    """A model trained on English must not predict on Malayalam (synthetic test-only data)."""
    import json

    from machine_learning.common import trainer
    from machine_learning.text import train_text

    from app.detection.hybrid import run_ml
    from app.ml import registry

    monkeypatch.setattr(trainer, "MODELS_DIR", tmp_root / "models")
    spam = [f"win a free prize now claim reward {i} call now" for i in range(60)]
    ham = [f"see you at the meeting tomorrow number {i} thanks" for i in range(60)]
    X = pd.DataFrame({"text": spam + ham, "language": "en"})
    y = pd.Series([1] * 60 + [0] * 60)
    trainer.train_and_select("text", X, y, {"LR": train_text.candidates()["Logistic Regression"]},
                             {"name": "synthetic"}, kind="text", to_input=lambda d: d["text"].tolist())
    meta_p = tmp_root / "models" / "text" / "metadata.json"
    meta = json.loads(meta_p.read_text())
    meta["languages"] = ["en"]
    meta_p.write_text(json.dumps(meta))
    registry.reload_all()
    try:
        en = run_ml("txt", {"text": "claim your free prize now", "metadata": {"language": {"code": "en"}}})
        assert en["predicted"] and en["explanation"]["contributions"]
        ml = run_ml("txt", {"text": "സമ്മാനം", "metadata": {"language": {"code": "ml"}}})
        assert ml["available"] and not ml["predicted"] and "Malayalam" in ml["reason"]
    finally:
        shutil.rmtree(tmp_root / "models" / "text")
        registry.reload_all()


# ------------------------------------------------------------------ APK
def test_apk_calculator_context(demo_dir):
    out = apk_analyzer.analyze(demo_dir / "calculator_with_sms.apk")
    assert out.complete, out.errors
    ctx = out.metadata["context"]
    assert ctx["category"] == "calculator"
    cls = {p["short_name"]: p["classification"] for p in ctx["permissions"]}
    assert cls["SEND_SMS"] == "Contextually suspicious" and cls["INTERNET"] == "Expected"
    assert ctx["privacy_score"] > 70
    ids = {i.id for i in out.indicators}
    assert "apk.api.send_sms" in ids and "apk.sms_fraud_pattern" in ids


def test_apk_navigation_expected(demo_dir):
    ctx = apk_analyzer.analyze(demo_dir / "navigation_app.apk").metadata["context"]
    assert ctx["category"] == "navigation" and ctx["privacy_score"] == 0
    assert all(p["classification"] == "Expected" for p in ctx["permissions"])


def test_permission_rules():
    assert classify_permission("android.permission.CAMERA", "camera")[0] == "Expected"
    assert classify_permission("android.permission.READ_CONTACTS", "flashlight")[0] == "Contextually suspicious"
    assert classify_permission("android.permission.READ_CALENDAR", "game")[0] == "Potentially unnecessary"
    assert classify_permission("android.permission.READ_SMS", "banking")[0] == "Sensitive"
    assert classify_permission("com.vendor.permission.C2D", "game")[0] == "Unknown"
    assert classify_permission("android.permission.READ_CONTACTS", None)[0] == "Sensitive"
    assert detect_category("com.x.supercalc", "Super Calculator")[0] == "calculator"


def test_privacy_does_not_change_malware_score():
    privacy = [{"id": "apk.context.read_sms", "severity": "medium", "source": "privacy"}] * 5
    assert compute_risk(privacy, [], None, True).score == 0


def test_apk_category_override_api(client, demo_dir):
    res = wait_for_scan(client, upload(client, demo_dir / "flashlight_with_contacts.apk").json()["id"])
    assert res["file_format"] == "apk" and res["status"] == "complete"
    assert "ml_atoms" not in res["result"]["metadata"]  # raw atoms are not stored
    before = res["result"]["metadata"]["context"]["privacy_score"]
    r = client.post(f"/api/apk/{res['id']}/context", json={"category": "navigation"})
    assert r.status_code == 200
    ctx = r.json()["result"]["metadata"]["context"]
    assert ctx["category_source"] == "selected by user" and ctx["privacy_score"] < before
    assert r.json()["risk_score"] == res["risk_score"]  # malware score unchanged
    assert client.post(f"/api/apk/{res['id']}/context", json={"category": "nope"}).status_code == 422


def test_apk_feature_mapping():
    atoms = {"permissions": ["android.permission.SEND_SMS"], "actions": ["android.intent.action.BOOT_COMPLETED"],
             "api_refs": ["Landroid/telephony/SmsManager;->sendTextMessage", "Landroid/location/LocationManager;->getLastKnownLocation"],
             "types": ["Landroid/telephony/SmsManager;", "Landroid/location/LocationManager;"], "strings": ["chmod 777"]}
    f = apk_compute(atoms, ["SEND_SMS", "READ_SMS", "android.intent.action.BOOT_COMPLETED", "android.telephony.SmsManager",
                            "SmsManager.sendTextMessage", "LocationManager.getLastKnownLocation", "chmod", "Runtime.exec"])
    assert f == {"SEND_SMS": 1, "READ_SMS": 0, "android.intent.action.BOOT_COMPLETED": 1,
                 "android.telephony.SmsManager": 1, "SmsManager.sendTextMessage": 1,
                 "LocationManager.getLastKnownLocation": 1, "chmod": 1, "Runtime.exec": 0}


def test_corrupted_apk_is_inconclusive(client, tmp_path):
    import zipfile

    p = tmp_path / "broken.apk"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00garbage")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 20)
    res = wait_for_scan(client, upload(client, p).json()["id"])
    assert res["file_format"] == "apk" and res["classification"] == "Inconclusive"


# ------------------------------------------------------------------ EXE
@pytest.mark.skipif(not NOTEPAD.exists(), reason="Windows notepad.exe not available")
def test_exe_system_binary():
    out = exe_analyzer.analyze(NOTEPAD)
    assert out.complete
    assert set(FEATURES) <= set(out.features)
    assert out.metadata["type"] == "Executable" and out.metadata["sections"]


def test_exe_malformed(tmp_path):
    head = bytearray(b"MZ" + b"\x00" * 62)
    struct.pack_into("<I", head, 0x3C, 0x40)
    p = tmp_path / "bad.exe"
    p.write_bytes(bytes(head) + b"PE\x00\x00" + b"\xff" * 30)
    out = exe_analyzer.analyze(p)
    assert not out.complete and any(i.id == "exe.malformed" for i in out.indicators)


def test_ember_mapping_produces_same_feature_set():
    raw = {"general": {"size": 1000, "imports": 3}, "header": {"coff": {"characteristics": ["DLL"]},
           "optional": {"subsystem": "WINDOWS_GUI", "dll_characteristics": ["NX_COMPAT"]}},
           "section": {"entry": ".text", "sections": [{"name": ".text", "size": 10, "entropy": 7.5,
                                                       "props": ["CNT_CODE", "MEM_EXECUTE", "MEM_WRITE"]}]},
           "imports": {"kernel32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]},
           "strings": {"numstrings": 4}}
    f = features_from_ember(raw)
    assert set(f) == set(FEATURES)
    assert f["coff_is_dll"] == 1 and f["section_wx"] == 1 and f["imports_injection"] == 3
    assert f["entry_not_in_code_section"] == 0


def test_drebin_column_name_styles():
    """Every Drebin-215 column style must be computable from live Androguard output."""
    from app.ml.features.apk_features import build_index, feature_value

    idx = build_index({
        "permissions": ["android.permission.SEND_SMS"],
        "actions": ["android.intent.action.RUN", "android.intent.action.BOOT_COMPLETED"],
        "api_refs": ["Lorg/apache/http/client/methods/HttpGet;-><init>", "Ljava/net/URLDecoder;->decode",
                     "Ljava/lang/Class;->getCanonicalName", "Landroid/telephony/TelephonyManager;->getDeviceId"],
        "types": ["Lorg/apache/http/client/methods/HttpGet;", "Ljava/net/URLDecoder;", "Ljava/lang/Class;"],
        "strings": ["Landroid/os/IBinder;", "transact", "/system/bin/sh"],
    })
    present = ["SEND_SMS", "android.intent.action.BOOT_COMPLETED", "intent.action.RUN", "HttpGet.init",
               "Ljava.net.URLDecoder", "android.os.IBinder", "IBinder", "Ljava.lang.Class.getCanonicalName",
               "TelephonyManager.getDeviceId", "transact", "/system/bin"]
    absent = ["READ_SMS", "HttpPost.init", "Ljavax.crypto.Cipher", "chmod", "/system/app",
              "android.intent.action.SCREEN_ON", "Runtime.exec"]
    assert all(feature_value(n, idx) == 1.0 for n in present), [n for n in present if feature_value(n, idx) != 1.0]
    assert all(feature_value(n, idx) == 0.0 for n in absent), [n for n in absent if feature_value(n, idx) != 0.0]
