"""
Static Android APK analysis with Androguard.

Extracts manifest metadata, permissions, components, intent actions,
signing status and DEX API references (method references only — code is
never executed or emulated). Produces malware indicators plus the separate
context-aware permission analysis.
"""
from __future__ import annotations

import zipfile
from pathlib import Path

from ..contextual.apk_context import analyze_permissions, short_name
from ..contextual.permission_kb import PERMISSIONS
from .base import AnalysisOutput

SUPPORTS_OPTIONS = True

# (class descriptor suffix, method or None, indicator id, title, severity, description)
API_RULES = [
    ("Landroid/telephony/SmsManager;", "sendTextMessage", "apk.api.send_sms", "Sends SMS from code", "medium",
     "Code references SmsManager.sendTextMessage, which sends text messages without opening the SMS app."),
    ("Ljava/lang/Runtime;", "exec", "apk.api.exec", "Executes shell commands", "medium",
     "Code references Runtime.exec, which runs system commands. Malware uses it for rooting or hiding."),
    ("Ldalvik/system/DexClassLoader;", None, "apk.api.dynamic_code", "Loads code dynamically", "medium",
     "DexClassLoader loads extra code at run time, a common way to hide malicious payloads from scanners."),
    ("Ldalvik/system/InMemoryDexClassLoader;", None, "apk.api.dynamic_code", "Loads code dynamically", "medium",
     "Code is loaded from memory at run time, hiding it from static analysis."),
    ("Landroid/telephony/TelephonyManager;", "getDeviceId", "apk.api.device_id", "Reads device identifiers", "low",
     "Reads the IMEI/device ID, used for tracking."),
    ("Landroid/telephony/TelephonyManager;", "getSubscriberId", "apk.api.device_id", "Reads device identifiers", "low",
     "Reads the SIM subscriber ID (IMSI)."),
    ("Landroid/telephony/TelephonyManager;", "getLine1Number", "apk.api.device_id", "Reads device identifiers", "low",
     "Reads the phone number of the device."),
    ("Landroid/app/admin/DevicePolicyManager;", "lockNow", "apk.api.lock", "Can lock the device", "medium",
     "Calls DevicePolicyManager.lockNow, used by ransomware to lock the screen."),
    ("Landroid/content/pm/PackageManager;", "setComponentEnabledSetting", "apk.api.hide_icon",
     "Can hide its own icon", "low", "Changing component state is commonly used to hide the launcher icon after install."),
    ("Ljava/lang/reflect/Method;", "invoke", "apk.api.reflection", "Uses reflection", "info",
     "Reflection is common in normal apps but can hide which APIs are really called."),
]

DANGEROUS_SPECIAL = {
    "BIND_ACCESSIBILITY_SERVICE": ("apk.accessibility", "Accessibility service", "high",
                                   "Can read the screen and perform taps on the user's behalf. Banking trojans use this to steal credentials."),
    "BIND_DEVICE_ADMIN": ("apk.device_admin", "Device administrator", "high",
                          "Device-admin apps can lock or wipe the phone and are hard to uninstall."),
    "SYSTEM_ALERT_WINDOW": ("apk.overlay", "Draws over other apps", "medium",
                            "Overlay windows can display fake login screens on top of real apps."),
    "REQUEST_INSTALL_PACKAGES": ("apk.install_packages", "Can install other apps", "medium",
                                 "The app can download and install further apps (dropper behaviour)."),
    "BIND_NOTIFICATION_LISTENER_SERVICE": ("apk.notification_listener", "Reads all notifications", "medium",
                                           "Can read OTP codes and messages from every app's notifications."),
}


def _quiet_androguard() -> None:
    try:
        from loguru import logger

        logger.remove()
    except Exception:  # noqa: BLE001
        pass


def analyze(path: Path, options: dict | None = None) -> AnalysisOutput:
    _quiet_androguard()
    from androguard.core.apk import APK
    from androguard.core.dex import DEX

    options = options or {}
    out = AnalysisOutput(format="apk")
    try:
        apk = APK(str(path))
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"Androguard could not parse the APK: {exc.__class__.__name__}")
        out.complete = False
        return out
    if not apk.is_valid_APK():
        out.errors.append("AndroidManifest.xml could not be decoded")
        out.complete = False
        return out

    def safe(fn, default=None):
        try:
            return fn()
        except Exception:  # noqa: BLE001
            return default

    package = safe(apk.get_package, "") or ""
    label = safe(apk.get_app_name, "") or ""
    permissions = sorted(set(safe(apk.get_permissions, []) or []))
    activities = safe(apk.get_activities, []) or []
    services = safe(apk.get_services, []) or []
    receivers = safe(apk.get_receivers, []) or []
    providers = safe(apk.get_providers, []) or []
    actions: set[str] = set()
    for kind, comps in (("receiver", receivers), ("service", services), ("activity", activities)):
        for comp in comps:
            filt = safe(lambda: apk.get_intent_filters(kind, comp), {}) or {}
            actions.update(filt.get("action", []))
    signed = bool(safe(apk.is_signed, False))
    files = safe(apk.get_files, []) or []
    min_sdk = safe(apk.get_min_sdk_version)
    target_sdk = safe(apk.get_target_sdk_version)

    # --- DEX references (strings, types, method refs). No code is interpreted. ---
    api_refs: set[tuple[str, str]] = set()
    types: set[str] = set()
    strings: list[str] = []
    dex_errors = 0
    for raw in safe(lambda: list(apk.get_all_dex()), []) or []:
        try:
            d = DEX(raw)
            for m in d.get_methods_id_item().gets():
                api_refs.add((m.get_class_name(), m.get_name()))
            types.update(c for c, _ in api_refs)
            strings.extend(s for s in d.get_strings()[:50000] if len(s) <= 300)
        except Exception:  # noqa: BLE001
            dex_errors += 1
    if dex_errors:
        out.errors.append(f"{dex_errors} DEX file(s) could not be parsed; code-level analysis is incomplete")
        out.complete = False
    if not any(f.endswith(".dex") for f in files):
        out.errors.append("No DEX bytecode found in the package")

    # --- Indicators -------------------------------------------------------------
    shorts = {short_name(p) for p in permissions}
    seen = set()
    for cls, meth, iid, title, sev, desc in API_RULES:
        hit = any(c == cls and (meth is None or n == meth) for c, n in api_refs)
        if hit and iid not in seen:
            seen.add(iid)
            out.add(iid, title, desc, sev, evidence=f"{cls[1:-1].replace('/', '.')}{'.' + meth if meth else ''}")
    if "apk.api.send_sms" in seen and ({"RECEIVE_SMS", "READ_SMS"} & shorts):
        out.add("apk.sms_fraud_pattern", "SMS send + read combination",
                "The app can both send SMS from code and read incoming SMS: the pattern used by premium-SMS "
                "fraud and OTP-stealing malware.", "high")
    for perm, (iid, title, sev, desc) in DANGEROUS_SPECIAL.items():
        if perm in shorts:
            out.add(iid, title, desc, sev, evidence=f"android.permission.{perm}")
    if "android.intent.action.BOOT_COMPLETED" in actions:
        out.add("apk.boot", "Starts at boot", "Registers to start automatically when the phone is switched on.",
                "low", evidence="android.intent.action.BOOT_COMPLETED")
    if "android.provider.Telephony.SMS_RECEIVED" in actions:
        out.add("apk.sms_receiver", "Intercepts incoming SMS",
                "Registers a receiver for incoming SMS, which allows reading OTP codes as they arrive.", "medium")
    if not signed:
        out.add("apk.unsigned", "APK is not signed",
                "Android refuses to install unsigned packages; an unsigned APK is unusual outside development "
                "and may have been tampered with.", "medium")
    if isinstance(target_sdk, (int, str)) and str(target_sdk).isdigit() and int(target_sdk) < 23:
        out.add("apk.old_target_sdk", "Targets an old Android version",
                f"targetSdkVersion {target_sdk} (< 23) receives all dangerous permissions at install time "
                "without runtime prompts.", "medium")
    dangerous = [p for p in shorts if p in PERMISSIONS and PERMISSIONS[p][1] in ("dangerous", "special", "signature")]
    if len(dangerous) >= 10:
        out.add("apk.many_dangerous", "Requests many sensitive permissions",
                f"{len(dangerous)} sensitive permissions requested.", "medium", count=len(dangerous))
    nested = [f for f in files if f.lower().endswith((".apk", ".dex", ".jar")) and f != "classes.dex"
              and not f.startswith("classes")]
    if nested:
        out.add("apk.embedded_code", "Embedded code packages",
                "Additional APK/DEX/JAR files are bundled inside the app and may be loaded later.", "medium",
                count=len(nested), evidence=", ".join(nested[:5]))
    native = [f for f in files if f.startswith("lib/") and f.endswith(".so")]

    # --- Context-aware permission analysis (kept separate from malware risk) -------
    context = analyze_permissions(permissions, package, label, options.get("category"))
    for row in context["permissions"]:
        if row["classification"] == "Contextually suspicious":
            out.add(f"apk.context.{row['short_name'].lower()}", f"Unexpected permission: {row['short_name']}",
                    row["explanation"], "medium" if row["risk_weight"] >= 0.6 else "low", source="privacy",
                    evidence=row["permission"])

    out.metadata = {
        "app_name": label, "package": package, "version_name": safe(apk.get_androidversion_name),
        "version_code": safe(apk.get_androidversion_code), "min_sdk": min_sdk, "target_sdk": target_sdk,
        "main_activity": safe(apk.get_main_activity), "signed": signed,
        "permissions": permissions, "activities": len(activities), "services": len(services),
        "receivers": len(receivers), "providers": len(providers), "intent_actions": sorted(actions)[:100],
        "native_libraries": native[:30], "file_count": len(files),
        "api_references": sorted(f"{c[1:-1].replace('/', '.')}.{n}" for c, n in api_refs
                                 if c.startswith(("Landroid/", "Ljava/", "Ldalvik/", "Ljavax/")))[:300],
        "context": context,
        # Raw atoms used to build ML features (removed before the result is stored).
        "ml_atoms": {"permissions": permissions, "actions": sorted(actions),
                     "api_refs": sorted(f"{c}->{n}" for c, n in api_refs), "types": sorted(types),
                     "strings": strings[:20000]},
    }
    return out
