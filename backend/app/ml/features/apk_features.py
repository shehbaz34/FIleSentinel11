"""
APK ML features — maps Androguard output onto the binary feature columns of a
Drebin-style dataset (e.g. "Drebin-215": permissions, API calls, intents,
commands as 0/1 columns).

Because such datasets name their columns in different styles
("SEND_SMS", "android.telephony.SmsManager", "TelephonyManager.getDeviceId",
"android.intent.action.BOOT_COMPLETED", "chmod"), each column name is matched
with these rules, in order:
  1. ALL_CAPS_WITH_UNDERSCORES   -> requested permission short name
  2. starts with "android.intent" -> intent action registered in the manifest
  3. Class.method (dotted)        -> DEX method reference whose class ends with Class
  4. dotted class name             -> referenced class/type
  5. anything else                 -> substring of a DEX string constant
The same function is used to validate training-time coverage (see train_apk.py).
"""
from __future__ import annotations

import re

_PERM = re.compile(r"^[A-Z][A-Z0-9_]+$")


def _norm_type(t: str) -> str:
    return t[1:-1].replace("/", ".") if t.startswith("L") and t.endswith(";") else t.replace("/", ".")


def build_index(atoms: dict) -> dict:
    perms = {p.rsplit(".", 1)[-1] for p in atoms.get("permissions", [])}
    actions = set(atoms.get("actions", []))
    methods = set()
    for ref in atoms.get("api_refs", []):
        cls, _, name = ref.partition("->")
        c = _norm_type(cls)
        methods.add(f"{c}.{name}")
        methods.add(f"{c.rsplit('.', 1)[-1]}.{name}")
    types = {_norm_type(t) for t in atoms.get("types", [])}
    types |= {t.rsplit(".", 1)[-1] for t in types}
    strings = "\n".join(atoms.get("strings", []))
    return {"perms": perms, "actions": actions, "methods": methods, "types": types, "strings": strings}


_JVM_PREFIX = re.compile(r"^L(?=[a-z]+\.)")  # "Ljava.net.URLDecoder" -> "java.net.URLDecoder"


def feature_value(name: str, idx: dict) -> float:
    n = name.strip()
    if _PERM.match(n):
        return 1.0 if n in idx["perms"] else 0.0
    if n.startswith("android.intent") or n.startswith("android.provider.Telephony"):
        return 1.0 if n in idx["actions"] else 0.0
    if n.startswith("intent.action."):  # abbreviated action name, e.g. "intent.action.RUN"
        return 1.0 if any(a.endswith(n) for a in idx["actions"]) or n in idx["strings"] else 0.0
    if "/" in n:  # file-system paths / command strings such as "/system/bin"
        return 1.0 if n in idx["strings"] else 0.0
    dotted = _JVM_PREFIX.sub("", _norm_type(n))
    if "." in dotted:
        if dotted.endswith(".init"):  # constructors are named <init> in DEX
            dotted = dotted[: -len("init")] + "<init>"
        # Full "pkg.Class", short "Class.method" or full "pkg.Class.method"
        short_method = ".".join(dotted.rsplit(".", 2)[-2:])
        hit = dotted in idx["types"] or dotted in idx["methods"] or short_method in idx["methods"]
        # Types used only as fields/parameters appear as descriptors in the DEX string pool.
        if not hit and dotted[:1].islower():
            hit = f"L{dotted.replace('.', '/')};" in idx["strings"]
        return 1.0 if hit else 0.0
    return 1.0 if n and n in idx["strings"] else 0.0


def compute(atoms: dict, feature_names: list[str]) -> dict[str, float]:
    idx = build_index(atoms)
    return {f: feature_value(f, idx) for f in feature_names}
