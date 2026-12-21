"""
Static Windows PE (EXE/DLL) analysis with pefile. The file is never run.
"""
from __future__ import annotations

import time
from pathlib import Path

from ..ml.features.exe_features import API_GROUPS, _api_base, features_from_pe
from .base import AnalysisOutput

PACKER_SECTIONS = {"upx0": "UPX", "upx1": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".petite": "Petite",
                   ".nsp0": "NsPack", ".nsp1": "NsPack", "mpress1": "MPRESS", ".themida": "Themida",
                   ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".enigma1": "Enigma"}
GROUP_TEXT = {
    "injection": ("medium", "Process injection APIs", "Can write code into other running programs, a technique used to hide malware inside legitimate processes."),
    "keylogging": ("medium", "Keyboard monitoring APIs", "Can observe keystrokes, which is how keyloggers steal passwords."),
    "anti_debug": ("low", "Anti-debugging APIs", "Checks whether it is being analysed. Common in protected software and malware."),
    "network": ("low", "Network / download APIs", "Can connect to the internet or download files."),
    "persistence": ("low", "Persistence APIs", "Can create services or registry entries to run automatically."),
    "privilege": ("low", "Privilege manipulation APIs", "Can change its security privileges."),
    "crypto": ("info", "Cryptography APIs", "Uses Windows cryptography. Normal for many programs; also used by ransomware."),
    "execution": ("info", "Process execution APIs", "Can start other programs."),
}
GROUP_THRESHOLD = {"injection": 3, "keylogging": 2, "anti_debug": 2, "network": 2, "persistence": 2,
                   "privilege": 2, "crypto": 2, "execution": 1}


def analyze(path: Path) -> AnalysisOutput:
    import pefile

    out = AnalysisOutput(format="exe")
    data = path.read_bytes()
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as exc:
        out.errors.append(f"Not a valid PE file: {exc}")
        out.complete = False
        out.add("exe.malformed", "Malformed executable",
                "The file has an MZ header but its PE structure is invalid. It cannot run normally; this may "
                "be corruption or a deliberate attempt to confuse analysis tools.", "medium")
        return out

    try:
        out.features = features_from_pe(pe, data)
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"Feature extraction failed: {exc.__class__.__name__}")
        out.complete = False

    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    imports: dict[str, list[str]] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = (entry.dll or b"").decode("latin-1")
        imports[dll] = [(i.name or b"").decode("latin-1") or f"ord{i.ordinal}" for i in entry.imports]
    all_funcs = [f for fs in imports.values() for f in fs]
    bases = {_api_base(f) for f in all_funcs}

    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        ch = s.Characteristics
        sections.append({"name": name, "virtual_size": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData,
                         "entropy": round(s.get_entropy(), 3),
                         "flags": "".join(f for f, bit in (("R", 0x40000000), ("W", 0x80000000), ("X", 0x20000000))
                                          if ch & bit)})

    is_dotnet = len(oh.DATA_DIRECTORY) > 14 and oh.DATA_DIRECTORY[14].VirtualAddress != 0
    signed = bool(out.features.get("general_has_signature"))
    out.metadata = {
        "machine": pefile.MACHINE_TYPE.get(fh.Machine, hex(fh.Machine)),
        "type": "DLL" if fh.Characteristics & 0x2000 else "Executable",
        "subsystem": pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, str(oh.Subsystem)),
        "compile_time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(fh.TimeDateStamp)) if fh.TimeDateStamp else None,
        "entry_point": hex(oh.AddressOfEntryPoint), "image_base": hex(oh.ImageBase),
        "sections": sections, "imported_dlls": sorted(imports)[:60], "import_count": len(all_funcs),
        "signed": signed, "dotnet": is_dotnet, "imphash": pe.get_imphash() or None,
        "suspicious_imports": {g: sorted(bases & apis) for g, apis in API_GROUPS.items() if bases & apis},
    }

    # --- Indicators -----------------------------------------------------------
    packers = sorted({PACKER_SECTIONS[s["name"].lower()] for s in sections if s["name"].lower() in PACKER_SECTIONS})
    high_ent = [s["name"] for s in sections if s["entropy"] > 7.2 and s["raw_size"] > 1024]
    if packers:
        out.add("exe.packer", f"Packed with {', '.join(packers)}",
                "Packing compresses or encrypts the program so its real code is hidden until it runs. "
                "Some legitimate software is packed, but it is very common in malware.", "medium",
                evidence=", ".join(packers))
    elif high_ent:
        out.add("exe.high_entropy", "Encrypted or compressed sections",
                f"Section(s) {', '.join(high_ent[:4])} have very high entropy (> 7.2), suggesting packed or "
                "encrypted code.", "medium", evidence=", ".join(high_ent[:4]))
    wx = [s["name"] for s in sections if "W" in s["flags"] and "X" in s["flags"]]
    if wx:
        out.add("exe.wx_section", "Writable and executable section",
                "A section is both writable and executable, which allows self-modifying code (used by unpackers "
                "and shellcode).", "medium", evidence=", ".join(wx))
    if out.features.get("entry_not_in_code_section") == 1.0 and sections:
        out.add("exe.entry_anomaly", "Unusual entry point",
                "The program starts outside a normal code section, a sign of packing or tampering.", "medium")
    if len(all_funcs) < 5 and not is_dotnet:
        out.add("exe.few_imports", "Very few imported functions",
                f"Only {len(all_funcs)} imported function(s). Packed malware often hides its real imports.", "low")
    for group, (sev, title, desc) in GROUP_TEXT.items():
        hits = sorted(bases & API_GROUPS[group])
        if len(hits) >= GROUP_THRESHOLD[group]:
            out.add(f"exe.imports.{group}", title, desc, sev, count=len(hits), evidence=", ".join(hits[:8]))
    if not signed:
        out.add("exe.unsigned", "No embedded digital signature",
                "The file has no embedded Authenticode signature, so its publisher cannot be verified from the "
                "file alone. Windows system files are usually catalog-signed instead, and many small legitimate "
                "tools are unsigned.", "low")
    if fh.TimeDateStamp and fh.TimeDateStamp > time.time() + 86400:
        out.add("exe.future_timestamp", "Compile timestamp is not a real date",
                "The timestamp lies in the future. Reproducible builds (including Windows system files) store a "
                "hash here; malware sometimes forges it. Informational only.", "info")
    if hasattr(pe, "DIRECTORY_ENTRY_TLS") and getattr(pe.DIRECTORY_ENTRY_TLS.struct, "AddressOfCallBacks", 0):
        out.add("exe.tls_callbacks", "TLS callbacks",
                "Code can run before the main entry point via TLS callbacks, a known anti-analysis trick.", "low")
    overlay = pe.get_overlay_data_start_offset()
    if overlay and len(data) - overlay > max(1024 * 1024, len(data) * 0.5):
        out.add("exe.overlay", "Large appended data (overlay)",
                f"{len(data) - overlay:,} bytes are appended after the PE image. Installers do this legitimately; "
                "droppers use it to carry hidden payloads.", "low")
    if pe.get_warnings():
        out.metadata["pefile_warnings"] = pe.get_warnings()[:10]
        out.add("exe.parser_warnings", "Structural anomalies",
                f"pefile reported {len(pe.get_warnings())} structural warning(s).", "low",
                evidence=pe.get_warnings()[0][:200])
    if is_dotnet:
        out.add("exe.dotnet", ".NET assembly", "Managed .NET program; import-based heuristics are less informative.",
                "info")
    pe.close()
    return out
