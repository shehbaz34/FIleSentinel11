"""
Windows PE features — SINGLE SOURCE OF TRUTH for EXE training and inference.

Training data: EMBER 2018 *raw* features (JSON lines produced by the EMBER
project with LIEF). Inference: the same quantities computed with pefile from
the uploaded file. We use a documented subset of EMBER's raw feature groups
whose definitions can be reproduced exactly or very closely:

  general   size, vsize, has_debug, exports, imports, has_relocations,
            has_resources, has_signature, has_tls, symbols
  header    selected COFF characteristics / optional-header fields
  section   count + entropy statistics + W+X sections
  imports   counts + suspicious API groups
  strings   EMBER's printable-string statistics (same regexes as EMBER)

Approximations (documented in docs/MACHINE_LEARNING.md): LIEF and pefile can
differ slightly for malformed files; vsize uses SizeOfImage.
"""
from __future__ import annotations

import math
import re
from collections import Counter

# Suspicious import groups (API names without A/W suffix)
API_GROUPS: dict[str, set[str]] = {
    "injection": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
                  "QueueUserAPC", "SetThreadContext", "ResumeThread", "OpenProcess", "NtWriteVirtualMemory",
                  "RtlCreateUserThread"},
    "keylogging": {"SetWindowsHookEx", "GetAsyncKeyState", "GetKeyboardState", "GetKeyState", "RegisterRawInputDevices"},
    "anti_debug": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                   "OutputDebugString", "ZwQueryInformationProcess"},
    "network": {"URLDownloadToFile", "InternetOpenUrl", "InternetReadFile", "HttpSendRequest", "WinHttpOpen",
                "WSAStartup", "connect", "send", "recv", "InternetOpen"},
    "persistence": {"RegSetValueEx", "RegCreateKeyEx", "CreateService", "StartService", "ChangeServiceConfig"},
    "privilege": {"AdjustTokenPrivileges", "LookupPrivilegeValue", "OpenProcessToken", "ImpersonateLoggedOnUser"},
    "crypto": {"CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptAcquireContext", "BCryptEncrypt"},
    "execution": {"ShellExecute", "ShellExecuteEx", "WinExec", "CreateProcess", "system"},
}

FEATURES: list[str] = (
    ["general_size", "general_vsize", "general_has_debug", "general_exports", "general_imports",
     "general_has_relocations", "general_has_resources", "general_has_signature", "general_has_tls",
     "general_symbols",
     "coff_is_dll", "coff_large_address_aware", "opt_subsystem_gui", "opt_subsystem_console",
     "dll_dynamic_base", "dll_nx_compat", "dll_guard_cf", "dll_high_entropy_va",
     "opt_major_linker_version", "opt_minor_linker_version", "opt_major_os_version", "opt_sizeof_code",
     "opt_sizeof_headers", "opt_sizeof_heap_commit",
     "section_count", "section_entropy_mean", "section_entropy_max", "section_entropy_min",
     "section_high_entropy", "section_wx", "section_zero_raw", "entry_not_in_code_section",
     "imports_dll_count", "imports_func_count"]
    + [f"imports_{g}" for g in API_GROUPS]
    + ["strings_numstrings", "strings_avlength", "strings_printables", "strings_entropy", "strings_paths",
       "strings_urls", "strings_registry", "strings_MZ"]
)

# EMBER StringExtractor regular expressions
_ALLSTRINGS = re.compile(rb"[\x20-\x7f]{5,}")
_PATHS = re.compile(rb"c:\\", re.IGNORECASE)
_URLS = re.compile(rb"https?://", re.IGNORECASE)
_REGISTRY = re.compile(rb"HKEY_")
_MZ = re.compile(rb"MZ")


def _api_base(name: str) -> str:
    return name[:-1] if name and name[-1] in "AW" and name[:-1] in _ALL_APIS else name


_ALL_APIS = set().union(*API_GROUPS.values())


def string_features(data: bytes) -> dict[str, float]:
    strings = _ALLSTRINGS.findall(data)
    n = len(strings)
    if n:
        lengths = [len(s) for s in strings]
        joined = b"".join(strings)
        counts = Counter(b - 0x20 for b in joined)
        total = sum(counts.values())
        entropy = -sum(c / total * math.log2(c / total) for c in counts.values()) if total else 0.0
        av = sum(lengths) / n
        printables = float(sum(lengths))
    else:
        entropy = av = printables = 0.0
    return {"strings_numstrings": float(n), "strings_avlength": av, "strings_printables": printables,
            "strings_entropy": entropy, "strings_paths": float(len(_PATHS.findall(data))),
            "strings_urls": float(len(_URLS.findall(data))), "strings_registry": float(len(_REGISTRY.findall(data))),
            "strings_MZ": float(len(_MZ.findall(data)))}


def _group_counts(func_names: list[str]) -> dict[str, float]:
    bases = {_api_base(f) for f in func_names if f}
    return {f"imports_{g}": float(len(bases & apis)) for g, apis in API_GROUPS.items()}


# ---------------------------------------------------------------- inference (pefile)
def features_from_pe(pe, data: bytes) -> dict[str, float]:
    import pefile

    f: dict[str, float] = {}
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY

    def has_dir(name: str) -> float:
        idx = pefile.DIRECTORY_ENTRY[name]
        return 1.0 if len(dd) > idx and dd[idx].VirtualAddress and dd[idx].Size else 0.0

    imports: list[str] = []
    dlls = 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dlls += 1
        imports += [(imp.name or b"").decode("latin-1") for imp in entry.imports]
    exports = len(getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or [])

    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    f.update({
        "general_size": float(len(data)), "general_vsize": float(oh.SizeOfImage),
        "general_has_debug": has_dir("IMAGE_DIRECTORY_ENTRY_DEBUG"), "general_exports": float(exports),
        "general_imports": float(len(imports)), "general_has_relocations": has_dir("IMAGE_DIRECTORY_ENTRY_BASERELOC"),
        "general_has_resources": has_dir("IMAGE_DIRECTORY_ENTRY_RESOURCE"),
        "general_has_signature": has_dir("IMAGE_DIRECTORY_ENTRY_SECURITY"),
        "general_has_tls": has_dir("IMAGE_DIRECTORY_ENTRY_TLS"), "general_symbols": float(fh.NumberOfSymbols),
        "coff_is_dll": float(bool(fh.Characteristics & 0x2000)),
        "coff_large_address_aware": float(bool(fh.Characteristics & 0x0020)),
        "opt_subsystem_gui": float(oh.Subsystem == 2), "opt_subsystem_console": float(oh.Subsystem == 3),
        "dll_dynamic_base": float(bool(oh.DllCharacteristics & 0x0040)),
        "dll_nx_compat": float(bool(oh.DllCharacteristics & 0x0100)),
        "dll_guard_cf": float(bool(oh.DllCharacteristics & 0x4000)),
        "dll_high_entropy_va": float(bool(oh.DllCharacteristics & 0x0020)),
        "opt_major_linker_version": float(oh.MajorLinkerVersion), "opt_minor_linker_version": float(oh.MinorLinkerVersion),
        "opt_major_os_version": float(oh.MajorOperatingSystemVersion), "opt_sizeof_code": float(oh.SizeOfCode),
        "opt_sizeof_headers": float(oh.SizeOfHeaders), "opt_sizeof_heap_commit": float(oh.SizeOfHeapCommit),
        "imports_dll_count": float(dlls), "imports_func_count": float(len(imports)),
    })
    ents, wx, zero = [], 0, 0
    entry_rva = oh.AddressOfEntryPoint
    entry_in_code = 0.0
    for s in pe.sections:
        ents.append(s.get_entropy())
        ch = s.Characteristics
        if ch & 0x80000000 and ch & 0x20000000:
            wx += 1
        if s.SizeOfRawData == 0:
            zero += 1
        if s.contains_rva(entry_rva) and (ch & 0x00000020 or ch & 0x20000000):
            entry_in_code = 1.0
    f.update({"section_count": float(len(pe.sections)),
              "section_entropy_mean": sum(ents) / len(ents) if ents else 0.0,
              "section_entropy_max": max(ents) if ents else 0.0, "section_entropy_min": min(ents) if ents else 0.0,
              "section_high_entropy": float(sum(1 for e in ents if e > 7.0)), "section_wx": float(wx),
              "section_zero_raw": float(zero), "entry_not_in_code_section": 1.0 - entry_in_code})
    f.update(_group_counts(imports))
    f.update(string_features(data))
    return f


# ---------------------------------------------------------------- training (EMBER raw JSON)
def features_from_ember(raw: dict) -> dict[str, float]:
    g = raw.get("general", {})
    coff = raw.get("header", {}).get("coff", {})
    opt = raw.get("header", {}).get("optional", {})
    chars = set(coff.get("characteristics", []))
    dllc = set(opt.get("dll_characteristics", []))
    secs = raw.get("section", {}).get("sections", [])
    entry = raw.get("section", {}).get("entry", "")
    imports = raw.get("imports", {})
    funcs = [fn for lst in imports.values() for fn in lst]
    st = raw.get("strings", {})
    ents = [s.get("entropy", 0.0) for s in secs]
    entry_sec = next((s for s in secs if s.get("name") == entry), None)
    entry_code = bool(entry_sec and ({"CNT_CODE", "MEM_EXECUTE"} & set(entry_sec.get("props", []))))
    f = {
        "general_size": g.get("size", 0), "general_vsize": g.get("vsize", 0), "general_has_debug": g.get("has_debug", 0),
        "general_exports": g.get("exports", 0), "general_imports": g.get("imports", 0),
        "general_has_relocations": g.get("has_relocations", 0), "general_has_resources": g.get("has_resources", 0),
        "general_has_signature": g.get("has_signature", 0), "general_has_tls": g.get("has_tls", 0),
        "general_symbols": g.get("symbols", 0),
        "coff_is_dll": "DLL" in chars, "coff_large_address_aware": "LARGE_ADDRESS_AWARE" in chars,
        "opt_subsystem_gui": opt.get("subsystem") == "WINDOWS_GUI", "opt_subsystem_console": opt.get("subsystem") == "WINDOWS_CUI",
        "dll_dynamic_base": "DYNAMIC_BASE" in dllc, "dll_nx_compat": "NX_COMPAT" in dllc,
        "dll_guard_cf": "GUARD_CF" in dllc, "dll_high_entropy_va": "HIGH_ENTROPY_VA" in dllc,
        "opt_major_linker_version": opt.get("major_linker_version", 0), "opt_minor_linker_version": opt.get("minor_linker_version", 0),
        "opt_major_os_version": opt.get("major_operating_system_version", 0), "opt_sizeof_code": opt.get("sizeof_code", 0),
        "opt_sizeof_headers": opt.get("sizeof_headers", 0), "opt_sizeof_heap_commit": opt.get("sizeof_heap_commit", 0),
        "section_count": len(secs), "section_entropy_mean": sum(ents) / len(ents) if ents else 0.0,
        "section_entropy_max": max(ents) if ents else 0.0, "section_entropy_min": min(ents) if ents else 0.0,
        "section_high_entropy": sum(1 for e in ents if e > 7.0),
        "section_wx": sum(1 for s in secs if {"MEM_WRITE", "MEM_EXECUTE"} <= set(s.get("props", []))),
        "section_zero_raw": sum(1 for s in secs if s.get("size", 0) == 0),
        "entry_not_in_code_section": 0.0 if entry_code else 1.0,
        "imports_dll_count": len(imports), "imports_func_count": len(funcs),
        "strings_numstrings": st.get("numstrings", 0), "strings_avlength": st.get("avlength", 0),
        "strings_printables": st.get("printables", 0), "strings_entropy": st.get("entropy", 0),
        "strings_paths": st.get("paths", 0), "strings_urls": st.get("urls", 0), "strings_registry": st.get("registry", 0),
        "strings_MZ": st.get("MZ", 0),
    }
    f.update(_group_counts(funcs))
    return {k: float(v) for k, v in f.items()}
