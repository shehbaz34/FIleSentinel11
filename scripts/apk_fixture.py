"""
Builder for INERT test APKs (no executable code).

Produces a ZIP containing:
  * a binary AndroidManifest.xml (Android "AXML" format) declaring a package,
    label, SDK version, permissions and a launcher activity;
  * a classes.dex that contains only string / type / method *references*
    (e.g. SmsManager.sendTextMessage) and NO classes or bytecode.

Such a file cannot be installed or run; it exists so FileGuard's APK analyzer
and context-aware permission checks can be tested without any real app or
malware sample.
"""
from __future__ import annotations

import hashlib
import io
import struct
import zipfile
import zlib

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ATTR_IDS = {"name": 0x01010003, "label": 0x01010001, "versionCode": 0x0101021B,
            "versionName": 0x0101021C, "minSdkVersion": 0x0101020C, "targetSdkVersion": 0x01010270}


# ----------------------------------------------------------------------------- AXML
class _AXML:
    def __init__(self) -> None:
        # attribute-name strings must come first so they line up with the resource map
        self.strings: list[str] = list(ATTR_IDS)
        self.chunks: list[bytes] = []

    def s(self, value: str) -> int:
        if value not in self.strings:
            self.strings.append(value)
        return self.strings.index(value)

    def start_ns(self) -> None:
        self.chunks.append(struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, self.s("android"), self.s(ANDROID_NS)))

    def end_ns(self) -> None:
        self.chunks.append(struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, self.s("android"), self.s(ANDROID_NS)))

    def start(self, tag: str, attrs: dict[str, str | int], android: set[str] | None = None) -> None:
        android = android if android is not None else set(attrs)
        body = b""
        for k, v in attrs.items():
            ns = self.s(ANDROID_NS) if k in android else 0xFFFFFFFF
            if isinstance(v, int):
                body += struct.pack("<IIIHBBI", ns, self.s(k), 0xFFFFFFFF, 8, 0, 0x10, v)
            else:
                idx = self.s(v)
                body += struct.pack("<IIIHBBI", ns, self.s(k), idx, 8, 0, 0x03, idx)
        head = struct.pack("<HHIIIIIHHHHHH", 0x0102, 16, 36 + len(body), 1, 0xFFFFFFFF, 0xFFFFFFFF,
                           self.s(tag), 20, 20, len(attrs), 0, 0, 0)
        self.chunks.append(head + body)

    def end(self, tag: str) -> None:
        self.chunks.append(struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, self.s(tag)))

    def build(self) -> bytes:
        data, offsets = b"", []
        for st in self.strings:
            raw = st.encode("utf-8")
            offsets.append(len(data))
            data += bytes([len(st), len(raw)]) + raw + b"\x00"
        data += b"\x00" * (-len(data) % 4)
        n = len(self.strings)
        sp_header = 28
        strings_start = sp_header + 4 * n
        pool = struct.pack("<HHIIIIII", 0x0001, sp_header, strings_start + len(data), n, 0, 0x100,
                           strings_start, 0) + b"".join(struct.pack("<I", o) for o in offsets) + data
        resmap = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(ATTR_IDS)) + b"".join(
            struct.pack("<I", v) for v in ATTR_IDS.values())
        body = pool + resmap + b"".join(self.chunks)
        return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def build_manifest(package: str, label: str, permissions: list[str], activity: str = ".MainActivity") -> bytes:
    x = _AXML()
    x.start_ns()
    x.start("manifest", {"versionCode": 1, "versionName": "1.0", "package": package}, android={"versionCode", "versionName"})
    x.start("uses-sdk", {"minSdkVersion": 24, "targetSdkVersion": 34})
    x.end("uses-sdk")
    for p in permissions:
        x.start("uses-permission", {"name": p})
        x.end("uses-permission")
    x.start("application", {"label": label})
    x.start("activity", {"name": activity})
    x.start("intent-filter", {})
    x.start("action", {"name": "android.intent.action.MAIN"})
    x.end("action")
    x.start("category", {"name": "android.intent.category.LAUNCHER"})
    x.end("category")
    x.end("intent-filter")
    x.end("activity")
    x.end("application")
    x.end("manifest")
    x.end_ns()
    return x.build()


# ----------------------------------------------------------------------------- DEX
def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def build_dex(api_refs: list[tuple[str, str]]) -> bytes:
    """api_refs: [("Landroid/telephony/SmsManager;", "sendTextMessage"), ...] — references only, no code."""
    types = sorted({c for c, _ in api_refs} | {"V"})
    names = sorted({m for _, m in api_refs})
    strings = sorted(set(types) | set(names) | {"V"})
    sidx = {s: i for i, s in enumerate(strings)}
    tidx = {t: i for i, t in enumerate(types)}
    methods = sorted(api_refs, key=lambda cm: (tidx[cm[0]], sidx[cm[1]]))

    off = 0x70
    string_ids_off = off; off += 4 * len(strings)
    type_ids_off = off; off += 4 * len(types)
    proto_ids_off = off; off += 12
    method_ids_off = off; off += 8 * len(methods)
    data_off = off

    string_data, string_offs = b"", []
    for s in strings:
        string_offs.append(data_off + len(string_data))
        string_data += _uleb(len(s)) + s.encode("utf-8") + b"\x00"
    pad = b"\x00" * (-(data_off + len(string_data)) % 4)
    map_off = data_off + len(string_data) + len(pad)
    entries = [(0x0000, 1, 0), (0x0001, len(strings), string_ids_off), (0x0002, len(types), type_ids_off),
               (0x0003, 1, proto_ids_off), (0x0005, len(methods), method_ids_off),
               (0x2002, len(strings), data_off), (0x1000, 1, map_off)]
    map_list = struct.pack("<I", len(entries)) + b"".join(struct.pack("<HHII", t, 0, n, o) for t, n, o in entries)
    file_size = map_off + len(map_list)

    body = b"".join(struct.pack("<I", o) for o in string_offs)
    body += b"".join(struct.pack("<I", sidx[t]) for t in types)
    body += struct.pack("<III", sidx["V"], tidx["V"], 0)                      # proto ()V
    body += b"".join(struct.pack("<HHI", tidx[c], 0, sidx[m]) for c, m in methods)
    body += string_data + pad + map_list

    header = bytearray(b"dex\n035\x00" + b"\x00" * (0x70 - 8))
    struct.pack_into("<20I", header, 0x20,
                     file_size, 0x70, 0x12345678, 0, 0, map_off,
                     len(strings), string_ids_off, len(types), type_ids_off, 1, proto_ids_off,
                     0, 0, len(methods), method_ids_off, 0, 0,
                     file_size - data_off, data_off)
    dex = bytearray(bytes(header[:0x70]) + body)
    dex[12:32] = hashlib.sha1(bytes(dex[32:])).digest()
    struct.pack_into("<I", dex, 8, zlib.adler32(bytes(dex[12:])) & 0xFFFFFFFF)
    return bytes(dex)


def build_apk(package: str, label: str, permissions: list[str], api_refs: list[tuple[str, str]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", build_manifest(package, label, permissions))
        zf.writestr("classes.dex", build_dex(api_refs))
        zf.writestr("META-INF/README.txt", "FileGuard AI inert test package - contains no executable code.\n")
    return buf.getvalue()
