"""
Intelligent PDF Sanitization (pikepdf / qpdf).

Creates a NEW sanitized copy — the original is never modified — by removing:
  * JavaScript (document-level name tree, /JS entries, JavaScript actions)
  * automatic actions (/OpenAction, /AA additional actions)
  * launch actions and other dangerous actions (/Launch, /ImportData, /GoToE, /RichMediaExecute)
  * embedded files (/EmbeddedFiles name tree, file-spec /EF streams, FileAttachment annotations)
  * RichMedia / 3D / Screen annotations and XFA forms
  * optionally external hyperlinks (/URI, /GoToR, /SubmitForm)

Unreferenced objects are dropped when qpdf writes the new file, so removed
payload objects do not survive. Page content (text, images, fonts) is kept.

Limitations (shown to the user): interactive forms that rely on scripts stop
working, digital signatures become invalid, and novel exploit techniques not
covered above may remain. Sanitization reduces risk; it cannot guarantee safety.
"""
from __future__ import annotations

from pathlib import Path

DEFAULT_OPTIONS = {
    "remove_javascript": True,
    "remove_auto_actions": True,
    "remove_launch_actions": True,
    "remove_embedded_files": True,
    "remove_rich_media": True,
    "remove_xfa": True,
    "remove_external_links": False,
}
DANGEROUS_ACTIONS = {"/JavaScript", "/Launch", "/ImportData", "/GoToE", "/RichMediaExecute", "/Rendition"}
EXTERNAL_LINK_ACTIONS = {"/URI", "/GoToR", "/SubmitForm"}
RISKY_ANNOTS = {"/FileAttachment", "/RichMedia", "/Screen", "/3D", "/Movie", "/Sound"}
PAYLOAD_KEYS = ("/JS", "/F", "/Win", "/Mac", "/Unix", "/Next", "/S")


def _text_signature(path: Path, max_pages: int = 50) -> tuple[int, str]:
    from pypdf import PdfReader

    try:
        reader = PdfReader(str(path), strict=False)
        text = "".join((p.extract_text() or "") for p in reader.pages[:max_pages])
        return len(reader.pages), " ".join(text.split())
    except Exception:  # noqa: BLE001
        return 0, ""


def sanitize_pdf(src: str, dst: str, options: dict | None = None) -> dict:
    """Sanitize `src` into `dst`. Runs inside the isolated worker. Returns a JSON-able report."""
    import difflib

    import pikepdf

    opts = {**DEFAULT_OPTIONS, **(options or {})}
    removed: dict[str, int] = {}
    handled: set[tuple[int, int]] = set()  # objects already reported, to avoid double counting

    def mark(o) -> None:
        if getattr(o, "is_indirect", False):
            handled.add(o.objgen)

    def mark_name_tree(node, depth: int = 0) -> None:
        if depth > 20 or not isinstance(node, pikepdf.Dictionary):
            return
        arr = node.get("/Names")
        if isinstance(arr, pikepdf.Array):
            for i in range(1, len(arr), 2):
                mark(arr[i])
        for kid in node.get("/Kids", []) or []:
            mark_name_tree(kid, depth + 1)

    def note(what: str, n: int = 1) -> None:
        removed[what] = removed.get(what, 0) + n

    def action_is_removable(action) -> str | None:
        if not isinstance(action, pikepdf.Dictionary):
            return None
        s = str(action.get("/S", ""))
        if s == "/JavaScript" and opts["remove_javascript"]:
            return "JavaScript action"
        if s == "/Launch" and opts["remove_launch_actions"]:
            return "Launch action"
        if s in DANGEROUS_ACTIONS - {"/JavaScript", "/Launch"} and opts["remove_launch_actions"]:
            return f"{s[1:]} action"
        if s in EXTERNAL_LINK_ACTIONS and opts["remove_external_links"]:
            return "External link"
        return None

    with pikepdf.open(src) as pdf:
        root = pdf.Root
        # --- Document-level -------------------------------------------------
        if "/OpenAction" in root and opts["remove_auto_actions"]:
            oa = root.OpenAction
            kind = action_is_removable(oa) if isinstance(oa, pikepdf.Dictionary) else None
            mark(oa)
            del root["/OpenAction"]
            note(f"Automatic open action{f' ({kind})' if kind else ''}")
        if "/AA" in root and opts["remove_auto_actions"]:
            del root["/AA"]
            note("Document additional actions (/AA)")
        names = root.get("/Names")
        if isinstance(names, pikepdf.Dictionary):
            if "/JavaScript" in names and opts["remove_javascript"]:
                mark_name_tree(names.JavaScript)
                del names["/JavaScript"]
                note("Document-level JavaScript")
            if "/EmbeddedFiles" in names and opts["remove_embedded_files"]:
                n = len(pdf.attachments)
                mark_name_tree(names.EmbeddedFiles)
                del names["/EmbeddedFiles"]
                note("Embedded file", max(n, 1))
        acro = root.get("/AcroForm")
        if isinstance(acro, pikepdf.Dictionary) and "/XFA" in acro and opts["remove_xfa"]:
            del acro["/XFA"]
            note("XFA form")

        # --- Pages and annotations -----------------------------------------------
        for page in pdf.pages:
            pobj = page.obj
            if "/AA" in pobj and opts["remove_auto_actions"]:
                del pobj["/AA"]
                note("Page automatic action (/AA)")
            annots = pobj.get("/Annots")
            if isinstance(annots, pikepdf.Array):
                keep = pikepdf.Array()
                for annot in annots:
                    sub = str(annot.get("/Subtype", "")) if isinstance(annot, pikepdf.Dictionary) else ""
                    if sub in RISKY_ANNOTS and (opts["remove_embedded_files"] if sub == "/FileAttachment"
                                                else opts["remove_rich_media"]):
                        note(f"{sub[1:]} annotation")
                        continue
                    keep.append(annot)
                if len(keep) != len(annots):
                    pobj.Annots = pdf.make_indirect(keep)

        # --- Every remaining object -------------------------------------------------
        for obj in list(pdf.objects):
            if not isinstance(obj, pikepdf.Dictionary):
                continue
            for key in ("/A", "/PA"):
                action = obj.get(key)
                kind = action_is_removable(action)
                if kind:
                    already = getattr(action, "is_indirect", False) and action.objgen in handled
                    mark(action)
                    del obj[key]
                    if not already:
                        note(kind)
            if "/AA" in obj and opts["remove_auto_actions"]:
                del obj["/AA"]
                note("Field/annotation automatic action (/AA)")
            kind = action_is_removable(obj)
            if kind:  # action dictionary still referenced elsewhere (or orphaned): neutralise its payload
                js_present = "/JS" in obj
                for k in PAYLOAD_KEYS:
                    if k in obj:
                        del obj[k]
                if obj.objgen not in handled:
                    note(kind)
                    mark(obj)
                if js_present:
                    continue
            if "/JS" in obj and opts["remove_javascript"]:
                del obj["/JS"]
                if obj.objgen not in handled:
                    note("JavaScript code")
            if "/EF" in obj and opts["remove_embedded_files"]:
                del obj["/EF"]
                if obj.objgen not in handled:
                    note("Embedded file stream")

        pdf.remove_unreferenced_resources()
        pdf.save(dst, object_stream_mode=pikepdf.ObjectStreamMode.disable, compress_streams=True,
                 fix_metadata_version=True)

    pages_before, text_before = _text_signature(Path(src))
    pages_after, text_after = _text_signature(Path(dst))
    if text_before:
        similarity = difflib.SequenceMatcher(None, text_before[:20000], text_after[:20000], autojunk=False).ratio()
    else:
        similarity = 1.0 if not text_after else 0.0
    return {
        "removed": [f"{k} ×{v}" if v > 1 else k for k, v in removed.items()],
        "removed_counts": removed,
        "options": opts,
        "pages_before": pages_before, "pages_after": pages_after,
        "text_similarity": round(similarity, 4),
        "content_preserved": pages_before == pages_after and similarity >= 0.95,
        "had_text": bool(text_before),
    }
