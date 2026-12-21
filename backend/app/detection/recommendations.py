"""
Security recommendations derived from the actual findings of a scan.
Each recommendation is triggered by a specific indicator id prefix or result.
"""
from __future__ import annotations

_BY_PREFIX: list[tuple[str, str]] = [
    ("pdf.javascript", "Open the PDF in a viewer with JavaScript disabled, or use the PDF Sanitization feature to remove scripts."),
    ("pdf.launch", "Do not allow the PDF reader to launch programs. Sanitize the file or delete it."),
    ("pdf.auto_action", "Disable automatic actions in your PDF reader; sanitize the document before opening."),
    ("pdf.embedded_file", "Do not open files embedded in the PDF unless the sender is verified."),
    ("pdf.obfuscated_names", "Obfuscated keywords are a strong sign of intent to evade detection — treat the file as hostile."),
    ("pdf.suspicious_links", "Do not click links in the document; verify destinations by typing the official address yourself."),
    ("url", "Do not click the extracted links. Check the sender through an independent channel."),
    ("apk.", "Install apps only from trusted stores and review requested permissions before installing."),
    ("exe.", "Do not run the executable. If you need it, obtain it from the publisher's official site and verify its signature."),
    ("docx.macro", "Keep macros disabled in Microsoft Office. Do not click 'Enable Content'."),
    ("docx.external", "The document loads remote content; open it in Protected View only."),
    ("zip.", "Do not extract or open archive contents marked as risky."),
    ("eml.", "Do not reply, click links, or open attachments until the sender is verified."),
    ("text.", "Do not share OTPs, passwords, PINs or bank details in response to this message."),
]


def build_recommendations(classification: str, indicators: list[dict], yara_matches: list[dict],
                          file_format: str) -> list[str]:
    recs: list[str] = []
    ids = [i.get("id", "") for i in indicators] + [i.get("source", "") for i in indicators]
    for prefix, text in _BY_PREFIX:
        if any(x.startswith(prefix) for x in ids) and text not in recs:
            recs.append(text)
    if yara_matches:
        recs.append("Known malicious patterns matched. Isolate the file and scan it with an up-to-date antivirus product.")
    if classification == "High Risk":
        recs.insert(0, "Do not open this file. Delete it or hand it to your security team.")
    elif classification == "Suspicious":
        recs.insert(0, "Treat this file with caution and open it only in an isolated environment if necessary.")
    elif classification == "Inconclusive":
        recs.insert(0, "The analysis could not be completed. Do not assume the file is safe.")
    else:
        recs.insert(0, "No significant threats were detected. This is not a guarantee of safety: "
                       "only open files from sources you trust.")
    if file_format == "pdf" and classification in ("Suspicious", "High Risk"):
        recs.append("Use FileGuard's PDF Sanitization to create a safer copy without active content.")
    return recs[:8]
