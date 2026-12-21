# FileGuard AI — User manual

## Starting the application

```bat
scripts\setup.bat      :: first time only: creates .venv (Python 3.12), installs Python + npm packages
scripts\start.bat      :: starts the backend (port 8000) and the frontend (port 5173)
```

Open **http://localhost:5173**. API documentation (Swagger) is at http://127.0.0.1:8000/docs.

Harmless demo files can be generated with:

```bat
.venv\Scripts\python scripts\make_demo_files.py
```

They are written to `demo_files/`: clean and "malicious-looking" PDFs, scam texts in four languages,
a phishing e-mail, an archive with a disguised executable, DOCX files with a remote template or DDE
field, and APKs whose permissions do or do not fit their category. None of them contain real malware.

## Pages

| Page | What it does |
|---|---|
| **Home** | Overview and quick upload |
| **Scanner** | Drag and drop a PDF, APK, EXE, TXT, DOCX, ZIP or EML file (max 50 MB). Progress stages are shown while the file is analysed. |
| **Results** | Risk gauge (0–100) and classification, the reasons behind it, threat indicators with severity and source, ML prediction with the features/words that influenced it, YARA matches, format details, contained files (ZIP/EML), recommendations, report download |
| **PDF Sanitizer** | Pick a scanned PDF, choose what to remove, create a sanitized copy, compare risk before/after, download the copy |
| **APK Analysis** | Upload an APK; see each permission classified against the app's category, a privacy score, and a separate malware assessment. Change the category if it was detected wrongly. |
| **Scam Detector** | Paste a message (English, Malayalam, Hindi, Manglish) or load a TXT file |
| **Dashboard** | Totals, risk distribution, file types, trend over time, recent scans |
| **History** | Search and filter past scans; delete one or all |
| **Models** | Training metrics of each ML model, comparison of algorithms, evaluation of detection methods. Untrained models are marked unavailable. |

## Reading a result

| Classification | Score | Meaning |
|---|---|---|
| Low Risk | 0–30 | No significant indicators found. **Not a guarantee of safety.** |
| Suspicious | 31–70 | Some risky characteristics; verify the source before opening |
| High Risk | 71–100 | Strong evidence of malicious intent; do not open |
| Inconclusive | — | Analysis could not complete (corrupted, encrypted, timed out, unsupported content) |

The score combines three sources, and each one is shown separately: the ML model (when trained),
YARA signatures, and structural indicators. It is a weighted evidence score, not a probability.

## PDF sanitization

1. Scan a PDF (Scanner or PDF Sanitizer page).
2. Open **Sanitize PDF**. Detected active elements are listed with counts.
3. Choose options (JavaScript, automatic actions, launch actions, embedded files, rich media,
   XFA forms, and optionally external links) and click **Create sanitized copy**.
4. Compare the before/after scores and download the copy.

The original is never changed. Sanitizing breaks digital signatures and script-driven forms.
The original upload is kept for 15 minutes and the sanitized copy for 60 minutes, then deleted.

## Privacy

* Files are processed only on this computer. Nothing is uploaded to external services.
* Links found in files are analysed as text and never opened.
* Uploaded files are deleted after the scan (PDFs after 15 minutes). The history keeps only the
  file name, hash, size and analysis results. Delete them from the History page.

## Troubleshooting

| Problem | Fix |
|---|---|
| "Model unavailable" | The dataset for that format has not been provided or trained; see `docs/MACHINE_LEARNING.md` |
| Upload rejected (415) | File type not supported, detected by content and not by extension |
| Upload rejected (413) | File larger than 50 MB |
| Result is Inconclusive | File is corrupted, encrypted, or took longer than 60 s to analyse |
| Sanitize says the original is unavailable | More than 15 minutes passed; upload the PDF again |
