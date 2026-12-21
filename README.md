# FileGuard AI

**An Intelligent Multi-Format Threat Detection and File Sanitization System Using Explainable Machine Learning**
Final-year B.Tech Computer Science & Engineering project.

FileGuard AI analyses suspicious files **statically** (they are never executed) using machine learning, YARA signatures and structural analysis, then explains its verdict in plain language.

| Format | What is analysed |
|---|---|
| PDF | JavaScript, automatic/launch actions, attachments, obfuscation, links |
| APK | Permissions, suspicious APIs, contextual privacy risk |
| EXE | PE structure, imports, packing, signatures |
| TXT | Scam / phishing language, suspicious URLs (multilingual) |
| DOCX | Macros, embedded objects, external relationships |
| ZIP | Disguised files, decompression bombs, nested threats |
| EML | Phishing, spoofing indicators, attachments |

> Current development status: see [DEVELOPMENT_PROGRESS.md](DEVELOPMENT_PROGRESS.md).

## Quick start (Windows)

Requirements: **Python 3.12** (via the `py` launcher), **Node.js 20+**.

```bat
scripts\setup.bat      :: creates .venv, installs Python + npm packages, generates demo files
scripts\start.bat      :: starts backend (8000) and frontend (5173) and opens the browser
```

Or manually, in two terminals:

```bat
:: Terminal 1 – backend
cd backend
..\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

:: Terminal 2 – frontend
cd frontend
npm run dev
```

- Website: http://127.0.0.1:5173
- API docs (Swagger): http://127.0.0.1:8000/docs

## Tests

```bat
scripts\run_tests.bat
```

## Machine-learning models

All four models are trained on public datasets, using pre-extracted **features** and no live malware.
If a model file is missing, the app shows it as **unavailable** and never fakes predictions.

| Model | Dataset | Algorithm | Test F1 | Test FPR |
|---|---|---|---|---|
| Text (scam) | SMS Spam Collection | Logistic Regression | 0.963 | 0.000 |
| PDF | CIC-Evasive-PDFMal2022 | Random Forest | 0.957 | 0.002 |
| APK | Drebin-215 | XGBoost | 0.956 | 0.016 |
| EXE | EMBER 2018 | Random Forest | 0.967 (0.952 on newer samples) | 0.026 |

The text, PDF and APK model files are included in the repository. The EXE model (~100 MB) is too large
for git: download `FileGuard_EXE_model_v1.0.zip` from the project's GitHub **Releases** page and extract it
into the project folder (it contains `trained_models/exe/model.joblib`), or rebuild it with the command below.

```bat
.venv\Scripts\python machine_learning\text\train_text.py
.venv\Scripts\python machine_learning\pdf\train_pdf.py
.venv\Scripts\python machine_learning\apk\train_apk.py
.venv\Scripts\python machine_learning\exe\train_exe.py --max-rows 300000
```

Dataset download instructions are in `datasets/<format>/README.md`. Methodology, results and evaluations
are in [docs/MACHINE_LEARNING.md](docs/MACHINE_LEARNING.md).

## Demo files

`scripts\make_demo_files.py` creates **harmless** files in `demo_files/` that contain detectable structures (JavaScript alert, non-existent launch target, phishing text) but no working malicious payload.

## Security notes

- Localhost only by default. Restricted CORS, rate limiting, upload size limits, magic-byte type validation, random temp names, automatic deletion of uploads.
- Untrusted parsing happens in an isolated subprocess with network access disabled and a hard timeout.
- **Before any public deployment** you would need authentication, HTTPS, OS-level sandboxing (container/VM with memory and CPU quotas), a shared rate-limit store and an audit of dependencies. See `docs/ARCHITECTURE.md` (security design).

## Documentation

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System architecture, data-flow, use-case and sequence diagrams (Mermaid), database schema, security design |
| [docs/MACHINE_LEARNING.md](docs/MACHINE_LEARNING.md) | Datasets, training pipeline, model results, XAI, risk formula, method evaluation, limitations |
| [docs/API.md](docs/API.md) | REST endpoints (Swagger at http://127.0.0.1:8000/docs) |
| [docs/USER_MANUAL.md](docs/USER_MANUAL.md) | How to use each page, reading results, privacy, troubleshooting |
| [docs/TESTING.md](docs/TESTING.md) | Test suites, end-to-end checks, evaluation scripts |
| [docs/VIVA_QA.md](docs/VIVA_QA.md) | Viva preparation questions and answers |

## Project structure

```
backend/            FastAPI app (analyzers, detection, ML inference, reports)
frontend/           React + TypeScript + Vite + Tailwind UI
machine_learning/   Training pipelines (one per format) + shared trainer
datasets/           Place downloaded datasets here (not committed)
trained_models/     Saved models + metadata.json with real evaluation metrics
tests/              Pytest suite
scripts/            Setup/start scripts, demo-file generator
docs/               Documentation
```
