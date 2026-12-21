# Testing

```bat
.venv\Scripts\python -m pytest tests -q          :: backend: 91 tests (87 functions, some parametrised)
cd frontend && npm test                          :: frontend: 6 tests (Vitest + Testing Library)
cd frontend && npm run typecheck && npm run build
```

Tests run against an isolated temporary database and folders (`tests/conftest.py`), generate their own
harmless fixtures with `scripts/make_demo_files.py`, and never use real malware.

## Backend test suites

| File | Tests | Covers |
|---|---|---|
| `test_file_type.py` | 9 | Magic-byte detection, APK/DOCX inside ZIP, PE, EML, extension mismatch, unsupported types |
| `test_pdf_analysis.py` | 10 | PDFiD counts, `#xx` name obfuscation, JavaScript/OpenAction/Launch/attachments, corrupted PDFs → incomplete, YARA rules |
| `test_risk_scoring.py` | 9 | Noisy-OR, component weights, critical floor, thresholds, Inconclusive, privacy excluded from malware score |
| `test_isolation_and_ml.py` | 4 | Worker isolation, network blocked inside the worker, timeout kill, synthetic training + SHAP explanations |
| `test_api.py` | 17 | Upload flow, 400/413/415 errors, progress, history filters, deletion, dashboard, models, reports, trusted-host protection |
| `test_phase3_analyzers.py` | 18 | Language detection, text normalisation, lexicon word boundaries, text API validation, ML language gating, APK context/categories, APK feature mapping incl. every Drebin column style, EXE analysis, EMBER feature mapping |
| `test_phase4_containers.py` | 14 | DOCX remote template / DDE / corruption; ZIP bombs, member limits, encryption, nesting depth, traversal, content mismatch; EML header checks, deceptive links, recursive attachment analysis |
| `test_sanitization.py` | 6 | Active content removed, original unchanged (hash), content preserved, link option, API flow + download hash, non-PDF and expired-original errors |

## Frontend tests

* Formatting utilities.
* Risk is always shown as text and icon, never colour alone; the gauge has an accessible label.
* The Results page renders a real result shape and the honest "Model unavailable" state.
* The Scam page shows the ML gating reason for a non-English message instead of a prediction.
* The APK page keeps privacy indicators out of the malware list and shows both scores.

## Manual end-to-end checks (performed)

Backend and frontend running, with isolated workers enabled, through the Vite proxy:

| Input | Result |
|---|---|
| clean_report.pdf | Low Risk 0.0 |
| javascript_openaction_demo.pdf | High Risk 70.8 → sanitized 20.0 (link retained by default) |
| launch_attachment_demo.pdf | High Risk 82.4 → sanitized 0.0 |
| archive_demo.zip | High Risk 70.8 (contains a High Risk PDF, double extension, path traversal) |
| phishing_demo.eml | High Risk 86.2 |
| remote_template_demo.docx / dde_field_demo.docx / clean_letter.docx | Suspicious 47 / Suspicious 36 / Low 0 |
| calculator_with_sms.apk | Malware: Suspicious 57.8 · privacy 86.9 as calculator, 26.6 as banking app |
| English scam SMS (pasted) | Suspicious 61.6, ML probability 0.56 |

## Evaluation scripts (Phase 8)

```bat
.venv\Scripts\python machine_learning\evaluation\evaluate_text_methods.py   :: rules vs ML vs hybrid
.venv\Scripts\python machine_learning\evaluation\evaluate_sanitization.py   :: sanitization effectiveness
.venv\Scripts\python machine_learning\exe\check_local_benign.py             :: EXE model on local benign binaries
.venv\Scripts\python machine_learning\evaluation\validate_thresholds.py   :: what the 30/70 thresholds mean per model
```

Reports are saved in `trained_models/evaluation/` and shown on the Models page.
