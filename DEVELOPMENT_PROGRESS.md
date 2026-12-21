# FileGuard AI — Development Progress

Last updated: 2026-12-21 · **Status: all 9 phases complete; all four ML models trained on real public data.**

## Phase checklist

| Phase | Scope | Status |
|---|---|---|
| 1 | Architecture, frontend, backend, database, dev environment | ✅ Complete |
| 2 | Secure upload, PDF analysis, ML pipeline, YARA, scan workflow | ✅ Complete |
| 3 | APK, EXE, TXT analyzers + ML models | ✅ Complete |
| 4 | DOCX, ZIP, EML analyzers (nested analysis) | ✅ Complete |
| 5 | Hybrid detection, risk scoring, XAI, threshold validation | ✅ Complete |
| 6 | PDF sanitization, context-aware APK permissions, multilingual scams | ✅ Complete (XLM-R/mBERT not used: no labelled evaluation data) |
| 7 | Frontend: all pages, dashboard, history, reports | ✅ Complete |
| 8 | Integration testing, ML/method evaluation, security review | ✅ Complete |
| 9 | Documentation, scripts, demo files, viva preparation | ✅ Complete |

## Trained models (held-out test results)

| Model | Dataset | Selected | Test F1 | Test FPR | Notes |
|---|---|---|---|---|---|
| Text | SMS Spam Collection (5,171 unique) | Logistic Regression | 0.963 | 0.000 | English only; other languages rule-based |
| PDF | CIC-Evasive-PDFMal2022 (4,211 unique) | Random Forest | 0.957 | 0.002 | 1,116 failed-extraction rows excluded (class-correlated shortcut) |
| APK | Drebin-215 (7,254 unique) | XGBoost | 0.956 | 0.016 | 7,776 duplicate vectors removed |
| EXE | EMBER 2018 (287,118 unique of 300k sampled) | Random Forest | 0.967 | 0.026 | Temporal hold-out (200k newer): F1 0.952, FPR 0.046 |

Full methodology and numbers: [docs/MACHINE_LEARNING.md](docs/MACHINE_LEARNING.md).

## Evaluations (Phase 8)

- **Methods (text):** rules only F1 0.020 · ML only 0.963 · hybrid 0.959 (recall +2 pts, 3 more false positives).
- **Thresholds:** above 70 (High), precision 0.987–1.000 for all models. Above 30 (warning), recall 0.95–0.97; FPR 0.4–1.8% (9.0% on newer EXEs). Thresholds kept as fixed in advance.
- **Sanitization:** 3/3 demo PDFs with active content fully neutralised (mean risk 73.3 → 6.7), text preserved 100%.
- **EXE serving check:** 0/400 `System32` executables flagged.
- **Security review:** isolated worker (no network, timeout, low priority); trusted-host allow-list (DNS rebinding); CORS; CSP; rate limits on all mutating endpoints; archive bomb/traversal/depth limits; DOCX scanned without an XML parser; uploads deleted after analysis.

## Tests

- Backend: **91 passed** (`.venv\Scripts\python -m pytest tests -q`)
- Frontend: **6 passed**; TypeScript clean; production build OK
- End-to-end checks through the Vite proxy with isolated workers: see [docs/TESTING.md](docs/TESTING.md)

## Known limitations

- Text ML is English-only; Malayalam, Hindi and Manglish use the rule-based lexicon (stated in the UI).
- `explorer.exe` is Suspicious (46) from heuristics/YARA, although ML gives 0.12: a heuristic false positive.
- Synthetic demo APKs are out-of-distribution for the APK model (the minimal "navigation" fixture scores 59%).
- DOCX macro detection (oletools) is implemented but not tested on a real macro document (needs Office).
- The EXE model file (~100 MB) exceeds GitHub's file limit and is not in git. Rebuild it with
  `machine_learning/exe/train_exe.py` (needs EMBER) or take it from a release.
- Windows resource limits are timeout + priority based (no per-process memory cap).

## Optional future work

- Labelled Malayalam / Hindi / Manglish scam data → multilingual model (pipeline already supports it).
- Transformer (XLM-R) fine-tuning once evaluation data exists.
- ML-aware weighting of heuristic indicators (would address the `explorer.exe` case).
- Dynamic analysis in a VM sandbox; Office macro emulation.
