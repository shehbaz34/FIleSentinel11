# CLAUDE.md — FileGuard AI

Guidance for AI assistants working on this repository. Read `DEVELOPMENT_PROGRESS.md` first for current status (all phases complete; four models trained).

## Project
Final-year B.Tech CSE project: **FileGuard AI**. A localhost web app that statically analyses PDF, APK, EXE, TXT, DOCX, ZIP and EML files with ML + YARA + structural analysis, explains results (SHAP), sanitizes PDFs, checks APK permissions in context, and detects multilingual scams.

## Non-negotiable rules
- **Never fabricate** datasets, predictions, scores or metrics. If a model is not trained, the UI/API must say "unavailable".
- **Never execute** uploaded files; never download live malware. Use `scripts/make_demo_files.py` for harmless fixtures.
- Ask the user before downloading large datasets or doing privileged/destructive operations.
- Don't claim a feature works until it has tests that pass.
- Update `DEVELOPMENT_PROGRESS.md` (and this file if conventions change) after every phase.

## Environment (Windows)
- Python **3.12** venv at `.venv` (the system default is 3.14; several deps need 3.12). Always call `.venv\Scripts\python`.
- Node 24 / npm 11. Frontend: React 19, Vite 8, Tailwind 4, TypeScript 7 (no `baseUrl` in tsconfig), Recharts 3.
- GPU: RTX 4070 8 GB. XGBoost trains with `device="cuda"` when available (`trainer.gpu_available()`), inference forced to CPU.

## Commands
```bat
scripts\setup.bat                 :: one-time install
scripts\start.bat                 :: backend :8000 + frontend :5173
.venv\Scripts\python -m pytest tests -q
cd frontend && npm test && npm run typecheck && npm run build
.venv\Scripts\python scripts\make_demo_files.py
```

## Architecture
- `backend/app/main.py` — FastAPI app, CORS, security headers, cleanup thread.
- `backend/app/core/` — file-type detection (magic bytes), secure storage, rate limit.
- `backend/app/analyzers/` — one module per format; each exposes `analyze(path) -> AnalysisOutput`. `worker.py` runs them in an isolated spawned process (network disabled, timeout, low priority). Optional module flags: `SUPPORTS_DEPTH`, `SUPPORTS_OPTIONS`.
- `backend/app/detection/` — YARA engine + rules, `risk_scoring.py` (documented formula), `hybrid.py` (combines everything), `recommendations.py`.
- `backend/app/ml/` — `registry.py` loads `trained_models/<key>/`, `explain.py` (SHAP), `features/` = **single source of truth for features used in both training and inference**.
- `backend/app/analyzers/nested.py` — recursive analysis of ZIP members / e-mail attachments (private temp dir, depth limit `max_nesting_depth`).
- `backend/app/sanitization/pdf_sanitizer.py` — runs via `worker.run_task` (allow-list `ALLOWED_TASKS`); never writes over the original.
- `backend/app/contextual/` — APK permission knowledge base + category logic. Indicators with source `privacy` are excluded from the malware score.
- `backend/app/services/scan_service.py` — background scan orchestration with progress stages.
- `backend/app/reports/` — ReportLab PDF reports.
- `machine_learning/common/trainer.py` — dedupe → stratified 70/15/15 split → compare algorithms → select by validation F1 → test metrics → save. Per-format scripts in `machine_learning/<format>/`.
- `frontend/src/` — `lib/api.ts` (typed client), `pages/`, `components/ui` (shadcn-style, hand-written).

## Conventions
- Indicator ids: `<format>.<name>`, severity ∈ info|low|medium|high|critical, source ∈ structure|yara|ml|context|url|privacy.
- Analyzer output must be JSON-serialisable (it crosses a process boundary).
- Tests use isolated temp DB/dirs via env vars in `tests/conftest.py`; `FILEGUARD_ISOLATED_WORKERS=false` except in isolation tests.
- Charts: status colours reserved for risk levels (always icon + label); series palette validated for CVD on `#111a2e`.

## Evaluation scripts
- `machine_learning/evaluation/evaluate_text_methods.py`: rules vs ML vs hybrid (text).
- `machine_learning/evaluation/evaluate_sanitization.py`: sanitization effectiveness on demo PDFs.
- `machine_learning/evaluation/validate_thresholds.py`: what 30/70 mean on held-out data. It reuses each training
  script's `prepare()` loader, so the test splits match exactly. Don't change thresholds in response to it.
- `machine_learning/exe/check_local_benign.py`: EXE training/serving skew check on System32.
- Reports go to `trained_models/evaluation/*.json` and are shown on the Models page.

## Git
- The EXE model (`trained_models/exe/model.joblib`, ~100 MB) is git-ignored (GitHub limit); the other models are committed.
- `.gitattributes` normalises line endings (LF; `.bat` files CRLF).
