@echo off
REM Run backend (pytest) and frontend (vitest) tests.
cd /d "%~dp0.."
.venv\Scripts\python -m pytest tests -q || exit /b 1
pushd frontend
call npm test
popd
