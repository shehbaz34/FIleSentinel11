@echo off
REM Start the FastAPI backend on http://127.0.0.1:8000  (Swagger: /docs)
cd /d "%~dp0..\backend"
..\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
