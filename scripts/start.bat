@echo off
REM Start backend and frontend in two windows, then open the browser.
cd /d "%~dp0.."
start "FileGuard backend" cmd /k scripts\start_backend.bat
start "FileGuard frontend" cmd /k scripts\start_frontend.bat
timeout /t 6 >nul
start http://127.0.0.1:5173
