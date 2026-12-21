@echo off
REM FileGuard AI - one-time setup (Windows). Run from the project root:  scripts\setup.bat
setlocal
cd /d "%~dp0.."

where py >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python launcher "py" not found. Install Python 3.12 from python.org.
  exit /b 1
)
if not exist .venv (
  echo Creating Python 3.12 virtual environment...
  py -3.12 -m venv .venv || (echo [ERROR] Python 3.12 is required. & exit /b 1)
)
echo Installing backend dependencies...
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\python -m pip install -r requirements.txt || exit /b 1

echo Installing frontend dependencies...
pushd frontend
call npm install || (popd & exit /b 1)
popd

if not exist .env copy .env.example .env >nul
echo Generating harmless demo files...
.venv\Scripts\python scripts\make_demo_files.py

echo.
echo Setup complete. Start the app with:  scripts\start.bat
endlocal
