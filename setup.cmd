@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3.13 -m venv .venv
  if errorlevel 1 (
    echo Please install Python 3.13 from python.org, then run setup.cmd again.
    pause
    exit /b 2
  )
)
".venv\Scripts\python.exe" -m pip install --only-binary=:all: --require-hashes -r requirements.lock
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m pip install --no-deps --no-build-isolation -e .
if errorlevel 1 goto failed
if not exist "private\captures" mkdir "private\captures"
if not exist "private\reports" mkdir "private\reports"
echo Ready. See README.md and docs\PORTAL_CAPTURE.md.
pause
exit /b 0
:failed
echo Setup failed. Check internet connectivity and try again.
pause
exit /b 2
