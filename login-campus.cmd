@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Please run setup.cmd first.
  pause
  exit /b 2
)
".venv\Scripts\python.exe" -m campus_autologin login-campus
set "taskExitCode=%errorlevel%"
echo.
pause
exit /b %taskExitCode%
