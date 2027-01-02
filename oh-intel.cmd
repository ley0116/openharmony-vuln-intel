@echo off
setlocal
if exist "%~dp0.venv\Scripts\python.exe" (
    "%~dp0.venv\Scripts\python.exe" -B -X utf8 "%~dp0oh_intel.py" %*
) else (
    python -B -X utf8 "%~dp0oh_intel.py" %*
)
exit /b %errorlevel%
