@echo off
setlocal
cd /d "%~dp0"
python -X utf8 monitor.py
set "rc=%errorlevel%"
if exist "output\index.html" start "" "output\index.html"
if not "%rc%"=="0" echo Update returned %rc%. Check the log and the data timestamp.
pause
exit /b %rc%
