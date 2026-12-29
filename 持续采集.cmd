@echo off
setlocal
cd /d "%~dp0"
echo Checking for changes every 15 minutes. No chat notifications. Press Ctrl+C to stop.
python -X utf8 monitor.py --watch 15
if errorlevel 1 pause
