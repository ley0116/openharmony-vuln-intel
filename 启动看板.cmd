@echo off
setlocal
cd /d "%~dp0"
echo Open http://127.0.0.1:8765/ in your browser. Press Ctrl+C to stop.
python -X utf8 monitor.py --serve
if errorlevel 1 pause
