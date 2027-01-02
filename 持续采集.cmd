@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
echo 每 15 分钟自动检查公开源增量（默认不启用群消息外发）。按 Ctrl+C 停止。
call "%~dp0oh-intel.cmd" watch %*
if errorlevel 1 pause
