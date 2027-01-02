@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
echo OpenHarmony 本机只读看板服务（含 SQLite 历史库与轮询追溯接口）：http://127.0.0.1:8765/
echo 按 Ctrl+C 停止服务。
call "%~dp0oh-intel.cmd" serve %*
if errorlevel 1 pause
