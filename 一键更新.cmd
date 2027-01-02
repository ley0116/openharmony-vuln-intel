@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
call "%~dp0oh-intel.cmd" update %*
set "rc=%errorlevel%"
if exist "output\index.html" (
    echo 已更新本地导出。提示：双击“启动看板.cmd”通过 http://127.0.0.1:8765/ 访问可额外查看 SQLite 历史修订与轮询记录。
    start "" "output\index.html"
)
if not "%rc%"=="0" echo 本轮更新返回退出码 %rc%，请核对终端告警与 output\summary.json 时间戳。
pause
exit /b %rc%
