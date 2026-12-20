@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0" || exit /b 1
wsl.exe -d Ubuntu-24.04 -u root --exec bash restart-workbench.sh
set "RC=%ERRORLEVEL%"
popd
if not "%RC%"=="0" echo [ERROR] Workbench restart failed.
exit /b %RC%
