@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0"

set "WSL_DISTRO=Ubuntu-24.04"
set "MODE=%~1"
if "%MODE%"=="" set "MODE=start"

if /I "%MODE%"=="stop" goto :DO_STOP
if /I "%MODE%"=="--stop" goto :DO_STOP
if /I "%MODE%"=="status" goto :DO_STATUS
if /I "%MODE%"=="--status" goto :DO_STATUS
goto :DO_START

:DO_STOP
echo [WSL] Stopping Network Workbench and background keepalive...
wsl.exe -d %WSL_DISTRO% -u root -- bash -c "pkill -f wsl-keepalive-workbench 2>/dev/null || true; sed -i 's/\r$//' start-workbench.sh stop-workbench.sh && bash start-workbench.sh --stop"
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%

:DO_STATUS
wsl.exe -d %WSL_DISTRO% -u root -- bash -c "sed -i 's/\r$//' start-workbench.sh && bash start-workbench.sh --status"
curl.exe --noproxy "*" -s -o NUL -w "[Windows -> 127.0.0.1:8765] HTTP %{http_code}\n" --max-time 2 http://127.0.0.1:8765/
popd
exit /b 0

:DO_START
echo [1/3] Starting WSL2 background keepalive (prevents Windows from stopping WSL when terminals close)...
powershell -NoProfile -Command "$existing = Get-CimInstance Win32_Process -Filter \"Name='wsl.exe'\" | Where-Object { $_.CommandLine -like '*wsl-keepalive-workbench*' }; if (-not $existing) { $si = New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ ShowWindow = [uint16]0 }; Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'wsl.exe -d %WSL_DISTRO% -u root -- bash -c \"exec -a wsl-keepalive-workbench sleep infinity\"'; ProcessStartupInformation = $si } | Out-Null }"

echo [2/3] Starting Network Workbench service inside WSL (%WSL_DISTRO%)...
wsl.exe -d %WSL_DISTRO% -u root -- bash -c "sed -i 's/\r$//' start-workbench.sh stop-workbench.sh && bash start-workbench.sh --start"
if errorlevel 1 (
    echo [ERROR] Failed to start Network Workbench in WSL.
    popd
    if /I not "%MODE%"=="--no-browser" pause
    exit /b 1
)

curl.exe --noproxy "*" -s -o NUL --max-time 3 http://127.0.0.1:8765/
if errorlevel 1 (
    echo [WARN] WSL service started, waiting 1s for Windows localhost relay...
    timeout /t 1 /nobreak >nul
)

if /I "%MODE%"=="--no-browser" goto :NO_OPEN
echo [3/3] Opening http://127.0.0.1:8765/ in default browser...
start "" "http://127.0.0.1:8765/"
goto :DONE

:NO_OPEN
echo [3/3] Ready! Open http://127.0.0.1:8765/ in your browser.

:DONE
popd
endlocal
