@echo off
cd /d "%~dp0"
set "LAN="
for /f %%a in ('powershell -NoProfile -Command "Get-NetIPAddress -InterfaceAlias Wi-Fi -AddressFamily IPv4 | Select-Object -First 1 -ExpandProperty IPAddress"') do set "LAN=%%a"
if not defined LAN (
 echo Connect to Wi-Fi first.
 pause
 exit /b 1
)
echo HTTPS only. Old http:// bookmarks will show Bad Request.
echo After Relay starts, open https://%LAN%:8091/ on this Wi-Fi
curl.exe --noproxy "*" -kfs --max-time 3 https://%LAN%:8091/ | findstr /L /C:"<title>Relay " >nul
if not errorlevel 1 (
 echo Relay is already running. You can close this window.
 pause
 exit /b 0
)
java -jar target\relay-1.jar --server.address=%LAN% --server.port=8091
pause
