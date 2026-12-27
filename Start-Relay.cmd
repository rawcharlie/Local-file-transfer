@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "RELAY_JAR=%CD%\target\relay-1.jar"
set "RELAY_PORT=8091"
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0Check-Relay.ps1"
if errorlevel 2 goto failed
if errorlevel 1 exit /b 0

if defined JAVA_HOME set "PATH=%JAVA_HOME%\bin;%PATH%"
javac -version 2>&1 | findstr /R "^javac 21\." >nul
if errorlevel 1 (
 echo Install JDK 21 and set JAVA_HOME to its installation folder.
 goto failed
)
set "LAN="
for /f %%a in ('powershell -NoProfile -Command "Get-NetIPAddress -InterfaceAlias Wi-Fi -AddressFamily IPv4 -AddressState Preferred | Select-Object -First 1 -ExpandProperty IPAddress"') do set "LAN=%%a"
if not defined LAN (
 echo Connect to Wi-Fi first.
 goto failed
)
if exist "target\relay-1.pending.jar" (
 move /Y "target\relay-1.pending.jar" "%RELAY_JAR%" >nul
 if errorlevel 1 goto failed
)
if not exist "%RELAY_JAR%" (
 echo Building Relay. The first build requires internet access.
 call "%~dp0mvnw.cmd" package
 if errorlevel 1 goto failed
)
echo Open https://%LAN%:%RELAY_PORT%/ after Relay starts.
echo Keep this window open. Press Ctrl+C or run Start-Relay.cmd again to stop.
java -jar "%RELAY_JAR%" --server.address=%LAN% --server.port=%RELAY_PORT%
if errorlevel 1 goto failed
exit /b 0
:failed
pause
exit /b 1
