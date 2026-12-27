$ErrorActionPreference = 'Stop'
try {
    $port = [int]$env:RELAY_PORT
    $addresses = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
    if ($port -notin $addresses.Port) { exit 0 }
    $listener = Get-NetTCPConnection -State Listen -LocalPort $port | Select-Object -First 1
    $process = Get-Process -Id $listener.OwningProcess
    $command = (Get-CimInstance Win32_Process -Filter "ProcessId=$($process.Id)").CommandLine
    $jar = [regex]::Escape($env:RELAY_JAR)
    $pattern = '\s-jar\s+"?' + $jar + '"?\s+--server.address=[0-9.]+\s+--server.port=' + $port + '$'
    if ($process.ProcessName -ne 'java' -or $command -notmatch $pattern) {
        throw "Port $port is occupied. Stop the existing server in its original window."
    }
    Write-Host "Relay is running at https://$($listener.LocalAddress):$port/"
    if ((Read-Host 'Stop Relay and interrupt active transfers? [y/N]') -eq 'y') {
        $process.Kill()
        if (!$process.WaitForExit(5000)) { throw 'Relay did not exit in time.' }
    }
    exit 1
} catch {
    Write-Host $_.Exception.Message
    exit 2
}
