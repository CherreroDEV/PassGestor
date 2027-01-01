# Observa durante unos segundos las conexiones del binario publicable y de todos
# los procesos de WebView2 que dependen de el. Uso: pwsh tools/check-network.ps1 <exe> [segundos]
# Es un muestreo: una conexion muy breve podria escaparse. No sustituye a una captura de trafico.
param([Parameter(Mandatory)][string]$Exe, [int]$Seconds = 40)
$folder = Join-Path ([IO.Path]::GetTempPath()) ("passgestor-net-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory $folder | Out-Null
Copy-Item $Exe "$folder/passgestor.exe"; New-Item "$folder/portable.flag" | Out-Null
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = "--remote-debugging-port=9334"
$app = Start-Process "$folder/passgestor.exe" -PassThru
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = $null
$seen = @{}; $tree = @(); $limit = (Get-Date).AddSeconds($Seconds)
try {
    while ((Get-Date) -lt $limit) {
        $all = Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name, CommandLine
        $ids = @($app.Id); do { $n = $ids.Count; $ids = @($ids + ($all | Where-Object { $_.ParentProcessId -in $ids }).ProcessId | Select-Object -Unique) } while ($ids.Count -gt $n)
        $tree = $all | Where-Object { $_.ProcessId -in $ids }
        Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -in $ids } | ForEach-Object { $seen["TCP $($_.State) $($_.LocalAddress):$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort)"] = 1 }
        Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -in $ids } | ForEach-Object { $seen["UDP $($_.LocalAddress):$($_.LocalPort)"] = 1 }
        Start-Sleep -Milliseconds 300
    }
    $browser = ($tree | Where-Object { $_.Name -eq "msedgewebview2.exe" -and $_.CommandLine -notmatch "--type=" }).CommandLine
    "procesos observados: $(@($tree).Count)"
    foreach ($flag in "--disable-background-networking", "--disable-component-update", "--disable-crash-reporter", "--no-pings", "--host-resolver-rules") { "  {0,-34} {1}" -f $flag, ($browser -match [regex]::Escape($flag)) }
    "depuracion remota inyectada: $($browser -match 'remote-debugging')"
    "conexiones vistas: $($seen.Count)"; $seen.Keys | Sort-Object
} finally {
    if (-not $app.HasExited) { [void]$app.CloseMainWindow(); if (-not $app.WaitForExit(5000)) { Stop-Process -Id $app.Id } }
    Start-Sleep 2; Remove-Item -Recurse -Force $folder -ErrorAction SilentlyContinue
}
