$ErrorActionPreference = "Stop"
# Drops a simulated Zeek conn.log (JSON lines) into the watched folder.
# This simulates log records only; no traffic is generated.
$incoming = "data\incoming_logs"
New-Item -ItemType Directory -Force -Path $incoming | Out-Null
$stamp = Get-Date -Format "yyyyMMdd_HHmmss_fff"
$path = Join-Path $incoming "zeek_conn_$stamp.log"
$ts = [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) / 1000
$lines = @()
# Port-scan style flows: connection attempts with no reply (state S0 / REJ).
foreach ($port in 21, 22, 23, 25, 80, 110, 139, 143, 443, 445, 3389, 8080) {
    $state = if ($port % 2 -eq 0) { "S0" } else { "REJ" }
    $resp = if ($state -eq "REJ") { 1 } else { 0 }
    $lines += (@{ ts = $ts; uid = "SIM$port$stamp"; "id.orig_h" = "10.20.5.14"; "id.orig_p" = 51000 + $port;
        "id.resp_h" = "45.155.205.233"; "id.resp_p" = $port; proto = "tcp"; duration = 0.0001;
        orig_bytes = 0; resp_bytes = 0; conn_state = $state; history = "S"; orig_pkts = 1; orig_ip_bytes = 44;
        resp_pkts = $resp; resp_ip_bytes = 40 * $resp; missed_bytes = 0; local_orig = $true; local_resp = $false } | ConvertTo-Json -Compress)
}
# One ordinary HTTPS session.
$lines += (@{ ts = $ts + 2; uid = "SIMWEB$stamp"; "id.orig_h" = "10.20.5.20"; "id.orig_p" = 52344;
    "id.resp_h" = "8.8.8.8"; "id.resp_p" = 443; proto = "tcp"; service = "ssl"; duration = 12.4;
    orig_bytes = 1834; resp_bytes = 48211; conn_state = "SF"; history = "ShADadFf"; orig_pkts = 24; orig_ip_bytes = 2800;
    resp_pkts = 41; resp_ip_bytes = 50351; missed_bytes = 0; local_orig = $true; local_resp = $false } | ConvertTo-Json -Compress)
$lines | Set-Content -Path $path -Encoding UTF8
Write-Host "Simulated Zeek conn.log copied into the watched folder: $path" -ForegroundColor Green
