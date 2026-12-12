# Starts IOC Nexus: the API, the Streamlit dashboard and the live Windows monitor,
# each in its own PowerShell window, then opens the dashboard in the browser.
#
#   .\start_ioc_nexus.ps1              start everything
#   .\start_ioc_nexus.ps1 -Restart     stop running IOC Nexus processes first
#   .\start_ioc_nexus.ps1 -NoMonitor   API and dashboard only (no VirusTotal lookups)
#
# Close a window (or press Ctrl+C in it) to stop that part.
param(
    [switch]$Restart,
    [switch]$NoMonitor,
    [int]$Interval = 16,
    [int]$MaxNewIps = 1
)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"

if (-not (Test-Path $python)) {
    Write-Error "Virtual environment not found. Run .\setup_windows.ps1 first."
}
if (-not (Test-Path (Join-Path $root ".env"))) {
    Write-Warning "No .env file: VirusTotal lookups will fail. Copy .env.example to .env and add your key."
}

function Get-IocNexusProcess {
    Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
        Where-Object { $_.CommandLine -match 'ioc_nexus\.api:app|ioc_nexus\.windows_monitor|ioc_nexus[\\/]dashboard\.py' }
}

$running = @(Get-IocNexusProcess)
if ($running.Count -gt 0) {
    if (-not $Restart) {
        Write-Host "IOC Nexus is already running (process IDs: $($running.ProcessId -join ', '))." -ForegroundColor Yellow
        Write-Host "Use .\start_ioc_nexus.ps1 -Restart to stop it and start again." -ForegroundColor Yellow
        Start-Process "http://localhost:8501"
        exit 0
    }
    Write-Host "Stopping running IOC Nexus processes..." -ForegroundColor Cyan
    $running | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
}

function Start-Part([string]$Title, [string]$Arguments) {
    $command = "`$Host.UI.RawUI.WindowTitle = 'IOC Nexus - $Title'; Set-Location '$root'; & '$python' $Arguments"
    Start-Process powershell.exe -WorkingDirectory $root -ArgumentList @("-NoExit", "-NoProfile", "-Command", $command) | Out-Null
    Write-Host "Started $Title" -ForegroundColor Green
}

Start-Part "API" "-m uvicorn ioc_nexus.api:app --host 127.0.0.1 --port 8000"
Start-Part "Dashboard" "-m streamlit run src\ioc_nexus\dashboard.py --server.headless true --server.port 8501"
if (-not $NoMonitor) {
    Start-Part "Windows monitor" "-m ioc_nexus.windows_monitor --interval $Interval --max-new-ips $MaxNewIps"
}

Write-Host "Waiting for the API and dashboard..." -ForegroundColor Cyan
$ready = @{ "API" = $false; "Dashboard" = $false }
for ($i = 0; $i -lt 60 -and $ready.Values -contains $false; $i++) {
    Start-Sleep -Seconds 1
    foreach ($check in @(@("API", "http://127.0.0.1:8000/health"), @("Dashboard", "http://localhost:8501"))) {
        if (-not $ready[$check[0]]) {
            try { Invoke-WebRequest $check[1] -UseBasicParsing -TimeoutSec 2 | Out-Null; $ready[$check[0]] = $true } catch {}
        }
    }
}
foreach ($name in "API", "Dashboard") {
    if ($ready[$name]) { Write-Host "$name is up" -ForegroundColor Green }
    else { Write-Warning "$name did not answer within 60 seconds. Check its window for errors." }
}

if ($ready["Dashboard"]) { Start-Process "http://localhost:8501" }
Write-Host ""
Write-Host "Dashboard: http://localhost:8501"
Write-Host "API:       http://127.0.0.1:8000/health"
Write-Host "Close the IOC Nexus windows (or press Ctrl+C in them) to stop."
