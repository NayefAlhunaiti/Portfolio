$ErrorActionPreference = "Stop"

Write-Host "IOC Nexus Windows setup" -ForegroundColor Cyan

if (-not (Test-Path ".\pyproject.toml")) {
    throw "pyproject.toml was not found. Open PowerShell inside the project folder, then run this script again."
}

# Runs a native command and stops the script if it fails
# (PowerShell does not stop on a failing .exe by itself).
function Invoke-Checked {
    param([string]$Step, [scriptblock]$Command)
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Step failed (exit code $LASTEXITCODE). See the messages above."
    }
}

# Find a real Python 3.11+ interpreter. "python" on a fresh Windows install is often
# only the Microsoft Store shortcut, which prints nothing and creates no environment.
$candidates = @(
    @("py", "-3.13"), @("py", "-3.12"), @("py", "-3.11"), @("py", "-3"),
    @("python"), @("python3")
)
$python = $null
foreach ($candidate in $candidates) {
    $exe = $candidate[0]
    $prefix = @($candidate | Select-Object -Skip 1)
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
    try {
        $version = & $exe @prefix -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
    } catch {
        continue
    }
    if ($LASTEXITCODE -eq 0 -and $version -match '^3\.(\d+)$' -and [int]$Matches[1] -ge 11) {
        $python = @{ Exe = $exe; Args = $prefix; Version = $version }
        break
    }
}

if (-not $python) {
    Write-Host ""
    Write-Host "No working Python 3.11 or newer was found." -ForegroundColor Red
    Write-Host "1. Install Python 3.12 from https://www.python.org/downloads/windows/"
    Write-Host "   (tick 'Add python.exe to PATH' on the first installer screen)."
    Write-Host "2. Optional: turn off the Store shortcut in Settings > Apps > Advanced app settings >"
    Write-Host "   App execution aliases (switch off python.exe and python3.exe)."
    Write-Host "3. Close and reopen PowerShell, then run .\setup_windows.ps1 again."
    exit 1
}
Write-Host "Using Python $($python.Version) ($($python.Exe) $($python.Args -join ' '))"

$venvPython = ".\.venv\Scripts\python.exe"
if ((Test-Path ".\.venv") -and -not (Test-Path $venvPython)) {
    Write-Host "Removing an incomplete .venv folder..."
    Remove-Item -Recurse -Force ".\.venv"
}
if (-not (Test-Path $venvPython)) {
    Write-Host "Creating virtual environment..."
    Invoke-Checked "Creating the virtual environment" { & $python.Exe @($python.Args) -m venv .venv }
    if (-not (Test-Path $venvPython)) {
        throw "The virtual environment was not created. Check that Python is fully installed, then run this script again."
    }
}

Write-Host "Installing dependencies and the local package..."
Invoke-Checked "Upgrading pip" { & $venvPython -m pip install --upgrade pip }
Invoke-Checked "Installing requirements.txt" { & $venvPython -m pip install -r requirements.txt }
Invoke-Checked "Installing requirements-ml.txt" { & $venvPython -m pip install -r requirements-ml.txt }
Invoke-Checked "Installing IOC Nexus" { & $venvPython -m pip install -e . }

Write-Host "Verifying package import..."
Invoke-Checked "Importing ioc_nexus" { & $venvPython -c "import ioc_nexus; print('ioc_nexus installed successfully:', ioc_nexus.__version__)" }

Write-Host "Running automated tests..."
Invoke-Checked "The tests" { & $venvPython -m pytest -p no:cacheprovider }

Write-Host "Setup complete." -ForegroundColor Green
Write-Host "Next: .\download_attack_data.ps1 then .\train_ml_model.ps1"
