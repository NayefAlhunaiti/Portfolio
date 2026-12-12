$ErrorActionPreference = "Stop"
if (-not (Test-Path ".\.venv\Scripts\python.exe")) {
    Write-Error "Virtual environment not found. Run .\setup_windows.ps1 first."
}
if (-not (Test-Path ".\data\attack\uwf_prepared.csv.gz")) {
    Write-Error "Training data not found. Run .\download_attack_data.ps1 first."
}
.\.venv\Scripts\python.exe -m ioc_nexus.ml_pipeline `
    --dataset data\attack\uwf_prepared.csv.gz `
    --output-dir artifacts\ml
Write-Host "ATT&CK tactic model and metrics created in artifacts\ml" -ForegroundColor Green
