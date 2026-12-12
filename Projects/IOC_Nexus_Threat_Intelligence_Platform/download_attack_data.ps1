$ErrorActionPreference = "Stop"
# Downloads the MITRE ATT&CK labelled UWF-ZeekData22 dataset (parquet) and builds
# the deduplicated training file data\attack\uwf_prepared.csv.gz.
# Add more releases with extra --dataset arguments, for example:
#   --dataset UWF-ZeekData22 --dataset UWF-ZeekDataFall22
if (-not (Test-Path ".\.venv\Scripts\python.exe")) {
    Write-Error "Virtual environment not found. Run .\setup_windows.ps1 first."
}
.\.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
.\.venv\Scripts\python.exe -m ioc_nexus.attack_dataset download --dataset UWF-ZeekData22 --format parquet
.\.venv\Scripts\python.exe -m ioc_nexus.attack_dataset prepare
Write-Host ""
Write-Host "Prepared training data: data\attack\uwf_prepared.csv.gz" -ForegroundColor Green
Write-Host "Class counts: data\attack\uwf_prepared_summary.json"
