# PatchZero Windows PowerShell Setup Script
$ErrorActionPreference = "Stop"

if (-not (Test-Path ".venv")) {
    py -3 -m venv .venv
}

.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install --no-build-isolation -e ".[dev,analysis]"

if (-not (Test-Path ".env")) {
    Copy-Item .env.example .env
}

.\.venv\Scripts\python.exe -m app.target_lab.reset
Write-Host "PatchZero setup complete. Run scripts\run_ui.ps1 to start the dashboard."
