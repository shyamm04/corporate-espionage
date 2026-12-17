# SentinelX — start the combined server on port 8000 (PowerShell)
# Usage: .\run_server.ps1
$env:DB_USER      = "sentinelx_user"
$env:DB_PASSWORD  = "sentinelx_pass"
$env:DB_HOST      = "localhost"
$env:DB_PORT      = "5432"
$env:DB_NAME      = "sentinelx_db"
$env:DATABASE_URL = "postgresql://sentinelx_user:sentinelx_pass@localhost:5432/sentinelx_db"
$env:FRONTEND_ORIGIN = "http://localhost:3000"

$repoRoot = Split-Path -Parent $PSCommandPath
Set-Location $repoRoot
python -m uvicorn integration.main:app --host 0.0.0.0 --port 8000 --reload
