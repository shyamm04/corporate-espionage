#!/usr/bin/env bash
# SentinelX — start the combined server on port 8000
# Usage: ./run_server.sh
set -e

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"

export DB_USER=sentinelx_user
export DB_PASSWORD=sentinelx_pass
export DB_HOST=localhost
export DB_PORT=5432
export DB_NAME=sentinelx_db
export DATABASE_URL="postgresql://sentinelx_user:sentinelx_pass@localhost:5432/sentinelx_db"
export FRONTEND_ORIGIN="http://localhost:3000"

cd "$REPO_ROOT"
python -m uvicorn integration.main:app --host 0.0.0.0 --port 8000 --reload
