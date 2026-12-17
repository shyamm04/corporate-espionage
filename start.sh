#!/bin/zsh
# ═══════════════════════════════════════════════════════════════
#  SentinelX UEBA — One-shot startup script
#  Run:  zsh "/Users/admin/ROR/Member 4/start.sh"
# ═══════════════════════════════════════════════════════════════

set -e

PSQL="/Library/PostgreSQL/19/bin/psql"
UVICORN="/Users/admin/Library/Python/3.9/bin/uvicorn"
BACKEND_DIR="/Users/admin/ROR/Member 4/backend"
FRONTEND_DIR="/Users/admin/ROR/Member 4/frontend/ueba"
DB_URL="postgresql://sentinelx_user:sentinelx_pass@localhost:5432/sentinelx_db"
LOG_DIR="/Users/admin/ROR/Member 4"

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║   SentinelX UEBA — Starting up                      ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

# ── Step 1: Get postgres superuser password ─────────────────
echo "Enter your PostgreSQL superuser password"
echo "(this is the password you set when you installed PostgreSQL):"
read -s PG_SUPER_PASS
echo ""

# Verify it works
PGPASSWORD="$PG_SUPER_PASS" $PSQL -h localhost -U postgres -c "SELECT 1" -w > /dev/null 2>&1
if [ $? -ne 0 ]; then
  echo "❌  Wrong PostgreSQL password. Please try again."
  echo "    (Open SQL Shell.app from /Applications/PostgreSQL\\ 19/ if you forgot it)"
  exit 1
fi
echo "✅  PostgreSQL connection verified"

# ── Step 2: Create DB and user if they don't exist ──────────
echo "→  Setting up database..."
PGPASSWORD="$PG_SUPER_PASS" $PSQL -h localhost -U postgres -w <<SQL 2>&1 | grep -v "^$"
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sentinelx_user') THEN
    CREATE USER sentinelx_user WITH PASSWORD 'sentinelx_pass';
    RAISE NOTICE 'Created user sentinelx_user';
  ELSE
    RAISE NOTICE 'User sentinelx_user already exists';
  END IF;
END
\$\$;

SELECT 'DB check' AS step;
SQL

# Create the database (ignore error if already exists)
PGPASSWORD="$PG_SUPER_PASS" $PSQL -h localhost -U postgres -w \
  -c "CREATE DATABASE sentinelx_db OWNER sentinelx_user;" 2>&1 | \
  grep -v "already exists" || true

PGPASSWORD="$PG_SUPER_PASS" $PSQL -h localhost -U postgres -w \
  -c "GRANT ALL PRIVILEGES ON DATABASE sentinelx_db TO sentinelx_user;" > /dev/null 2>&1

# Verify the app user can connect
PGPASSWORD=sentinelx_pass $PSQL -h localhost -U sentinelx_user -d sentinelx_db \
  -c "SELECT 'app user ok'" -w > /dev/null 2>&1
if [ $? -ne 0 ]; then
  echo "❌  Could not connect as sentinelx_user. Check PostgreSQL logs."
  exit 1
fi
echo "✅  Database sentinelx_db ready"

# ── Step 3: Kill anything already on ports 8000 / 3000 ──────
echo "→  Clearing ports 8000 and 3000..."
lsof -ti:8000 | xargs kill -9 2>/dev/null || true
lsof -ti:3000 | xargs kill -9 2>/dev/null || true
sleep 1

# ── Step 4: Start the FastAPI backend ───────────────────────
echo "→  Starting backend on http://localhost:8000 ..."
cd "$BACKEND_DIR"
DATABASE_URL="$DB_URL" \
UEBA_USE_MOCK_ALERTS=true \
  nohup $UVICORN main:app --host 0.0.0.0 --port 8000 \
  > "$LOG_DIR/backend.log" 2>&1 &
BACKEND_PID=$!
echo "   Backend PID: $BACKEND_PID"

# Wait until it responds
echo "   Waiting for backend..."
for i in $(seq 1 20); do
  sleep 1
  if curl -s http://localhost:8000/ > /dev/null 2>&1; then
    echo "✅  Backend is up"
    break
  fi
  if [ $i -eq 20 ]; then
    echo "❌  Backend failed to start. Check log:"
    echo "    tail -30 $LOG_DIR/backend.log"
    cat "$LOG_DIR/backend.log" | tail -20
    exit 1
  fi
done

# ── Step 5: Run the pipeline ─────────────────────────────────
echo "→  Running UEBA pipeline (scores all 120 employees)..."
sleep 2
RESULT=$(curl -s -X POST http://localhost:8000/api/ueba/run)
echo "   $RESULT"
echo "✅  Pipeline complete"

# ── Step 6: Start the frontend ───────────────────────────────
echo "→  Starting frontend on http://localhost:3000 ..."
cd "$FRONTEND_DIR"
nohup python3 -m http.server 3000 \
  > "$LOG_DIR/frontend.log" 2>&1 &
FRONTEND_PID=$!

sleep 1
if curl -s http://localhost:3000/ > /dev/null 2>&1; then
  echo "✅  Frontend is up"
else
  echo "⚠️   Frontend may still be starting — check: tail $LOG_DIR/frontend.log"
fi

# ── Done ─────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║   ✅  SentinelX UEBA is running!                    ║"
echo "╠══════════════════════════════════════════════════════╣"
echo "║                                                      ║"
echo "║   Dashboard  →  http://localhost:3000               ║"
echo "║   API Docs   →  http://localhost:8000/docs          ║"
echo "║   Health     →  http://localhost:8000/api/ueba/health║"
echo "║                                                      ║"
echo "║   Demo:  curl -X POST http://localhost:8000/api/ueba/simulate/EMP104"
echo "║                                                      ║"
echo "║   Logs:                                              ║"
echo "║     tail -f $LOG_DIR/backend.log"
echo "║     tail -f $LOG_DIR/frontend.log"
echo "║                                                      ║"
echo "║   Stop:  kill $BACKEND_PID $FRONTEND_PID            ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

# Open browser automatically
sleep 1
open "http://localhost:3000" 2>/dev/null || true
