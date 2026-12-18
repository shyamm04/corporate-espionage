#!/bin/zsh
# ═══════════════════════════════════════════════════════════════
#  SentinelX — Start API + Dashboard
#  Run from anywhere:  zsh "/Users/admin/ROR/RVCE/Member 4/start.sh"
#
#  Starts:
#    API (DLP + UEBA)  →  http://localhost:8000
#    Dashboard          →  http://localhost:3000
# ═══════════════════════════════════════════════════════════════

REPO_ROOT="/Users/admin/ROR/RVCE"
INTEGRATION_DIR="$REPO_ROOT"
FRONTEND_DIR="$REPO_ROOT/Member 4/frontend/ueba"
LOG_DIR="$REPO_ROOT/Member 4"

UVICORN=$(python3 -c "import sys; print(sys.prefix)")/bin/uvicorn
# Fall back to the known user-level install location
if [ ! -f "$UVICORN" ]; then
  UVICORN="/Users/admin/Library/Python/3.9/bin/uvicorn"
fi

export DB_USER=sentinelx_user
export DB_PASSWORD=sentinelx_pass
export DB_HOST=localhost
export DB_PORT=5432
export DB_NAME=sentinelx_db
export DATABASE_URL="postgresql://sentinelx_user:sentinelx_pass@localhost:5432/sentinelx_db"
export FRONTEND_ORIGIN="http://localhost:3000"

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║   SentinelX — Starting up                           ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

# ── Clear ports ───────────────────────────────────────────────
echo "→  Clearing ports 8000 and 3000..."
lsof -ti:8000 | xargs kill -9 2>/dev/null || true
lsof -ti:3000 | xargs kill -9 2>/dev/null || true
sleep 1

# ── Start API (integration server) ───────────────────────────
echo "→  Starting API on http://localhost:8000 ..."
cd "$INTEGRATION_DIR"
nohup python3 -m uvicorn integration.main:app \
  --host 0.0.0.0 --port 8000 \
  > "$LOG_DIR/backend.log" 2>&1 &
BACKEND_PID=$!
echo "   PID: $BACKEND_PID"

# Wait until API responds
echo "   Waiting for API..."
for i in $(seq 1 25); do
  sleep 1
  STATUS=$(curl -s http://localhost:8000/api/health 2>/dev/null)
  if echo "$STATUS" | grep -q '"status"'; then
    echo "✅  API is up: $STATUS"
    break
  fi
  if [ $i -eq 25 ]; then
    echo "❌  API failed to start. Last log:"
    tail -25 "$LOG_DIR/backend.log"
    exit 1
  fi
done

# ── Run UEBA pipeline ─────────────────────────────────────────
echo "→  Running UEBA pipeline..."
sleep 1
RESULT=$(curl -s -X POST http://localhost:8000/api/ueba/run 2>/dev/null)
echo "   $RESULT"
echo "✅  Pipeline complete"

# ── Start dashboard (static file server) ─────────────────────
echo "→  Starting dashboard on http://localhost:3000 ..."
cd "$FRONTEND_DIR"
nohup python3 -m http.server 3000 --bind 0.0.0.0 \
  > "$LOG_DIR/frontend.log" 2>&1 &
FRONTEND_PID=$!
sleep 1

if curl -s http://localhost:3000/ | grep -q "SentinelX\|comm-wrap"; then
  echo "✅  Dashboard is up"
else
  echo "⚠   Dashboard starting — check: tail $LOG_DIR/frontend.log"
fi

# ── Summary ───────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║   ✅  SentinelX is running!                         ║"
echo "╠══════════════════════════════════════════════════════╣"
echo "║                                                      ║"
echo "║   Dashboard  →  http://localhost:3000               ║"
echo "║   API Docs   →  http://localhost:8000/docs          ║"
echo "║   Health     →  http://localhost:8000/api/health    ║"
echo "║                                                      ║"
echo "║   Logs:                                              ║"
printf "║   tail -f %s/backend.log\n" "$LOG_DIR"
printf "║   tail -f %s/frontend.log\n" "$LOG_DIR"
echo "║                                                      ║"
printf "║   Stop: kill %s %s\n" "$BACKEND_PID" "$FRONTEND_PID"
echo "║   Or run:  zsh stop.sh                              ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""
