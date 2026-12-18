#!/bin/zsh
# Stop SentinelX (API + Dashboard)
echo "Stopping SentinelX..."
lsof -ti:8000 | xargs kill -9 2>/dev/null && echo "✅  API stopped (port 8000)" || echo "   API was not running"
lsof -ti:3000 | xargs kill -9 2>/dev/null && echo "✅  Dashboard stopped (port 3000)" || echo "   Dashboard was not running"
echo "Done."
