#!/usr/bin/env bash
set -u

APP_DIR="$HOME/slopshield"
LOG="$APP_DIR/watchdog.log"
cd "$APP_DIR" || exit 1

ts() { date '+%Y-%m-%d %H:%M:%S'; }

# Rotate watchdog.log if larger than 64KB
if [ -f "$LOG" ] && [ "$(wc -c < "$LOG")" -gt 65536 ]; then
  tail -n 100 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
fi

# 1. Watchdog: uvicorn web/API server on 127.0.0.1:8765
if ! curl -sf --max-time 4 http://127.0.0.1:8765/api/health > /dev/null 2>&1; then
  echo "[$(ts)] uvicorn health check failed — restarting..." >> "$LOG"
  pkill -f '[u]vicorn app.main:app --host 127.0.0.1 --port 8765' || true
  sleep 1
  nohup "$APP_DIR/.venv/bin/uvicorn" app.main:app --host 127.0.0.1 --port 8765 >> "$APP_DIR/server.log" 2>&1 < /dev/null &
  sleep 2
  if curl -sf --max-time 4 http://127.0.0.1:8765/api/health > /dev/null 2>&1; then
    echo "[$(ts)] uvicorn recovered OK" >> "$LOG"
  else
    echo "[$(ts)] uvicorn restart attempted (still warming)" >> "$LOG"
  fi
fi

# 2. Watchdog: Fetch.ai ASI:One uAgent on port 8766
if ! pgrep -f '[a]gent\.fetch_agent' > /dev/null 2>&1; then
  echo "[$(ts)] fetch_agent not running — restarting..." >> "$LOG"
  nohup "$APP_DIR/.venv/bin/python" -u -m agent.fetch_agent >> "$APP_DIR/agent.log" 2>&1 < /dev/null &
  sleep 2
  echo "[$(ts)] fetch_agent restart triggered" >> "$LOG"
fi

# 3. Monitor cloudflared without touching it while alive (preserves quick-tunnel URL)
if ! pgrep -f '[c]loudflared tunnel' > /dev/null 2>&1; then
  echo "[$(ts)] WARNING: cloudflared tunnel process is not running!" >> "$LOG"
fi
