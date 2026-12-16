#!/usr/bin/env bash
set -e
cd "$HOME/slopshield"
python3 - <<'PY'
import sqlite3
conn = sqlite3.connect("slopshield.db")
conn.execute("DELETE FROM scans WHERE scan_id IN ('demo-santa', 'demo-santa-fixed')")
conn.commit()
conn.close()
PY
pkill -f '[u]vicorn app.main:app --host 127.0.0.1 --port 8765' || true
sleep 1
nohup .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8765 > server.log 2>&1 < /dev/null &
sleep 2
curl -s http://127.0.0.1:8765/api/health
echo ""
