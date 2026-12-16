#!/usr/bin/env bash
set -e
cd "$HOME/slopshield"

pkill -f 'uvicorn app.main:app --host 127.0.0.1 --port 8765' || true
pkill -f 'cloudflared tunnel --url http://127.0.0.1:8765' || true
sleep 1

nohup "$HOME/bin/cloudflared" tunnel --url http://127.0.0.1:8765 --no-autoupdate > tunnel.log 2>&1 < /dev/null &

TUNNEL_URL=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
  sleep 1
  TUNNEL_URL=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' tunnel.log | head -n 1 || true)
  if [ -n "$TUNNEL_URL" ]; then
    break
  fi
done

if [ -n "$TUNNEL_URL" ]; then
  if grep -q '^PUBLIC_BASE_URL=' .env 2>/dev/null; then
    sed -i "s|^PUBLIC_BASE_URL=.*|PUBLIC_BASE_URL=$TUNNEL_URL|" .env
  else
    echo "PUBLIC_BASE_URL=$TUNNEL_URL" >> .env
  fi
fi

nohup .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8765 > server.log 2>&1 < /dev/null &
sleep 2

echo "TUNNEL_URL=$TUNNEL_URL"
curl -s http://127.0.0.1:8765/api/health
echo ""
