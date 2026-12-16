#!/usr/bin/env bash
set -u
APP_DIR="$HOME/slopshield"
cd "$APP_DIR" || exit 1

pkill -f '[n]okey@localhost.run' || true
pkill -f '[s]erveo.net' || true
sleep 1

rm -f "$APP_DIR/lhr.log"
# Keep stdin open via tail -f /dev/null so ssh reverse tunnel stays alive indefinitely in background
setsid bash -c 'tail -f /dev/null | ssh -o StrictHostKeyChecking=no -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes -T -R 80:127.0.0.1:8765 nokey@localhost.run' > "$APP_DIR/lhr.log" 2>&1 < /dev/null &
sleep 6
URL=$(grep -oE 'https://[a-z0-9-]+\.lhr\.life' "$APP_DIR/lhr.log" | head -n 1 || true)
echo "LHR_URL=$URL"
pgrep -af '[n]okey@localhost.run' || true
if [ -z "$URL" ]; then
  tail -n 15 "$APP_DIR/lhr.log"
fi
