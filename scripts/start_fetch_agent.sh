#!/usr/bin/env bash
set -e
cd "$HOME/slopshield"

sed -i 's|^FETCH_AGENT_PORT=.*|FETCH_AGENT_PORT=8766|' .env
if grep -q '^FETCH_AGENT_SEED=slopshield-v1-change-me$' .env; then
  NEW_SEED=$(python3 -c 'import secrets; print("slopshield-eric-" + secrets.token_hex(12))')
  sed -i "s|^FETCH_AGENT_SEED=.*|FETCH_AGENT_SEED=$NEW_SEED|" .env
fi

pkill -f '[p]ython -u -m agent.fetch_agent' || true
sleep 1
nohup .venv/bin/python -u -m agent.fetch_agent > agent.log 2>&1 < /dev/null &
sleep 5
cat agent.log | head -n 25
ps aux | grep '[f]etch_agent' || true
