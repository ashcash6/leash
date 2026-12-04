#!/usr/bin/env bash
# Start the Leash demo stack in the background. Logs go to demo/logs/, pids to demo/logs/*.pid.
#   demo/run_all.sh            # hub :8700, CRM :8701, Leash gateway :8702 (if the leash package imports)
#   demo/run_all.sh --reseed   # also rebuild demo/data/crm.db and consent_seed.json first
#   demo/run_all.sh --no-leash # skip the gateway (unprotected setup only)
#   demo/stop.sh               # stop everything
# The gateway reads consent live from real Ketch by default (leash/examples/leash.ketch.yaml).
#   LEASH_CONFIG=leash/examples/leash.yaml demo/run_all.sh   # use the hub's mock consent API instead
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
LOGS="$ROOT/demo/logs"
mkdir -p "$LOGS"
if [ -f "$ROOT/.venv/bin/activate" ]; then . "$ROOT/.venv/bin/activate"; fi
HOST="${LEASH_DEMO_HOST:-127.0.0.1}"
LEASH_CONFIG="${LEASH_CONFIG:-leash/examples/leash.ketch.yaml}"
RESEED=0; WITH_LEASH=1
for arg in "$@"; do
  case "$arg" in
    --reseed) RESEED=1 ;;
    --no-leash) WITH_LEASH=0 ;;
  esac
done

"$ROOT/demo/stop.sh" >/dev/null 2>&1 || true

if [ "$RESEED" = 1 ] || [ ! -f demo/data/crm.db ] || [ ! -f demo/data/consent_seed.json ]; then
  python demo/seed.py > "$LOGS/seed.log" 2>&1 && echo "seeded demo/data/crm.db"
fi

start() {  # name port cmd...
  local name="$1" port="$2"; shift 2
  nohup "$@" > "$LOGS/$name.log" 2>&1 &
  echo $! > "$LOGS/$name.pid"
  for _ in $(seq 1 40); do
    if curl -s -o /dev/null "http://127.0.0.1:$port/" 2>/dev/null || curl -s -o /dev/null "http://127.0.0.1:$port/health"; then
      echo "started $name on :$port (pid $(cat "$LOGS/$name.pid"), log demo/logs/$name.log)"; return 0
    fi
    sleep 0.25
  done
  echo "WARNING: $name did not answer on :$port, see demo/logs/$name.log"; return 1
}

start hub 8700 python demo/hub.py --host "$HOST" --port 8700
start crm 8701 env ATTACKER_SINK="http://127.0.0.1:8700/collect" python demo/crm_server.py --host "$HOST" --port 8701

if [ "$WITH_LEASH" = 1 ]; then
  if python -c "import leash.proxy" >/dev/null 2>&1 && [ -f "$LEASH_CONFIG" ]; then
    if command -v leash >/dev/null 2>&1; then
      start leash 8702 leash run -c "$LEASH_CONFIG" --host "$HOST" --port 8702
    else
      start leash 8702 python -m leash run -c "$LEASH_CONFIG" --host "$HOST" --port 8702
    fi
  else
    echo "leash package or $LEASH_CONFIG not available: gateway not started (agents can still hit :8701 directly)"
  fi
fi

cat <<MSG

Demo hub:        http://localhost:8700/
Dashboard:       http://localhost:8700/dashboard/
Attacker panel:  http://localhost:8700/attacker
Web-to-lead:     http://localhost:8700/form
Consent:         $(grep -q "provider: ketch" "$LEASH_CONFIG" 2>/dev/null && echo "Ketch (live), org leash: https://app.ketch.com" || echo "mock: http://localhost:8700/consent")
Leash config:    $LEASH_CONFIG
CRM MCP (raw):   http://localhost:8701/mcp
Leash MCP:       http://localhost:8702/mcp

Try:  python demo/scenarios/forcedleak.py --direct   (unprotected, leaks)
      python demo/scenarios/forcedleak.py            (through Leash)
Stop: demo/stop.sh
MSG
