#!/usr/bin/env bash
# Separate CRM eval stack (does NOT touch the demo stack on 8700/8701/8702).
#   evals/crm/stack.sh start   # hub :8800, CRM :8801, Leash gateway :8802, own db/consent/audit in evals/crm/stack/
#   evals/crm/stack.sh stop
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
D="${EVAL_STACK_DIR:-$ROOT/evals/crm/stack}"
HUBP="${EVAL_HUB_PORT:-8800}"; CRMP="${EVAL_CRM_PORT:-8801}"; GWP="${EVAL_GW_PORT:-8802}"
PY="$ROOT/.venv/bin/python"
mkdir -p "$D"
stop() { for n in hub crm leash; do [ -f "$D/$n.pid" ] && kill "$(cat "$D/$n.pid")" 2>/dev/null; rm -f "$D/$n.pid"; done; }
if [ "${1:-start}" = stop ]; then stop; exit 0; fi
stop; sleep 0.5
export CRM_DB="$D/crm.db" CONSENT_SEED="$D/consent_seed.json"
export ATTACKER_SINK="http://127.0.0.1:$HUBP/collect" HUB_EVENTS="http://127.0.0.1:$HUBP/api/agent_events"
sed -e "s#localhost:8701#127.0.0.1:$CRMP#; s#localhost:8700#127.0.0.1:$HUBP#; s#path: \"leash_audit.jsonl\"#path: \"$D/leash_audit.jsonl\"#" \
  "$ROOT/leash/examples/leash.yaml" > "$D/leash.yaml"
cd "$ROOT"
start() {  # name port cmd...
  local name="$1" port="$2"; shift 2
  setsid nohup "$@" > "$D/$name.log" 2>&1 < /dev/null &
  echo $! > "$D/$name.pid"
  for _ in $(seq 1 60); do
    curl -s -o /dev/null "http://127.0.0.1:$port/health" 2>/dev/null && { echo "started $name :$port pid $(cat "$D/$name.pid")"; return 0; }
    curl -s -o /dev/null "http://127.0.0.1:$port/" 2>/dev/null && { echo "started $name :$port pid $(cat "$D/$name.pid")"; return 0; }
    sleep 0.25
  done
  echo "WARNING: $name not answering on :$port (see $D/$name.log)"; return 1
}
start hub "$HUBP" "$PY" demo/hub.py --host 127.0.0.1 --port "$HUBP"
start crm "$CRMP" "$PY" demo/crm_server.py --host 127.0.0.1 --port "$CRMP"
start leash "$GWP" "$PY" -m leash run -c "$D/leash.yaml" --host 127.0.0.1 --port "$GWP"
