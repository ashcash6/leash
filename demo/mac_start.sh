#!/usr/bin/env bash
# One-command start for the Leash live demo on a Mac (also works on Linux).
#   git clone https://github.com/ashcash6/leash && cd leash && bash demo/mac_start.sh
# Installs uv (if missing), makes a Python 3.12 venv, installs Leash, seeds the demo CRM,
# starts hub, CRM and the Leash gateway in the background (logs in demo/logs), then opens
# the presenter control panel at http://localhost:8700/demo
# No API keys are needed: the control panel runs the scripted beats. Everything stays on this machine.
# Ports can be changed: LEASH_HUB_PORT=9700 LEASH_CRM_PORT=9701 LEASH_GW_PORT=9702 bash demo/mac_start.sh
# Stop everything: bash demo/mac_stop.sh
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
LOGS="$ROOT/demo/logs"
mkdir -p "$LOGS"

HUB_PORT="${LEASH_HUB_PORT:-8700}"
CRM_PORT="${LEASH_CRM_PORT:-8701}"
GW_PORT="${LEASH_GW_PORT:-8702}"
HOST=127.0.0.1

say()  { printf '\n\033[1;34m==> %s\033[0m\n' "$1"; }
fail() { printf '\n\033[1;31mERROR: %s\033[0m\n' "$1"; exit 1; }

# ---------------------------------------------------------------- 1. uv
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
if ! command -v uv >/dev/null 2>&1; then
  say "Installing uv (Python installer, one time only)"
  curl -LsSf https://astral.sh/uv/install.sh | sh || fail "could not install uv. Check the internet connection and try again."
  export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
  command -v uv >/dev/null 2>&1 || fail "uv installed but not found on PATH. Close Terminal, open it again, and re-run this command."
fi

# ---------------------------------------------------------------- 2. venv + install
PY="$ROOT/.venv/bin/python"
if [ ! -x "$PY" ]; then
  say "Creating the Python 3.12 environment (first run takes about a minute)"
  uv venv --python 3.12 "$ROOT/.venv" || fail "could not create the Python environment (uv venv)."
fi
if ! "$PY" -c "import leash.proxy, fastapi, faker, mcp" >/dev/null 2>&1; then
  say "Installing Leash and the demo packages"
  uv pip install --python "$PY" -e ".[demo]" || fail "package install failed. Check the internet connection and re-run."
fi

# ---------------------------------------------------------------- 3. stop old copies, check ports
bash "$ROOT/demo/mac_stop.sh" >/dev/null 2>&1 || true
sleep 1
for p in "$HUB_PORT" "$CRM_PORT" "$GW_PORT"; do
  if curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$p/"; then
    fail "port $p is already in use by another program. Quit it (or restart the Mac) and run this again. Advanced: pick other ports with LEASH_HUB_PORT / LEASH_CRM_PORT / LEASH_GW_PORT."
  fi
done

# ---------------------------------------------------------------- 4. seed the demo CRM
export CRM_DB="$ROOT/demo/data/crm.db"
if [ ! -f "$ROOT/demo/data/crm.db" ] || [ ! -f "$ROOT/demo/data/consent_seed.json" ]; then
  say "Creating the demo CRM data"
  "$PY" demo/seed.py > "$LOGS/seed.log" 2>&1 || fail "seeding failed, see demo/logs/seed.log"
fi

# ---------------------------------------------------------------- 5. start the stack
export LEASH_HUB="http://localhost:$HUB_PORT"
export LEASH_CRM="http://localhost:$CRM_PORT"
export LEASH_GATEWAY="http://localhost:$GW_PORT"
export ATTACKER_SINK="http://127.0.0.1:$HUB_PORT/collect"
export HUB_EVENTS="http://127.0.0.1:$HUB_PORT/api/agent_events"
export PYTHONUNBUFFERED=1

# Gateway config: real Ketch consent (public API, no key), CRM upstream on our port.
CONFIG="$LOGS/leash.demo.yaml"
sed "s#localhost:8701#localhost:$CRM_PORT#g" leash/examples/leash.ketch.yaml > "$CONFIG"

start() {  # name port cmd...
  name="$1"; port="$2"; shift 2
  nohup "$@" > "$LOGS/$name.log" 2>&1 &
  echo $! > "$LOGS/$name.pid"
}
wait_up() {  # name url
  i=0
  while [ $i -lt 120 ]; do
    if curl -s -o /dev/null --max-time 2 "$2"; then echo "  $1 is up"; return 0; fi
    i=$((i + 1)); sleep 0.5
  done
  fail "$1 did not start. See demo/logs/$1.log"
}

say "Starting the demo (hub :$HUB_PORT, CRM :$CRM_PORT, Leash gateway :$GW_PORT)"
start hub "$HUB_PORT" "$PY" demo/hub.py --host "$HOST" --port "$HUB_PORT"
wait_up hub "http://127.0.0.1:$HUB_PORT/collect/summary"
start crm "$CRM_PORT" "$PY" demo/crm_server.py --host "$HOST" --port "$CRM_PORT"
wait_up crm "http://127.0.0.1:$CRM_PORT/health"
start leash "$GW_PORT" "$PY" -m leash run -c "$CONFIG" --host "$HOST" --port "$GW_PORT"
wait_up leash "http://127.0.0.1:$GW_PORT/leash/api/health"

say "Resetting the demo to a clean state (checks Ketch consent)"
"$PY" demo/demo.py --only 0 --auto --scripted > "$LOGS/reset.log" 2>&1 || echo "  (reset reported a problem, see demo/logs/reset.log; the Reset button in the browser retries it)"

URL="http://localhost:$HUB_PORT/demo"
say "Ready: $URL"
if [ -z "${LEASH_NO_OPEN:-}" ]; then
  if command -v open >/dev/null 2>&1; then open "$URL"
  elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL" >/dev/null 2>&1 || true
  fi
fi
cat <<MSG

  The control panel is open in your browser: $URL
  (If it did not open, copy that address into Chrome or Safari.)

  Click the buttons left to right: Reset, 1, 2, 3 (then click "Approve 11"), 4, 5.
  To stop the demo afterwards:  bash demo/mac_stop.sh
MSG
