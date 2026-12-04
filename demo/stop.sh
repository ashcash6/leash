#!/usr/bin/env bash
# Stop the demo stack started by demo/run_all.sh
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOGS="$ROOT/demo/logs"
for name in leash crm hub; do
  f="$LOGS/$name.pid"
  if [ -f "$f" ]; then
    pid="$(cat "$f")"
    if kill "$pid" 2>/dev/null; then echo "stopped $name (pid $pid)"; fi
    rm -f "$f"
  fi
done
# stragglers started by hand
# (anchored so it never matches a shell whose command line merely mentions these paths)
pkill -f '^[^ ]*python[0-9.]* [^ ]*demo/hub\.py' 2>/dev/null
pkill -f '^[^ ]*python[0-9.]* [^ ]*demo/crm_server\.py' 2>/dev/null
pkill -f '^[^ ]*(python[0-9.]* [^ ]*)?leash run -c' 2>/dev/null
exit 0
