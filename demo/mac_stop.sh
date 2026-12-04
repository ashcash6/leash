#!/usr/bin/env bash
# Stop the Leash demo started by demo/mac_start.sh (or demo/run_all.sh).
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
echo "Leash demo stopped."
exit 0
