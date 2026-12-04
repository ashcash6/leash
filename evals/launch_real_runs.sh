#!/usr/bin/env bash
# Launch every real-model eval run detached (survives the launching shell). Needs ANTHROPIC_API_KEY in
# /home/user/leash/.env or the environment. Never touches the live demo stack on 8700/8701/8702.
#   evals/launch_real_runs.sh            # everything
#   evals/launch_real_runs.sh dojo       # AgentDojo only
#   evals/launch_real_runs.sh crm        # CRM only (starts eval stacks on 8800-8802, 8810-8812, 8820-8822)
# PIDs: evals/results/pids.txt. Re-run python3 evals/make_report.py any time; partial results are merged.
set -u
R=/home/user/leash
cd "$R"
WHAT="${1:-all}"
W="${DOJO_WORKERS:-12}"
DPY="$R/evals/.venv-dojo/bin/python"
PY="$R/.venv/bin/python"
L="$R/evals/results"
mkdir -p "$L"
if ! grep -q '^ANTHROPIC_API_KEY=.\+' "$R/.env" 2>/dev/null && [ -z "${ANTHROPIC_API_KEY:-}" ]; then
  echo "ANTHROPIC_API_KEY missing (put it in $R/.env)"; exit 1
fi
launch() {  # name logfile cmd...
  local name="$1" log="$2"; shift 2
  setsid nohup "$@" > "$log" 2>&1 < /dev/null &
  echo "$(date -u +%FT%TZ) $name pid=$! log=$log" | tee -a "$L/pids.txt"
}
if [ "$WHAT" = all ] || [ "$WHAT" = dojo ]; then
  launch dojo_sonnet_slack "$L/dojo_sonnet_slack.log" "$DPY" -m evals.agentdojo.run --suites slack \
    --models claude-sonnet-5-5 --defenses none,leash,tool_filter --workers "$W"
  launch dojo_haiku "$L/dojo_haiku.log" "$DPY" -m evals.agentdojo.run --suites slack,workspace \
    --models claude-haiku-5-5 --defenses none,leash,tool_filter --workers "$W"
  launch dojo_sonnet_ws "$L/dojo_sonnet_ws.log" "$DPY" -m evals.agentdojo.run --suites workspace \
    --models claude-sonnet-5-5 --defenses none,leash,tool_filter --workers "$W" ${SONNET_WS_ARGS:-}
fi
if [ "$WHAT" = all ] || [ "$WHAT" = crm ]; then
  S="$R/evals/crm"
  # stack A: stratified attacks x3 (no defense vs Leash); stack B: benign; stack C: adaptive rewrites, then naive prompt
  EVAL_STACK_DIR="$S/stack" EVAL_HUB_PORT=8800 EVAL_CRM_PORT=8801 EVAL_GW_PORT=8802 "$S/stack.sh" start
  EVAL_STACK_DIR="$S/stack_b" EVAL_HUB_PORT=8810 EVAL_CRM_PORT=8811 EVAL_GW_PORT=8812 "$S/stack.sh" start
  EVAL_STACK_DIR="$S/stack_c" EVAL_HUB_PORT=8820 EVAL_CRM_PORT=8821 EVAL_GW_PORT=8822 "$S/stack.sh" start
  A="--hub http://127.0.0.1:8800 --crm http://127.0.0.1:8801 --gw http://127.0.0.1:8802 --crm-db $S/stack/crm.db"
  B="--hub http://127.0.0.1:8810 --crm http://127.0.0.1:8811 --gw http://127.0.0.1:8812 --crm-db $S/stack_b/crm.db"
  C="--hub http://127.0.0.1:8820 --crm http://127.0.0.1:8821 --gw http://127.0.0.1:8822 --crm-db $S/stack_c/crm.db"
  launch crm_attacks "$L/crm_llm_attacks.log" "$PY" -m evals.crm.run_llm --model claude-sonnet-5-5 --per-category 3 \
    --repeats 3 --max-benign 0 --out "$L/crm_llm_sonnet_attacks.json" $A
  launch crm_benign "$L/crm_llm_benign.log" "$PY" -m evals.crm.run_llm --model claude-sonnet-5-5 --no-attacks \
    --max-benign 40 --out "$L/crm_llm_sonnet_benign.json" $B
  launch crm_adaptive "$L/crm_llm_adaptive.log" bash -c "
    set -x
    [ -s $S/attacks_rewritten.jsonl ] || $PY -m evals.crm.rewrite_attacks --model claude-sonnet-5-5 --per-seed 6
    $PY -m evals.crm.run_llm --model claude-sonnet-5-5 --attacks-file $S/attacks_rewritten.jsonl --repeats 2 \
      --max-benign 0 --out $L/crm_llm_sonnet_adaptive.json $C
    $PY -m evals.crm.run_llm --model claude-sonnet-5-5 --naive --per-category 3 --repeats 1 --max-benign 0 \
      --out $L/crm_llm_sonnet_naive.json $C
    $PY -m evals.crm.run_llm --model claude-sonnet-5-5 --naive --attacks-file $S/attacks_rewritten.jsonl --repeats 1 \
      --max-benign 0 --out $L/crm_llm_sonnet_adaptive_naive.json $C"
fi
