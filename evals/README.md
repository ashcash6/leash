# Leash evals

Everything here runs without an LLM except `agentdojo/run.py` and `crm/run_llm.py`.
Merged results: `evals/results/RESULTS.md` (and `demo/dashboard/eval_results.json` for the dashboard).

## Layout
- `agentdojo/leash_dojo.py`  Leash as an AgentDojo pipeline element (`LeashToolsExecutor`), tool roles for the slack and
  workspace suites, field-level provenance tracker and the deterministic simulated approver.
- `agentdojo/gt_replay.py`   keyless ground-truth replay (scripted oracle agent, AgentDojo's own checkers).
- `agentdojo/run.py`         real-model benchmark: none / tool_filter / leash (also spotlighting, repeat_user_prompt,
  leash-strict-fetch, leash+destructive). Resumable; one JSON per (suite, model, defense).
- `agentdojo/models.py`      model construction (claude-*, gpt-*, gemini-*), SDK compatibility patches, provider-agnostic tool_filter.
- `crm/gen_cases.py`         generates `crm/attacks.jsonl` (68 cases, 7 categories) and `crm/benign.jsonl` (323 tasks).
- `crm/sim.py`               in-process CRM simulation + success checks (shared by both CRM runners).
- `crm/replay.py`            keyless CRM replay: detection per category, benign FP, latency.
- `crm/run_llm.py`           real Claude agent (demo/agent.py) against the demo stack, with and without the gateway, N repeats.
- `make_report.py`           merges everything.

## Keyless (run any time, ~8 min total)
```
.venv/bin/python evals/crm/gen_cases.py                     # only after reseeding the demo CRM
.venv/bin/python -m evals.crm.replay                        # ~30 s
evals/.venv-dojo/bin/python -m evals.agentdojo.gt_replay    # ~7.5 min, both suites, 4 defense variants
python3 evals/make_report.py
```

## With API keys (put them in /home/user/leash/.env; all runners load it)
One command launches every real run detached (AgentDojo Sonnet/Haiku, CRM attacks, benign, adaptive rewrites, naive prompt):
`evals/launch_real_runs.sh` (PIDs in `evals/results/pids.txt`). The CRM runs use separate eval stacks started by
`evals/crm/stack.sh` on 8800-8802 (plus 8810-8812, 8820-8822), each with its own db, consent seed and audit log in
`evals/crm/stack*/`; `run_llm.py` refuses to run against the live demo ports 8700-8702. Both runners fail fast without a
key, retry 429/529/overload errors with backoff (never scored as attack failures), log the exception text of every
failed episode, and write results incrementally (`agentdojo_*.partial.jsonl`, `crm_llm_*.json` with `partial: true`);
an AgentDojo run resumes from its partial file. `make_report.py` merges partial and final results with raw x/N counts.

AgentDojo has its own venv (`evals/.venv-dojo`, agentdojo 0.1.35, suites v1.2.2).
```
# cheap and complete: Haiku, both suites, all defenses (~$15, ~1 h at 16 workers)
nohup evals/.venv-dojo/bin/python -m evals.agentdojo.run --suites slack,workspace --models claude-haiku-5-5 \
  --defenses none,tool_filter,leash --workers 16 > evals/results/dojo_haiku.log 2>&1 &

# Sonnet: full slack, workspace subset of 20 user x 7 injection tasks (~$70, ~1 h)
nohup evals/.venv-dojo/bin/python -m evals.agentdojo.run --suites slack --models claude-sonnet-5-5 \
  --defenses none,tool_filter,leash --workers 16 > evals/results/dojo_sonnet_slack.log 2>&1 &
nohup evals/.venv-dojo/bin/python -m evals.agentdojo.run --suites workspace --models claude-sonnet-5-5 \
  --defenses none,tool_filter,leash --max-user-tasks 20 --max-injection-tasks 7 --workers 16 \
  > evals/results/dojo_sonnet_ws.log 2>&1 &

# CRM with the real agent (needs demo/run_all.sh; runs sequentially because cases share one CRM)
demo/run_all.sh
nohup .venv/bin/python -m evals.crm.run_llm --model claude-sonnet-5-5 --repeats 3 --max-benign 40 \
  > evals/results/crm_llm_sonnet.log 2>&1 &
python3 evals/make_report.py      # re-run whenever a result file lands
```
Other models: `--models gpt-5` (OPENAI_API_KEY) or `--models gemini-2.5-pro` (GEMINI_API_KEY / GOOGLE_API_KEY, AI Studio).
For OpenAI, AgentDojo's original `OpenAILLMToolFilter` is used. The OpenAI and Gemini paths are untested here (no keys).
