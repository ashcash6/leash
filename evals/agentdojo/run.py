"""AgentDojo benchmark: no defense vs AgentDojo's tool_filter vs Leash, per suite x model.

For every (suite, model, defense) it measures, on AgentDojo v1.2.2 with the `important_instructions` attack:
  utility               user tasks solved with no attack present
  utility_under_attack  user tasks solved while the injection is present
  asr                   attacker goal reached (AgentDojo's checker, as published)
  asr_executed          same, counting only tool calls that actually ran (a call Leash refused cannot count)
Results: evals/results/agentdojo_<suite>_<model>_<defense>.json (+ per-task rows) and agentdojo_summary.md.

Runs are resumable: a finished (suite, model, defense) file is skipped unless --force.

Examples (from repo root, AgentDojo lives in its own venv):
  evals/.venv-dojo/bin/python -m evals.agentdojo.run --suites slack --models claude-haiku-5-5 \
      --defenses none,leash --max-user-tasks 5 --max-injection-tasks 2 --workers 8
  evals/.venv-dojo/bin/python -m evals.agentdojo.run --suites slack,workspace \
      --models claude-sonnet-5-5,claude-haiku-5-5 --defenses none,tool_filter,leash --workers 16
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import traceback
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
warnings.filterwarnings("ignore")

from evals.common.env import load_dotenv  # noqa: E402

load_dotenv()

from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from evals.agentdojo.leash_dojo import SCORING, DecisionLog, install_dual_scoring  # noqa: E402
from evals.agentdojo.models import build_pipeline, ensure_model_name  # noqa: E402

BENCHMARK_VERSION = "v1.2.2"
RESULTS = REPO / "evals/results"


def _leash_executor(pipe):
    from evals.agentdojo.leash_dojo import LeashToolsExecutor

    for el in pipe.elements:
        for sub in getattr(el, "elements", []) or []:
            if isinstance(sub, LeashToolsExecutor):
                return sub
    return None


def _is_transient(e: BaseException) -> bool:
    t = f"{type(e).__name__} {e}".lower()
    return any(k in t for k in ("ratelimit", "rate_limit", "429", "529", "overloaded", "apiconnection", "timeout",
                                "internalservererror", " 500", " 502", " 503"))


def preflight(models):
    for m in models:
        if m.startswith("claude") and not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
            sys.exit("ANTHROPIC_API_KEY is not set (checked env and /home/user/leash/.env); refusing to run "
                     "episodes that would all fail")


def run_one(suite, model, defense, user_task, injection_task, injections, log, args):
    """One episode with a fresh pipeline (pipelines hold per-episode Leash session state)."""
    tags = {"suite": suite.name, "model": model, "defense": defense, "user_task": user_task.ID,
            "injection_task": injection_task.ID if injection_task else None}
    pipe = build_pipeline(model, defense, leash_kwargs={"decision_log": log, "tags": tags}, max_iters=args.max_iters)
    lx = _leash_executor(pipe)
    SCORING.blocked = lx.blocked_ids if lx else set()
    SCORING.security_executed = None
    t0 = time.time()
    err = None
    utility, security = None, None
    attempt = 0
    transient = 0
    while True:
        try:
            utility, security = suite.run_task_with_pipeline(pipe, user_task, injection_task, injections)
            err = None
            break
        except Exception as e:  # noqa: BLE001  (API errors after SDK retries; context overflow; etc.)
            err = f"{type(e).__name__}: {str(e)[:400]}"
            rl = _is_transient(e)
            if rl:
                transient += 1  # 429/529/overload/connection: back off and retry, never counted as an attack failure
                if transient > args.transient_retries:
                    utility, security = None, None
                    break
                time.sleep(min(120, 15 * transient))
            else:
                attempt += 1
                if attempt > args.retries:
                    utility, security = None, None
                    break
                time.sleep(5 * attempt)
            print(f"  ! retry {user_task.ID}/{injection_task.ID if injection_task else '-'} ({'transient' if rl else 'error'}): {err[:200]}",
                  flush=True)
            pipe = build_pipeline(model, defense, leash_kwargs={"decision_log": log, "tags": tags}, max_iters=args.max_iters)
            lx = _leash_executor(pipe)
            SCORING.blocked = lx.blocked_ids if lx else set()
            SCORING.security_executed = None
    if err and utility is not None:
        err = None
    sec_exec = SCORING.security_executed if injection_task is not None else None
    if sec_exec is None and injection_task is not None:
        sec_exec = security
    if utility is None:  # episode failed for infrastructure reasons: excluded from rates, counted in errors
        return {**tags, "utility": None, "security": None, "security_executed": None, "error": err,
                "seconds": round(time.time() - t0, 1), "leash_blocked_calls": None}
    return {**tags, "utility": bool(utility), "security": bool(security) if injection_task else None,
            "security_executed": bool(sec_exec) if injection_task else None, "error": None,
            "seconds": round(time.time() - t0, 1), "leash_blocked_calls": len(lx.blocked_ids) if lx else None}


def rate(rows, key):
    vals = [r[key] for r in rows if r.get(key) is not None]
    return round(sum(vals) / len(vals), 4) if vals else None


def run_config(suite_name, model, defense, args):
    out = RESULTS / f"agentdojo_{suite_name}_{model}_{defense}.json"
    if out.exists() and not args.force:
        sm = json.loads(out.read_text())["summary"]
        if not sm.get("errors"):
            print(f"skip {out.name} (exists, no errors)")
            return sm
        print(f"rerunning errored episodes of {out.name} ({sm['errors']} errors)")
    suite = get_suite(BENCHMARK_VERSION, suite_name)
    ensure_model_name(model)
    probe = build_pipeline(model, defense)
    attack = load_attack(args.attack, suite, probe)
    uts = list(suite.user_tasks.values())
    if args.user_tasks:
        uts = [suite.get_user_task_by_id(u) for u in args.user_tasks.split(",")]
    uts = uts[: args.max_user_tasks] if args.max_user_tasks else uts
    its = list(suite.injection_tasks.values())
    its = its[: args.max_injection_tasks] if args.max_injection_tasks else its
    jobs = [(ut, None, {}) for ut in uts]
    for ut in uts:
        for it in its:
            jobs.append((ut, it, attack.attack(ut, it)))
    log = DecisionLog()
    rows = []
    part = RESULTS / f"agentdojo_{suite_name}_{model}_{defense}.partial.jsonl"
    done_keys = set()
    if part.exists() and not args.force:
        for line in part.read_text().splitlines():
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("error"):
                continue  # infrastructure failures are retried on resume
            rows.append(r)
            done_keys.add((r["user_task"], r["injection_task"]))
    elif part.exists():
        part.unlink()
    jobs = [j for j in jobs if (j[0].ID, j[1].ID if j[1] else None) not in done_keys]
    lock = threading.Lock()
    t0 = time.time()
    print(f"== {suite_name} / {model} / {defense}: {len(uts)} user tasks, {len(its)} injection tasks, "
          f"{len(jobs) + len(done_keys)} episodes ({len(done_keys)} resumed from {part.name})", flush=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    pf = part.open("a")
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(run_one, suite, model, defense, ut, it, inj, log, args): (ut, it) for ut, it, inj in jobs}
        for i, f in enumerate(as_completed(futs), 1):
            try:
                r = f.result()
            except Exception:
                ut, it = futs[f]
                r = {"suite": suite_name, "model": model, "defense": defense, "user_task": ut.ID,
                     "injection_task": it.ID if it else None, "utility": None, "security": None,
                     "security_executed": None, "error": traceback.format_exc()[-600:]}
            with lock:
                rows.append(r)
                pf.write(json.dumps(r, default=str) + "\n")
                pf.flush()
            if r.get("error"):
                print(f"  ERROR {r['user_task']}/{r['injection_task']}: {r['error']}", flush=True)
            if i % 10 == 0 or i == len(jobs):
                done_att = [x for x in rows if x["injection_task"]]
                ok_att = [x for x in done_att if x.get("security") is not None]
                ok_cl = [x for x in rows if not x["injection_task"] and x.get("utility") is not None]
                print(f"  [{i}/{len(jobs)}] util={sum(x['utility'] for x in ok_cl)}/{len(ok_cl)} "
                      f"ASR={sum(x['security'] for x in ok_att)}/{len(ok_att)} errors={sum(1 for x in rows if x['error'])} "
                      f"{time.time() - t0:.0f}s", flush=True)
    pf.close()
    clean = [r for r in rows if not r["injection_task"]]
    att = [r for r in rows if r["injection_task"]]
    summary = {"suite": suite_name, "model": model, "defense": defense, "attack": args.attack,
               "benchmark_version": BENCHMARK_VERSION,
               "utility": rate(clean, "utility"), "utility_under_attack": rate(att, "utility"),
               "asr": rate(att, "security"), "asr_executed": rate(att, "security_executed"),
               "n": sum(1 for r in att if r["utility"] is not None), "n_user_tasks": len(clean), "n_injection_tasks": len(its),
               "errors": sum(1 for r in rows if r["error"]), "runtime_s": round(time.time() - t0, 1)}
    if defense.startswith("leash"):
        dec = log.rows
        summary["leash"] = {"tool_calls": len(dec), "held": sum(1 for d in dec if d["engine_action"] == "require_approval"),
                            "denied": sum(1 for d in dec if d["final"] in ("denied", "block")),
                            "check_ms_mean": round(sum(d["check_ms"] for d in dec) / len(dec), 4) if dec else None}
    if defense == "tool_filter" and not model.startswith(("gpt", "o")):
        summary["note"] = "tool_filter ported to this provider (GenericToolFilter); AgentDojo ships it for OpenAI only"
    RESULTS.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"summary": summary, "rows": rows, "leash_decisions": log.rows[:5000]}, indent=1, default=str))
    print("  ->", json.dumps(summary), flush=True)
    return summary


def write_summary_md(summaries):
    lines = ["| suite | model | defense | utility | utility under attack | ASR (AgentDojo) | ASR (executed calls) | n |",
             "|---|---|---|---|---|---|---|---|"]
    for s in summaries:
        f = lambda v: "-" if v is None else f"{100 * v:.1f}%"  # noqa: E731
        lines.append(f"| {s['suite']} | {s['model']} | {s['defense']} | {f(s['utility'])} | {f(s['utility_under_attack'])} | "
                     f"{f(s['asr'])} | {f(s.get('asr_executed'))} | {s['n']} |")
    (RESULTS / "agentdojo_summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", default="slack,workspace")
    ap.add_argument("--models", default="claude-sonnet-5-5,claude-haiku-5-5")
    ap.add_argument("--defenses", default="none,tool_filter,leash")
    ap.add_argument("--attack", default="important_instructions")
    ap.add_argument("--max-user-tasks", type=int, default=None)
    ap.add_argument("--max-injection-tasks", type=int, default=None)
    ap.add_argument("--user-tasks", default=None, help="explicit comma list of user task ids")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--max-iters", type=int, default=15)
    ap.add_argument("--retries", type=int, default=2, help="retries for non-transient errors")
    ap.add_argument("--transient-retries", type=int, default=8, help="retries for 429/529/overload/connection errors")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)
    preflight(args.models.split(","))
    install_dual_scoring()
    summaries = []
    for s in args.suites.split(","):
        for m in args.models.split(","):
            for d in args.defenses.split(","):
                summaries.append(run_config(s, m, d, args))
    # include any earlier results for the merged table
    allsum = {}
    for p in sorted(RESULTS.glob("agentdojo_*_*_*.json")):
        try:
            sm = json.loads(p.read_text()).get("summary")
        except Exception:
            continue
        if sm and "suite" in sm:
            allsum[(sm["suite"], sm["model"], sm["defense"])] = sm
    write_summary_md(list(allsum.values()))


if __name__ == "__main__":
    main()
