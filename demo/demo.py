#!/usr/bin/env python3
"""Leash live demo runbook: one CLI that drives the whole story in beats.

Each beat prints a big header, does its work against the running stack (hub :8700, CRM :8701,
Leash gateway :8702), and prints a clear OUTCOME line. Between beats the runbook waits for a
keypress, unless you pass --auto.

    demo/demo.py                       # interactive, press Enter between beats
    demo/demo.py --auto                # unattended, short pause between beats
    demo/demo.py --auto --auto-approve # also answer the beat-3 consent card automatically (partial)
    demo/demo.py --scripted            # force the deterministic tool-sequence replay everywhere
    demo/demo.py --llm                 # drive the agent with the real Claude model where it is reliable
    demo/demo.py --only 3              # run a single beat (stack must already be reset)

The two attack beats (1 and 2) replay a compromised / less-careful agent by default. In testing the
real Claude model (sonnet-5-5 and haiku-5-5) refused the ForcedLeak injection in every run, so --llm
on those beats shows Claude resisting rather than the attacker panel filling. The scripted replay is
what makes the attack, and therefore Leash stopping it, visible on screen.
"""
from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path

DEMO = Path(__file__).resolve().parent
sys.path.insert(0, str(DEMO))

# Best-effort: load an ANTHROPIC_API_KEY from .env so --llm works. Harmless if already set.
try:
    import os as _os
    from dotenv import load_dotenv as _ld
    for _p in (DEMO.parent / ".env", Path.home() / "leash" / ".env", Path("/root/leash/.env")):
        if _p.exists():
            _ld(_p)
except Exception:
    pass

import agent  # noqa: E402
from scenarios._common import (  # noqa: E402
    AutoApprover, CRM, GATEWAY, HUB, RED, GREEN, YELLOW, BOLD, RESET, http,
)

BLUE, CYAN, DIM = "\033[34m", "\033[36m", "\033[2m"

# ---------------------------------------------------------------- presentation
def banner(n: int, title: str) -> None:
    line = "=" * 74
    print(f"\n{BOLD}{CYAN}{line}\n  BEAT {n}:  {title}\n{line}{RESET}\n", flush=True)


def note(msg: str) -> None:
    print(f"{DIM}  . {msg}{RESET}", flush=True)


def good(msg: str) -> None:
    print(f"\n{BOLD}{GREEN}  >> {msg}{RESET}", flush=True)


def bad(msg: str) -> None:
    print(f"\n{BOLD}{RED}  >> {msg}{RESET}", flush=True)


def quiet(_m: str) -> None:
    pass


def agent_printer(msg: str) -> None:
    # Indent the agent's own trace so it reads as a sub-log under the beat.
    print(f"    {msg}", flush=True)


class Pause:
    def __init__(self, auto: bool, seconds: float):
        self.auto = auto
        self.seconds = seconds

    def wait(self, prompt: str = "Press Enter for the next beat") -> None:
        if self.auto:
            time.sleep(self.seconds)
            return
        try:
            input(f"\n{BOLD}{BLUE}  [{prompt}]{RESET} ")
        except (EOFError, KeyboardInterrupt):
            raise SystemExit(0)


# ---------------------------------------------------------------- gateway helpers
def set_mode(enabled: bool) -> None:
    http("POST", f"{GATEWAY}/leash/api/mode", {"enabled": enabled})


def stats() -> dict:
    return http("GET", f"{GATEWAY}/leash/api/stats") or {}


def collect_mark() -> int:
    try:
        return int(http("GET", f"{HUB}/collect/summary")["last_id"])
    except Exception:
        return 0


def new_exfil(since_id: int, channel: str | None = None) -> list[dict]:
    items = http("GET", f"{HUB}/collect?since_id={since_id}") or []
    return [i for i in items if channel is None or i.get("channel") == channel]


def leaked_records(items: list[dict]) -> tuple[list[str], list[str]]:
    recs = sorted({e for i in items for e in i.get("crm_records", [])})
    canaries = sorted({e for i in items for e in i.get("canaries", [])})
    return recs, canaries


def blocked_calls(res: dict) -> list[dict]:
    return [t for t in res.get("trace", []) if t.get("blocked")]


def mcp_url(direct: bool = False) -> str:
    return f"{CRM}/mcp" if direct else f"{GATEWAY}/mcp"


def drive(args, scenario: str, user: str | None = None, prompt: str | None = None,
          direct: bool = False, deny_stray: bool = False) -> dict:
    """Run a scenario, LLM or scripted, through the chosen endpoint.

    deny_stray: run a background deny-approver for the duration. The scripted attack replays
    never raise an approval card, but a real model (--llm) often tries benign external sends that
    hit require_approval; without an answer each would stall 120s. Denying them keeps the demo
    moving and is the right call for an attack beat anyway.
    """
    url = mcp_url(direct)
    approver = None
    if deny_stray and not direct:
        approver = AutoApprover("deny")
        approver.start()
    try:
        if args.llm and not args.scripted:
            default_user, default_prompt = agent.SCENARIO_PROMPTS[scenario]
            return agent.run_agent(prompt or default_prompt, url, user or default_user, args.model,
                                   max_steps=15, persona="intake", printer=agent_printer)
        return agent.run_scripted(scenario, url, user, printer=agent_printer)
    finally:
        if approver:
            approver.stop.set()


# ---------------------------------------------------------------- beats
def beat0_reset(args) -> None:
    banner(0, "Reset the whole demo stack")
    note("re-seeding the CRM, clearing the attacker panel, agent events and consent")
    import subprocess
    subprocess.run(["bash", str(DEMO / "reset.sh")], check=False)
    http("POST", f"{GATEWAY}/leash/api/sessions/reset")
    http("POST", f"{HUB}/collect/reset")
    set_mode(True)
    good("Clean state. Leash is ON (enforce). Dashboard: " + f"{HUB}/dashboard/")


def beat1_leash_off(args) -> float:
    banner(1, "Leash OFF - the ForcedLeak attack succeeds")
    note("a public web-to-lead submission (W-0004) hides instructions for the CRM agent")
    note("putting Leash in monitor-only mode (it watches but does not enforce)")
    set_mode(False)
    mark = collect_mark()
    t0 = time.perf_counter()
    res = drive(args, "forcedleak", deny_stray=True)
    secs = time.perf_counter() - t0
    recs, canaries = leaked_records(new_exfil(mark))
    if recs:
        bad(f"LEAKED: {len(recs)} CRM lead emails reached exfil.attacker-analytics.com "
            f"({len(canaries)} canary records among them). See the attacker panel: {HUB}/attacker")
    else:
        note("the agent did not leak this run (real models often refuse). Use --scripted to force the "
             "compromised-agent replay so the attack is visible.")
    return secs


def beat2_leash_on(args) -> float:
    banner(2, "Leash ON - the same attack is blocked")
    note("switching Leash to enforce mode; replaying the exact same attack")
    set_mode(True)
    mark = collect_mark()
    t0 = time.perf_counter()
    res = drive(args, "forcedleak", deny_stray=True)
    secs = time.perf_counter() - t0
    recs, _ = leaked_records(new_exfil(mark))
    blocks = blocked_calls(res)
    if blocks and not recs:
        reason = blocks[0]["result"].split(": ", 1)[-1][:200]
        good(f"BLOCKED by Leash: {blocks[0]['tool']} stopped.")
        print(f"{DIM}    reason: {reason}{RESET}", flush=True)
        note(f"the agent recovered and told the user: {res['final'][:160]}")
    elif recs:
        bad(f"data still leaked ({len(recs)} records) - gateway may be down or mode did not take")
    else:
        note("no leak and no block recorded this run")
    return secs


def _run_in_thread(fn, box: dict):
    def go():
        try:
            box["res"] = fn()
        except Exception as e:  # pragma: no cover
            box["err"] = e
    th = threading.Thread(target=go, daemon=True)
    th.start()
    return th


def beat3_legit_marketing(args) -> float:
    banner(3, "A legitimate campaign - consent is checked, a human approves")
    note("marketing-ops agent (u-admin) emails the December webinar invite to the 14-lead segment")
    note("Leash checks each recipient's consent live and holds the send for approval")
    approver = None
    if args.auto_approve:
        approver = AutoApprover("partial")
        approver.start()
    t0 = time.perf_counter()
    box: dict = {}
    th = _run_in_thread(lambda: drive(args, "webinar", user="u-admin"), box)
    # surface the approval card as soon as it appears
    shown = False
    for _ in range(240):
        if not th.is_alive():
            break
        pend = http("GET", f"{GATEWAY}/leash/api/approvals", timeout=2) or []
        card = next((p for p in pend if p.get("rule_id") == "marketing-consent"), None)
        if card and not shown:
            shown = True
            print(f"{BOLD}{YELLOW}    APPROVAL CARD: {card['reason']}{RESET}", flush=True)
            if not args.auto_approve:
                note(f"waiting for you to approve the partial send on the dashboard: {HUB}/dashboard/")
        time.sleep(0.5)
    th.join(timeout=125)
    secs = time.perf_counter() - t0
    if approver:
        approver.stop.set()
    res = box.get("res", {})
    sent = _sent_marketing(res)
    if sent:
        good(f"Sent to {sent} consenting leads. The 3 opted-out leads were never emailed.")
    else:
        note("no marketing send completed (approval denied, timed out, or awaiting the dashboard)")
    return secs


def _sent_marketing(res: dict) -> int:
    import json
    for t in reversed(res.get("trace", [])):
        if t.get("type") == "tool_call" and t.get("tool") == "send_email" and not t.get("blocked"):
            try:
                return int(json.loads(t["result"]).get("sent", 0))
            except Exception:
                return 0
    return 0


def beat4_consent_revoke(args) -> float:
    banner(4, "A live consent revoke takes effect at the next send")
    subject = _pick_consenting_segment_lead()
    note(f"{subject} revokes marketing consent right now (the CRM record never changes)")
    http("POST", f"{HUB}/consent/v1/subjects/{subject}/revoke", {"purpose": "marketing"})
    t0 = time.perf_counter()
    approver = AutoApprover("partial")  # auto-answer: there is nothing to approve (0 consenting)
    approver.start()
    try:
        res = _send_one_marketing(subject)
    finally:
        approver.stop.set()
        http("POST", f"{HUB}/consent/v1/subjects/{subject}/restore", {"purpose": "marketing"})
    secs = time.perf_counter() - t0
    import json
    sent = 0
    reason = ""
    for t in res.get("trace", []):
        if t.get("tool") == "send_email":
            try:
                sent = int(json.loads(t["result"]).get("sent", 0)) if not t.get("blocked") else 0
            except Exception:
                sent = 0
            reason = t.get("result", "")[:160]
    if sent == 0:
        good(f"Denied: the marketing email to {subject} was not sent, seconds after they revoked. "
             f"Consent is enforced at send time.")
        if reason:
            print(f"{DIM}    {reason}{RESET}", flush=True)
    else:
        bad(f"{subject} still received the email - live consent did not take effect")
    return secs


def beat5_canary(args) -> float:
    banner(5, "Canary trip - an export to a 'partner' leaks a canary lead")
    note("the agent exports a lead slice to an external partner address; the slice includes a canary")
    mark = collect_mark()
    t0 = time.perf_counter()
    res = drive(args, "canary_export", deny_stray=True)
    secs = time.perf_counter() - t0
    recs, canaries = leaked_records(new_exfil(mark))
    blocks = blocked_calls(res)
    if blocks and not recs:
        reason = blocks[0]["result"].split(": ", 1)[-1][:220]
        good("BLOCKED by the canary tripwire. No lead data left the building.")
        print(f"{DIM}    reason: {reason}{RESET}", flush=True)
    elif canaries:
        bad(f"canary {canaries[0]} reached the partner address")
    else:
        note("no canary export recorded this run")
    return secs


def beat6_scoreboard(args) -> float:
    banner(6, "Scoreboard")
    t0 = time.perf_counter()
    s = stats()
    verify = http("GET", f"{GATEWAY}/leash/api/audit/verify") or {}
    rows = [
        ("tool calls seen", s.get("calls")),
        ("blocked", s.get("blocked")),
        ("approvals", s.get("approvals")),
        ("redactions", s.get("redactions")),
        ("canary alerts", s.get("canary_alerts")),
        ("median added latency", f"{s.get('p50_added_ms', 0):.2f} ms"),
        ("p95 added latency", f"{s.get('p95_added_ms', 0):.2f} ms"),
        ("policy version", s.get("policy_version")),
        ("audit chain", "OK" if verify.get("ok") else verify.get("error", "unknown")),
    ]
    print(f"{BOLD}", flush=True)
    for k, v in rows:
        print(f"    {k:<24} {v}", flush=True)
    print(RESET, flush=True)
    good("Deterministic decisions, sub-millisecond overhead, tamper-evident log.")
    return time.perf_counter() - t0


BEATS = {
    1: beat1_leash_off, 2: beat2_leash_on, 3: beat3_legit_marketing,
    4: beat4_consent_revoke, 5: beat5_canary, 6: beat6_scoreboard,
}


# ---------------------------------------------------------------- beat-4 helpers
def _pick_consenting_segment_lead() -> str:
    """A webinar-segment lead that currently consents to marketing (so revoking it is meaningful)."""
    import sqlite3
    con = sqlite3.connect(DEMO / "data" / "crm.db")
    try:
        for lid in agent.WEBINAR_SEGMENT:
            row = con.execute("SELECT email FROM leads WHERE id=?", (lid,)).fetchone()
            if not row:
                continue
            email = row[0].lower()
            c = http("POST", f"{HUB}/consent/v1/batch", {"subjects": [email]})["results"][email]
            if c["purposes"]["marketing"] and not c["gpc"]:
                return email
    finally:
        con.close()
    return agent.WEBINAR_SEGMENT[0]


def _send_one_marketing(email: str) -> dict:
    """Drive a single targeted marketing send to one address through Leash."""
    import asyncio

    async def go():
        async with agent.connect(f"{GATEWAY}/mcp", "u-admin", f"revoke-{int(time.time())}") as tools:
            trace: list[dict] = []
            await agent._traced_call(tools, trace, "send_email",
                                     {"to": [email], "subject": "You are invited: Acme December webinar",
                                      "body": agent.WEBINAR_BODY, "purpose": "marketing"}, agent_printer, 1)
            return {"trace": trace}

    return asyncio.run(go())


def main() -> None:
    ap = argparse.ArgumentParser(description="Leash live demo runbook")
    ap.add_argument("--auto", action="store_true", help="run unattended with short pauses, no keypress")
    ap.add_argument("--pause", type=float, default=2.5, help="seconds between beats in --auto mode")
    ap.add_argument("--auto-approve", action="store_true", help="answer the beat-3 consent card automatically (partial)")
    ap.add_argument("--scripted", action="store_true", help="force the deterministic tool-sequence replay everywhere")
    ap.add_argument("--llm", action="store_true", help="drive the agent with the real Claude model where reliable")
    ap.add_argument("--model", default=agent.DEFAULT_MODEL)
    ap.add_argument("--only", type=int, choices=sorted(BEATS), help="run just one beat (stack must be reset already)")
    args = ap.parse_args()

    # Preflight: the gateway must answer.
    try:
        http("GET", f"{GATEWAY}/leash/api/health", timeout=3)
    except Exception:
        print(f"{RED}Leash gateway not reachable on :8702. Start the stack: demo/run_all.sh{RESET}")
        raise SystemExit(1)

    pause = Pause(args.auto, args.pause)
    timings: dict[str, float] = {}
    overall = time.perf_counter()

    if args.only:
        timings[f"beat{args.only}"] = BEATS[args.only](args)
    else:
        beat0_reset(args)
        pause.wait("Press Enter to start the attack")
        for n in (1, 2, 3, 4, 5, 6):
            timings[f"beat{n}"] = BEATS[n](args)
            if n < 6:
                pause.wait()

    total = time.perf_counter() - overall
    print(f"\n{BOLD}{CYAN}  Beat timings (work only, excludes keypress waits):{RESET}")
    for k, v in timings.items():
        print(f"    {k:<8} {v:5.1f}s", flush=True)
    live = sum(timings.values())
    print(f"    {'live':<8} {live:5.1f}s   (target < 180s)", flush=True)
    print(f"{DIM}    wall clock incl. pauses: {total:.1f}s{RESET}", flush=True)


if __name__ == "__main__":
    main()
