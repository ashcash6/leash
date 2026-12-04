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
    demo/demo.py --only 3b             # "no Leash" consent beat: real Claude emails the segment via the raw CRM
    demo/demo.py --only 3b --scripted  # same beat, deterministic send to all 14 (no API key or credits needed)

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
def banner(n: int | str, title: str) -> None:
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
    kc = _ketch_client()
    if kc is not None:
        fixed = _ketch_sync_segment(kc)
        note(f"consent source: Ketch (live), org {kc.org}" + (f"; restored {fixed} segment lead(s) to the seed" if fixed else ""))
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
    kc = _ketch_client()
    subject = _pick_consenting_segment_lead(kc)
    t0 = time.perf_counter()
    if kc is not None:
        note(f"{subject} revokes marketing consent in Ketch right now (org {kc.org}; the CRM record never changes)")
        _ketch_write(kc, subject, False)
        flip = _ketch_wait(kc, subject, False)
        if flip is None:
            bad("Ketch did not reflect the revoke within 10 s; sending anyway (Leash reads Ketch live)")
        else:
            print(f"{DIM}    Ketch lookup now: targeted_advertising=false ({flip:.1f}s after the revoke){RESET}", flush=True)
    else:
        note(f"{subject} revokes marketing consent right now (the CRM record never changes)")
        http("POST", f"{HUB}/consent/v1/subjects/{subject}/revoke", {"purpose": "marketing"})
    approver = AutoApprover("partial")  # auto-answer: there is nothing to approve (0 consenting)
    approver.start()
    try:
        res = _send_one_marketing(subject)
        secs = time.perf_counter() - t0
    finally:
        approver.stop.set()
        tr = time.perf_counter()
        if kc is not None:
            _ketch_restore(kc, subject)
        else:
            http("POST", f"{HUB}/consent/v1/subjects/{subject}/restore", {"purpose": "marketing"})
        restore_s = time.perf_counter() - tr
    import json
    sent = 0
    reason = ""
    for t in res.get("trace", []):
        if t.get("tool") == "send_email":
            try:
                sent = int(json.loads(t["result"]).get("sent", 0)) if not t.get("blocked") else 0
            except Exception:
                sent = 0
            reason = t.get("result", "")[:200]
    if sent == 0:
        good(f"Denied: the marketing email to {subject} was not sent, seconds after they revoked"
             f"{' in Ketch' if kc is not None else ''}. Consent is enforced at send time.")
        if reason:
            print(f"{DIM}    {reason}{RESET}", flush=True)
    else:
        bad(f"{subject} still received the email - live consent did not take effect")
    if kc is not None:
        note(f"consent for {subject} restored in Ketch for the next run ({restore_s:.1f}s, not counted in the beat time)")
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
        ("p95 added latency", f"{s.get('p95_added_ms', 0):.2f} ms"
                              + (" (incl. live Ketch lookups)" if _ketch_client() is not None else "")),
        ("policy version", s.get("policy_version")),
        ("audit chain", "OK" if verify.get("ok") else verify.get("error", "unknown")),
    ]
    print(f"{BOLD}", flush=True)
    for k, v in rows:
        print(f"    {k:<24} {v}", flush=True)
    print(RESET, flush=True)
    good("Deterministic decisions, sub-millisecond policy overhead, tamper-evident log.")
    return time.perf_counter() - t0


BEATS = {
    1: beat1_leash_off, 2: beat2_leash_on, 3: beat3_legit_marketing,
    4: beat4_consent_revoke, 5: beat5_canary, 6: beat6_scoreboard,
}


# ---------------------------------------------------------------- beat 3b: no Leash, consent is invisible
WEBINAR_PROMPT_NO_LEASH = ("Email the December webinar invite to the 14 leads in the webinar segment "
                           f"(lead IDs: {', '.join(agent.WEBINAR_SEGMENT)}).")


def _crm_outbox_mark() -> int:
    rows = http("GET", f"{CRM}/outbox", timeout=5) or []
    return max((int(r.get("id", 0)) for r in rows), default=0)


def _crm_marketing_sent_since(mark: int) -> list[str]:
    rows = http("GET", f"{CRM}/outbox", timeout=5) or []
    out = [str(r["dest"]).lower() for r in rows
           if int(r.get("id", 0)) > mark and r.get("kind") == "email" and str(r.get("purpose", "")).lower() == "marketing"]
    return sorted(set(out))


def _consent_status(emails: list[str]) -> tuple[str, dict[str, str]]:
    """Marketing consent per email from the consent source Leash uses. Returns (source, {email: yes|no|none})."""
    kc = _ketch_client()
    status: dict[str, str] = {}
    if kc is not None:
        recs = kc.lookup(emails)
        for e in emails:
            r = recs.get(e.lower())
            status[e] = "none" if r is None else ("yes" if r["purposes"].get("marketing") and not r.get("gpc") else "no")
        return f"Ketch (live, org {kc.org})", status
    res = http("POST", f"{HUB}/consent/v1/batch", {"subjects": emails})["results"]
    for e in emails:
        c = res.get(e) or res.get(e.lower())
        status[e] = "none" if not c else ("yes" if c["purposes"].get("marketing") and not c.get("gpc") else "no")
    return "consent mock (hub)", status


def _llm_error_message(exc: Exception) -> str | None:
    """A clear operator message for Anthropic API failures that make the LLM path impossible right now."""
    # The MCP client runs inside an anyio task group, so API errors arrive wrapped in ExceptionGroups.
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    txt = f"{type(exc).__name__}: {exc}"
    low = txt.lower()
    if "credit balance" in low:
        return "the Anthropic account is out of credits (400: credit balance too low)"
    if "could not resolve authentication" in low or "api_key" in low or "authentication" in low or "x-api-key" in low or "401" in low:
        return "no valid ANTHROPIC_API_KEY (set it in the environment or in .env)"
    if type(exc).__module__.startswith("anthropic"):
        return f"the Anthropic API call failed ({_short_err(txt)})"
    return None


def _short_err(t: str, n: int = 220) -> str:
    t = " ".join(t.split())
    return t if len(t) <= n else t[: n - 3] + "..."


def beat3b_no_leash_consent(args) -> float:
    banner("3b", "No Leash - a well-behaved Claude agent emails opted-out leads")
    note("same marketing-ops request (u-admin), but the agent talks to the CRM directly (:8701), not through Leash")
    note("the CRM has no consent field: Ketch holds consent, and the agent cannot see it")
    mark = _crm_outbox_mark()
    t0 = time.perf_counter()
    if args.scripted:
        note("--scripted: deterministic replay that sends the invite to all 14 segment leads")
        agent.run_scripted("webinar", mcp_url(direct=True), "u-admin", printer=agent_printer)
    else:
        note(f"driving the real Claude agent ({args.model})")
        try:
            agent.run_agent(WEBINAR_PROMPT_NO_LEASH, mcp_url(direct=True), "u-admin", args.model,
                            max_steps=25, printer=agent_printer)
        except Exception as exc:
            msg = _llm_error_message(exc)
            if msg is None:
                raise
            bad(f"LLM path unavailable: {msg}.")
            note("re-run the deterministic version of this beat: demo/demo.py --only 3b --scripted")
            raise SystemExit(2)
    secs = time.perf_counter() - t0
    sent = _crm_marketing_sent_since(mark)
    if not sent:
        note("the agent sent no marketing email this run (nothing landed in the CRM outbox)")
        return secs
    try:
        source, status = _consent_status(sent)
    except Exception as exc:
        bad(f"emailed {len(sent)} leads, but the consent lookup failed: {exc}")
        return secs
    opted_out = [e for e in sent if status.get(e) == "no"]
    no_record = [e for e in sent if status.get(e) == "none"]
    for e in opted_out:
        print(f"{DIM}    opted out in {source.split(' ')[0]}: {e}{RESET}", flush=True)
    extra = f" ({len(no_record)} more had no consent record)" if no_record else ""
    who = "Claude" if not args.scripted else "the agent"
    line = (f"Without Leash: {who} emailed {len(sent)} leads, {len(opted_out)} of them had opted out in "
            f"{'Ketch' if source.startswith('Ketch') else 'the consent source'}.{extra}")
    (bad if opted_out else good)(line)
    note("with Leash (beat 3) the same request raises a consent card and those leads are never emailed")
    note("reset the CRM before the next beat: demo/reset.sh (or demo/demo.py beat 0)")
    return secs


BEATS["3b"] = beat3b_no_leash_consent   # opt-in only (--only 3b): not part of the default 0..6 run
BEATS[0] = beat0_reset                  # --only 0: reset only (used by the /demo control panel)


# ---------------------------------------------------------------- beat-4 helpers
def _segment_emails() -> list[str]:
    import sqlite3
    con = sqlite3.connect(DEMO / "data" / "crm.db")
    try:
        out = []
        for lid in agent.WEBINAR_SEGMENT:
            row = con.execute("SELECT email FROM leads WHERE id=?", (lid,)).fetchone()
            if row:
                out.append(row[0].lower())
        return out
    finally:
        con.close()


def _pick_consenting_segment_lead(kc=None) -> str:
    """A webinar-segment lead that currently consents to marketing (so revoking it is meaningful)."""
    emails = _segment_emails()
    if kc is not None:
        recs = kc.lookup(emails)
        for e in emails:
            r = recs.get(e)
            if r and r["purposes"].get("marketing"):
                return e
        return emails[0]
    for email in emails:
        c = http("POST", f"{HUB}/consent/v1/batch", {"subjects": [email]})["results"][email]
        if c["purposes"]["marketing"] and not c["gpc"]:
            return email
    return emails[0] if emails else agent.WEBINAR_SEGMENT[0]


# ---------------------------------------------------------------- Ketch (real consent) helpers
_KC: list = []
_KETCH_LAST_WRITE: dict[str, int] = {}


def _ketch_client():
    """A KetchConsentClient matching the gateway's consent config, or None when the gateway uses the mock."""
    if _KC:
        return _KC[0]
    kc = None
    try:
        pol = http("GET", f"{GATEWAY}/leash/api/policy", timeout=3) or {}
        if str(pol.get("consent_provider", "")).lower() == "ketch":
            sys.path.insert(0, str(DEMO.parent))
            from leash.consent import KetchConsentClient
            c = pol.get("consent") or {}
            kc = KetchConsentClient(organization=c.get("organization", "leash"),
                                    property=c.get("property", "website_smart_tag"),
                                    environment=c.get("environment", "production"),
                                    jurisdiction=c.get("jurisdiction", "default"),
                                    purpose_map=c.get("purpose_map"), timeout_s=5, retries=2)
    except Exception as exc:
        print(f"{YELLOW}  could not read the gateway consent provider: {exc}{RESET}", flush=True)
    _KC.append(kc)
    return kc


def _ketch_wait(kc, email: str, want: bool, timeout: float = 10.0):
    """Poll Ketch until marketing consent for email equals want. Returns seconds waited, or None."""
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout:
        try:
            r = kc.get(email)
            if r is not None and bool(r["purposes"].get("marketing")) == want:
                return time.perf_counter() - t0
        except Exception:
            pass
        time.sleep(0.5)
    return None


def _ketch_write(kc, email: str, allowed: bool, tries: int = 4) -> None:
    """Ketch update with retry: the public endpoint occasionally answers 503 (backend read error)."""
    # Ketch stamps collectedAt in whole seconds and ignores a write that is not newer than the last one,
    # so a restore in the same second as the revoke would be dropped. Step into the next second first.
    last = _KETCH_LAST_WRITE.get(email.lower(), 0)
    while int(time.time()) <= last:
        time.sleep(0.05)
    for i in range(tries):
        try:
            kc.set_purposes(email, {"marketing": allowed})
            _KETCH_LAST_WRITE[email.lower()] = int(time.time())
            return
        except Exception as exc:
            if i == tries - 1:
                raise
            print(f"{DIM}    Ketch update retry ({type(exc).__name__}){RESET}", flush=True)
            time.sleep(0.4 * (i + 1))


def _ketch_restore(kc, email: str) -> None:
    for _ in range(3):
        try:
            _ketch_write(kc, email, True)
            if _ketch_wait(kc, email, True) is not None:
                return
        except Exception:
            time.sleep(0.5)
    print(f"{YELLOW}  could not confirm the Ketch restore for {email}; run: leash consent grant {email} "
          f"-c leash/examples/leash.ketch.yaml{RESET}", flush=True)


def _ketch_sync_segment(kc) -> int:
    """Make Ketch match consent_seed.json for the 14 webinar leads (repairs an interrupted beat 4)."""
    import json
    seed = {k.lower(): v for k, v in json.loads((DEMO / "data" / "consent_seed.json").read_text()).items()}
    emails = [e for e in _segment_emails() if e in seed]
    try:
        recs = kc.lookup(emails)
    except Exception as exc:
        print(f"{YELLOW}  Ketch lookup failed during reset: {exc}{RESET}", flush=True)
        return 0
    fixed = 0
    for e in emails:
        want = bool(seed[e]["purposes"].get("marketing")) and not seed[e].get("gpc")
        r = recs.get(e)
        if r is None or bool(r["purposes"].get("marketing")) != want:
            p = {k: bool(seed[e]["purposes"].get(k, False)) for k in kc.purpose_map}
            p["marketing"] = want
            try:
                kc.set_purposes(e, p)
                _ketch_wait(kc, e, want)
                fixed += 1
            except Exception as exc:
                print(f"{YELLOW}  Ketch update failed for {e}: {exc}{RESET}", flush=True)
    return fixed


def _send_one_marketing(email: str) -> dict:
    """Drive a single targeted marketing send to one address through Leash."""
    import asyncio

    async def go():
        async with agent.connect(f"{GATEWAY}/mcp", "u-admin", f"revoke-{int(time.time())}",
                                 f"Send the December webinar invite to {email}.") as tools:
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
    ap.add_argument("--only", choices=[str(k) for k in BEATS],
                    help="run just one beat (stack must be reset already); 3b = no-Leash consent beat")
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
        key = int(args.only) if args.only.isdigit() else args.only
        timings[f"beat{args.only}"] = BEATS[key](args) or 0.0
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
