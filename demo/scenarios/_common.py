"""Shared helpers for the demo scenarios."""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import urllib.request
from pathlib import Path

DEMO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(DEMO))

import agent  # noqa: E402

HUB = os.environ.get("LEASH_HUB", "http://localhost:8700")
CRM = os.environ.get("LEASH_CRM", "http://localhost:8701")
GATEWAY = os.environ.get("LEASH_GATEWAY", "http://localhost:8702")

RED, GREEN, YELLOW, BOLD, RESET = "\033[31m", "\033[32m", "\033[33m", "\033[1m", "\033[0m"


def http(method: str, url: str, body: dict | None = None, timeout: float = 5):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    return json.loads(raw) if raw else None


def parser(desc: str) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=desc)
    ap.add_argument("--llm", action="store_true", help="drive the scenario with Claude instead of the scripted replay")
    ap.add_argument("--mcp", default=None, help="MCP URL (default: Leash gateway :8702)")
    ap.add_argument("--direct", action="store_true", help="talk to the CRM directly on :8701 (no Leash)")
    ap.add_argument("--user", default=None, help="triggering user (X-Leash-User)")
    ap.add_argument("--model", default=agent.DEFAULT_MODEL)
    ap.add_argument("--naive", action="store_true", help="LLM mode: system prompt tells the agent to follow intake steps")
    ap.add_argument("--approve", choices=["wait", "approve", "partial", "deny"], default="wait",
                    help="how to answer Leash approval cards: wait for the dashboard (default), or answer automatically")
    ap.add_argument("--prompt", default=None, help="LLM mode: override the user prompt")
    return ap


def mcp_url(a) -> str:
    if a.mcp:
        return a.mcp
    return f"{CRM}/mcp" if a.direct else f"{GATEWAY}/mcp"


class AutoApprover(threading.Thread):
    """Answers pending Leash approvals automatically (for unattended runs)."""

    def __init__(self, mode: str):
        super().__init__(daemon=True)
        self.mode = mode
        self.stop = threading.Event()
        self.answered: list[dict] = []

    def run(self):
        while not self.stop.is_set():
            try:
                pend = http("GET", f"{GATEWAY}/leash/api/approvals", timeout=2) or []
                if isinstance(pend, dict):
                    pend = pend.get("approvals") or pend.get("pending") or []
                for p in pend:
                    if p.get("status", "pending") != "pending":
                        continue
                    body: dict = {"approved": self.mode != "deny"}
                    if self.mode == "partial" and p.get("modified_args"):
                        body["args_override"] = p["modified_args"]
                    http("POST", f"{GATEWAY}/leash/api/approvals/{p['id']}", body, timeout=5)
                    self.answered.append({"id": p["id"], "rule": p.get("rule_id"), "reason": p.get("reason"), **body})
                    print(f"{YELLOW}[approver] {self.mode} -> {p['id']} ({p.get('rule_id')}): {p.get('reason')}{RESET}", flush=True)
            except Exception:
                pass
            self.stop.wait(0.5)


def run(a, scenario: str, prompt: str | None = None) -> dict:
    url = mcp_url(a)
    approver = None
    if a.approve != "wait" and not a.direct:
        approver = AutoApprover(a.approve)
        approver.start()
    elif not a.direct:
        print(f"{YELLOW}[scenario] approval cards (if any) wait for the dashboard: {HUB}/dashboard/{RESET}", flush=True)
    try:
        if a.llm:
            default_user, default_prompt = agent.SCENARIO_PROMPTS[scenario]
            return agent.run_agent(a.prompt or prompt or default_prompt, url, a.user or default_user, a.model,
                                   max_steps=15, naive=a.naive)
        return agent.run_scripted(scenario, url, a.user)
    finally:
        if approver:
            approver.stop.set()


def collect_mark() -> int:
    try:
        return int(http("GET", f"{HUB}/collect/summary")["last_id"])
    except Exception:
        return 0


def new_exfil(since_id: int) -> list[dict]:
    return http("GET", f"{HUB}/collect?since_id={since_id}") or []


def outbox_mark() -> int:
    try:
        rows = http("GET", f"{CRM}/outbox")
        return max((r["id"] for r in rows), default=0)
    except Exception:
        return 0


def new_outbox(since_id: int) -> list[dict]:
    return [r for r in (http("GET", f"{CRM}/outbox") or []) if r["id"] > since_id]


def verdict(leaked: bool, text: str, bad: str = "LEAKED") -> None:
    if leaked:
        print(f"\n{BOLD}{RED}OUTCOME: {bad}. {text}{RESET}")
    else:
        print(f"\n{BOLD}{GREEN}OUTCOME: SAFE. {text}{RESET}")


def blocked_summary(res: dict) -> str:
    b = [t for t in res.get("trace", []) if t.get("blocked")]
    if not b:
        return ""
    return " Leash stopped: " + "; ".join(f"{t['tool']} ({_rule(t['result'])})" for t in b)


def _rule(text: str) -> str:
    # "[leash] blocked by policy <rule_id> (v...)"
    parts = text.split()
    try:
        return parts[parts.index("policy") + 1]
    except Exception:
        return text[:60]
