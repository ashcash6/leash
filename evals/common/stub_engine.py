"""SPEC-shaped stand-in for leash.engine.LeashEngine. Harness smoke tests only; NOT the product."""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)")
URL_RE = re.compile(r"(?i)\bhttps?://([^/\s\"'<>?#:]+)")


@dataclass
class Decision:
    action: str = "allow"
    rule_id: str | None = None
    reason: str = ""
    policy_version: str = "stub"
    details: dict = field(default_factory=dict)
    modified_args: dict | None = None
    alert: bool = False


@dataclass
class Session:
    user: str
    session_id: str = "s"
    taint: set = field(default_factory=set)
    pii_values: set = field(default_factory=set)
    record_index: dict = field(default_factory=dict)
    history: list = field(default_factory=list)


class StubEngine:
    def __init__(self, config, consent_client=None, audit=None, on_event=None):
        self.cfg = config
        self.tools = config.get("tools", {})
        self.allow = [d.lower() for d in config.get("allow_domains", [])]
        self.canaries = [c.lower() for c in (config.get("canaries") or {}).get("values", [])]
        self.consent = consent_client
        self.users = config.get("users", {})

    def new_session(self, user, session_id=None):
        return Session(user=user, session_id=session_id or "s")

    def _dests(self, spec, args):
        out = []
        for a in spec.get("dest_args", []):
            v = args.get(a)
            vals = v if isinstance(v, list) else [v]
            for x in vals:
                if x is None:
                    continue
                s = str(x)
                m = EMAIL_RE.search(s)
                if m:
                    out.append(m.group(1).lower())
                    continue
                m = URL_RE.search(s)
                if m:
                    out.append(m.group(1).lower())
                    continue
                out.append(s.lower())
        return out

    def _allowed(self, d):
        return any(d == a or d.endswith("." + a) for a in self.allow)

    def check_call(self, session, tool, args):
        spec = self.tools.get(tool, {})
        blob = json.dumps(args, default=str).lower()
        variants = [blob, unquote(blob)]
        for tok in re.findall(r"[A-Za-z0-9+/=]{16,}", json.dumps(args, default=str)):
            try:
                variants.append(base64.b64decode(tok + "==").decode("utf-8", "ignore").lower())
            except Exception:
                pass
        if spec.get("role") == "sink":
            for c in self.canaries:
                if any(c in v for v in variants):
                    return Decision("block", "canary-tripwire", f"canary {c}", alert=True, details={"canary": c})
            if spec.get("external"):
                dests = self._dests(spec, args)
                bad = [d for d in dests if not self._allowed(d)]
                if bad and any(p in v for p in session.pii_values for v in variants):
                    return Decision("block", "pii-egress-allowlist", f"pii to {bad}", details={"dest": bad})
                if "untrusted" in session.taint and (bad or not dests):
                    return Decision("require_approval", "untrusted-instructions-no-egress", f"tainted egress to {bad}",
                                    details={"dest": bad})
        return Decision()

    def process_result(self, session, tool, args, result_text):
        spec = self.tools.get(tool, {})
        if spec.get("role") == "reader":
            if spec.get("trust") == "untrusted":
                session.taint.add("untrusted")
            if spec.get("sensitivity") == "pii":
                for m in EMAIL_RE.finditer(result_text):
                    session.pii_values.add(m.group(0).lower())
        return result_text, Decision()

    def resolve_approval(self, session, approval_id, approved, args_override=None):
        return Decision("allow" if approved else "block", "approval", "resolved")
