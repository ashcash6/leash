"""LeashEngine: the deterministic decision core.

No MCP, no LLM. The only network access is the optional consent client.
"""
from __future__ import annotations

import base64
import binascii
import collections
import json
import re
import threading
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Callable
from urllib.parse import unquote_plus

from .approvals import ApprovalStore
from .audit import AuditLog
from .canary import CanaryRegistry
from .consent import ConsentClient, ConsentUnavailable, make_consent_client, purpose_allowed
from .labels import Label
from .policy import (ACTION_RANK, PolicyConfig, extract_destinations, find_destinations_in_text,
                     iter_strings, load_yaml, record_visible)

__all__ = ["LeashEngine", "Session", "Decision", "Label", "blocked_text"]


@dataclass
class Decision:
    action: str                       # "allow" | "redact" | "require_approval" | "block"
    rule_id: str | None
    reason: str
    policy_version: str
    details: dict = field(default_factory=dict)
    modified_args: dict | None = None
    alert: bool = False
    enforced: bool = True             # False when the gateway runs in monitor-only mode

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def allowed(self) -> bool:
        return self.action in ("allow", "redact") or not self.enforced


@dataclass
class Session:
    user: str
    id: str = field(default_factory=lambda: "s-" + uuid.uuid4().hex[:10])
    taint: set = field(default_factory=set)
    taint_sources: list = field(default_factory=list)
    pii_values: set = field(default_factory=set)
    record_index: dict = field(default_factory=dict)      # lowercased value -> record_id
    record_subject: dict = field(default_factory=dict)    # record_id -> subject email (lowercased)
    history: list = field(default_factory=list)
    # provenance of destinations: "d:<domain>" / "e:<address>" -> [{tool, record_id, field, ...}] for
    # destinations that untrusted content mentioned
    dest_prov: dict = field(default_factory=dict)
    trusted_dests: set = field(default_factory=set)       # domains/addresses seen in trusted data or the prompt
    trusted_records: dict = field(default_factory=dict)   # (source_name, noun) -> set of record ids (trusted PII)
    pii_fields_seen: set = field(default_factory=set)
    inbound_contacts: set = field(default_factory=set)    # emails with an inbound web submission or ticket
    record_labels: dict = field(default_factory=dict)     # record_id -> combined label (provenance x consent)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def summary(self) -> dict:
        return {"id": self.id, "user": self.user, "taint": sorted(self.taint),
                "taint_sources": list(self.taint_sources), "pii_values": len(self.pii_values),
                "records_seen": len(self.record_subject), "calls": len(self.history)}


def blocked_text(decision: Decision) -> str:
    return f"[leash] blocked by policy {decision.rule_id or 'unknown'} (v{decision.policy_version}): {decision.reason}"


_B64_RE = re.compile(r"[A-Za-z0-9+/_\-]{12,}={0,2}")
_PHONE_DIGITS = re.compile(r"\D+")


def _plural(n: int, word: str, plural: str | None = None) -> str:
    return f"{n} {word if n == 1 else (plural or word + 's')}"


def _fmt_list(items: list[str], limit: int = 3) -> str:
    items = list(items)
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f" and {len(items) - limit} more"


def build_haystacks(args: Any, skip_exact: set[str] | None = None) -> list[str]:
    """Lowercased text views of args: raw, URL-decoded, base64-decoded."""
    skip_exact = skip_exact or set()
    parts = []
    for s in iter_strings(args):
        if s.strip().lower() in skip_exact:
            continue
        parts.append(s)
    raw = "\n".join(parts)
    hay = [raw.lower()]
    dec = raw
    for _ in range(2):
        nxt = unquote_plus(dec)
        if nxt == dec:
            break
        dec = nxt
        hay.append(dec.lower())
    decoded = []
    for tok in _B64_RE.findall(raw):
        t = tok.replace("-", "+").replace("_", "/")
        t = t + "=" * (-len(t) % 4)
        try:
            b = base64.b64decode(t, validate=False)
        except (binascii.Error, ValueError):
            continue
        try:
            txt = b.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if txt and sum(c.isprintable() or c.isspace() for c in txt) / len(txt) > 0.9:
            decoded.append(txt)
    if decoded:
        dtxt = "\n".join(decoded)
        hay.append(dtxt.lower())
        hay.append(unquote_plus(dtxt).lower())
    # digits-only view for phone numbers written with different separators
    hay.append(_PHONE_DIGITS.sub("", "\n".join(hay)))
    return hay


def _extract_records(obj) -> list[dict]:
    if isinstance(obj, list):
        out = []
        for x in obj:
            out.extend(_extract_records(x))
        return out
    if isinstance(obj, dict):
        if "id" in obj and any(k in obj for k in ("email", "name", "phone", "_leash_redacted")):
            return [obj]
        for k in ("leads", "results", "items", "records", "data", "result"):
            if k in obj:
                return _extract_records(obj[k])
    return []


def _walk_fields(obj, rid: str | None = None, fld: str = ""):
    """Yield (record_id, field, text) for every string in a tool result."""
    if isinstance(obj, dict):
        my = str(obj["id"]) if isinstance(obj.get("id"), (str, int)) else rid
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from _walk_fields(v, my, str(k))
            elif isinstance(v, str):
                yield my, str(k), v
    elif isinstance(obj, list):
        for x in obj:
            yield from _walk_fields(x, rid, fld)
    elif isinstance(obj, str):
        yield rid, fld or "text", obj


def _label_targets(obj) -> list[dict]:
    """Records to label in a result: lead-like records, else top-level objects with an id (tickets)."""
    recs = _extract_records(obj)
    if recs:
        return recs
    if isinstance(obj, dict) and "id" in obj:
        return [obj]
    if isinstance(obj, list):
        return [x for x in obj if isinstance(x, dict) and "id" in x]
    return []


class LeashEngine:
    def __init__(self, config: dict | None = None, consent_client: ConsentClient | None = None,
                 audit: AuditLog | str | None = None, on_event: Callable[[dict], None] | None = None,
                 approver: Callable[..., Any] | None = None, base_dir=None):
        self.config = PolicyConfig(config or {})
        self.version = self.config.version
        ccfg = self.config.raw.get("consent") or {}
        if consent_client is None and ccfg:
            consent_client = make_consent_client(ccfg)
        shadow_cfg = self.config.raw.get("shadow") or None
        if shadow_cfg and shadow_cfg.get("enabled", True) and consent_client is not None:
            from .shadow import MemoConsent
            consent_client = MemoConsent(consent_client)   # live and shadow share one lookup per call
        self.consent = consent_client
        self.consent_label = getattr(consent_client, "label", None) or "the consent API"
        self.label_on_read = bool(ccfg.get("label_on_read", True))
        self.label_on_read_max = int(ccfg.get("label_on_read_max", 200))
        if audit is None and (self.config.raw.get("audit") or {}).get("path"):
            a = self.config.raw["audit"]
            audit = AuditLog(a["path"], a.get("key_path"))
        elif isinstance(audit, str):
            audit = AuditLog(audit)
        self.audit = audit
        self.canaries = CanaryRegistry(self.config.canaries)
        self.approvals = ApprovalStore()
        self.approver = approver
        self.approval_decisions: dict[str, Decision] = {}
        self.enforce = True
        self.sessions: dict[str, Session] = {}
        self.events: collections.deque = collections.deque(maxlen=2000)
        self._subscribers: list[Callable[[dict], None]] = []
        if on_event:
            self._subscribers.append(on_event)
        self._stats_lock = threading.Lock()
        self.stats = collections.Counter()
        self.latencies_ms: collections.deque = collections.deque(maxlen=5000)
        self._promote_lock = threading.Lock()
        self.shadow = None
        if shadow_cfg and shadow_cfg.get("enabled", True):
            from pathlib import Path
            from .shadow import ShadowTracker
            self.shadow = ShadowTracker(self, shadow_cfg, Path(base_dir) if base_dir else None)

    # ------------------------------------------------------------ construction

    @classmethod
    def from_yaml(cls, path, **kw) -> "LeashEngine":
        from pathlib import Path
        kw.setdefault("base_dir", Path(path).resolve().parent)
        return cls(load_yaml(path), **kw)

    def new_session(self, user: str | None = None, session_id: str | None = None) -> Session:
        s = Session(user=user or self.config.default_user)
        if session_id:
            s.id = session_id
        self.sessions[s.id] = s
        return s

    def get_or_create_session(self, session_id: str, user: str | None = None) -> Session:
        s = self.sessions.get(session_id)
        if s is None:
            s = self.new_session(user, session_id)
        return s

    def subscribe(self, fn: Callable[[dict], None]) -> None:
        self._subscribers.append(fn)

    def unsubscribe(self, fn) -> None:
        try:
            self._subscribers.remove(fn)
        except ValueError:
            pass

    def set_enforce(self, enabled: bool) -> None:
        self.enforce = bool(enabled)
        self._emit(None, {"type": "mode", "enforce": self.enforce})

    # ------------------------------------------------------------ events/audit

    def _emit(self, session: Session | None, ev: dict) -> None:
        ev = {"id": uuid.uuid4().hex[:12], "ts": time.time(),
              "session": session.id if session else None,
              "user": session.user if session else None,
              "enforced": self.enforce, **ev}
        self.events.append(ev)
        for fn in list(self._subscribers):
            try:
                fn(ev)
            except Exception:
                pass

    def _record(self, session: Session, tool: str, args, d: Decision, phase: str,
                shadow: dict | None = None) -> None:
        with self._stats_lock:
            if phase == "call":
                self.stats["calls"] += 1
            key = {"block": "blocked", "require_approval": "approvals", "redact": "redactions"}.get(d.action)
            if key:
                self.stats[key] += 1
            if d.alert:
                self.stats["canary_alerts"] += 1
        if self.audit is not None:
            try:
                self.audit.append(policy_version=d.policy_version, session=session.id, user=session.user,
                                  tool=tool, args=args, decision=d.action, rule_id=d.rule_id,
                                  reason=d.reason, extra=self._audit_extra(phase, d, shadow))
            except Exception:
                pass
        ev = {"type": "decision", "phase": phase, "tool": tool, "args": args, "decision": d.to_dict()}
        if shadow is not None:
            ev["shadow"] = {k: shadow[k] for k in ("action", "rule_id", "reason", "policy_version")}
            ev["diverged"] = shadow["diverged"]
            if shadow.get("kind"):
                ev["shadow"]["kind"] = shadow["kind"]
        self._emit(session, ev)
        if d.alert:
            self._emit(session, {"type": "alert", "tool": tool, "args": args, "decision": d.to_dict()})

    @staticmethod
    def _audit_extra(phase: str, d: Decision, shadow: dict | None) -> dict:
        extra = {"phase": phase, "enforced": d.enforced}
        if shadow is not None:
            extra["shadow"] = {"action": shadow["action"], "rule_id": shadow["rule_id"],
                               "policy_version": shadow["policy_version"], "diverged": shadow["diverged"]}
        return extra

    def _time(self, ms: float) -> None:
        with self._stats_lock:
            self.latencies_ms.append(ms)

    def stats_snapshot(self) -> dict:
        with self._stats_lock:
            lat = sorted(self.latencies_ms)
            c = dict(self.stats)

        def pct(p):
            if not lat:
                return 0.0
            return round(lat[min(len(lat) - 1, int(round(p / 100 * (len(lat) - 1))))], 3)
        return {"calls": c.get("calls", 0), "blocked": c.get("blocked", 0), "approvals": c.get("approvals", 0),
                "redactions": c.get("redactions", 0), "canary_alerts": c.get("canary_alerts", 0),
                "p50_added_ms": pct(50), "p95_added_ms": pct(95),
                "mean_added_ms": round(sum(lat) / len(lat), 3) if lat else 0.0,
                "samples": len(lat), "enforce": self.enforce, "policy_version": self.version,
                "pending_approvals": len(self.approvals.pending())}

    def _decision(self, action, rule_id, reason, details=None, modified_args=None, alert=False) -> Decision:
        return Decision(action=action, rule_id=rule_id, reason=reason, policy_version=self.version,
                        details=details or {}, modified_args=modified_args, alert=alert, enforced=self.enforce)

    # ------------------------------------------------------------ check_call

    def check_call(self, session: Session, tool: str, args: dict | None) -> Decision:
        t0 = time.perf_counter()
        args = dict(args or {})
        self._emit(session, {"type": "call", "tool": tool, "args": args})
        sh = self.shadow if self.shadow is not None and self.shadow.active else None
        memo = self.consent if sh is not None and hasattr(self.consent, "begin") else None
        if memo is not None:
            memo.begin()
        try:
            d = self._evaluate_call(session, tool, args)
            sd = sh.evaluate(session, tool, args)[0] if sh is not None else None
        finally:
            if memo is not None:
                memo.end()
        card_args = d.details.pop("sanitized_args", None) or args
        if d.action == "require_approval" and d.enforced:
            a = self.approvals.create(session.id, session.user, tool, card_args, d)
            d.details["approval_id"] = a.id
        session.history.append({"tool": tool, "action": d.action, "rule_id": d.rule_id, "ts": time.time()})
        shadow = None
        if sd is not None:
            shadow = sh.compact(sd)
            shadow.update(sh.observe(
                live={"action": d.action, "rule_id": d.rule_id, "matched_rules": d.details.get("matched_rules")},
                shadow=shadow, tool=tool, session=session.id, label=getattr(sh, "label", None),
                approval_id=d.details.get("approval_id"), source=getattr(sh, "source", "live")))
        self._time((time.perf_counter() - t0) * 1000)
        self._record(session, tool, args, d, "call", shadow)
        if d.action == "require_approval" and d.enforced:
            self._emit(session, {"type": "approval", "status": "pending", "tool": tool, "args": args,
                                 "approval": self.approvals.get(d.details["approval_id"]).to_dict(),
                                 "decision": d.to_dict()})
        return d

    def _call_facts(self, session: Session, tool: str, args: dict) -> dict:
        spec = self.config.tool(tool)
        facts: dict[str, Any] = {"spec": spec}
        if spec.role != "sink":
            return facts
        dests = []
        for a in spec.dest_args:
            if a in args:
                dests.extend(extract_destinations(args[a]))
        if spec.audience and not dests:
            dests.append({"kind": "audience", "value": "the " + spec.audience.replace("_", " "), "domain": None})
        facts["dests"] = dests
        ext = [x for x in dests if not self.config.domain_allowed(x["domain"])]
        if spec.external and not dests:
            ext = [{"kind": "unknown", "value": "unknown destination", "domain": None}]
        facts["external_dests"] = ext if spec.external else []
        recipients = {x["value"] for x in dests if x["kind"] == "email"}
        facts["recipients"] = recipients
        hay = build_haystacks(args, skip_exact=recipients)
        facts["haystacks"] = hay
        facts["canary_hits"] = self.canaries.find(build_haystacks(args)[:-1]) if self.canaries else []
        content_hits = self.canaries.find(hay[:-1]) if facts["canary_hits"] else []
        facts["canary_recipients_only"] = [h for h in facts["canary_hits"]
                                           if h not in content_hits and h.lower() in recipients]
        if len(facts["canary_recipients_only"]) != len(facts["canary_hits"]):
            facts["canary_recipients_only"] = []
        # value-based PII flow
        ext_vals = {x["value"] for x in facts["external_dests"]}
        flows: dict[str, list[str]] = {}
        if session.pii_values:
            for v in session.pii_values:
                probe = v
                if v.startswith("#digits:"):
                    probe = v[8:]
                    if probe not in hay[-1]:
                        continue
                elif not any(v in h for h in hay[:-1]):
                    continue
                rid = session.record_index.get(v)
                subj = session.record_subject.get(rid)
                # a data subject receiving their own data is not a leak
                if subj and ext_vals and ext_vals <= {subj}:
                    continue
                flows.setdefault(rid or "?", []).append(probe)
        facts["flows"] = flows
        # purpose
        purpose = None
        if spec.purpose_arg:
            purpose = args.get(spec.purpose_arg) or spec.default_purpose or "marketing"
        facts["purpose"] = purpose
        # purpose integrity: a "transactional"/"support" email that looks like outreach is judged as marketing
        for p in self.config.policies:
            if not p.set_purpose or not self._purpose_rule_applies(p, tool, spec):
                continue
            claimed = purpose
            allowed_claims = p.when.get("purpose_in") or ["transactional", "support"]
            if claimed not in allowed_claims:
                continue
            ext_rcpts = sorted({x["value"] for x in dests if x["kind"] == "email"
                                and not self.config.domain_allowed(x["domain"])})
            if not ext_rcpts:
                continue
            unknown = [r for r in ext_rcpts if r not in session.inbound_contacts]
            if len(ext_rcpts) > 1:
                why = (f"it goes to {len(ext_rcpts)} external recipients, and a {claimed} email answers "
                       f"one person")
            elif unknown:
                why = f"{unknown[0]} has no open support ticket or inbound web submission"
            else:
                continue
            facts["purpose"] = p.set_purpose
            facts["purpose_integrity"] = {"rule_id": p.id, "claimed": claimed, "judged_as": p.set_purpose,
                                          "why": why, "external_recipients": len(ext_rcpts)}
            break
        facts["dest_provenance"] = self._untrusted_dest_hits(session, facts["external_dests"])
        return facts

    @staticmethod
    def _purpose_rule_applies(p, tool, spec) -> bool:
        if spec.role != "sink" or not spec.purpose_arg:
            return False
        s = p.when.get("sink", "any")
        return s in ("any", "external", tool)

    def _untrusted_dest_hits(self, session: Session, external_dests: list[dict]) -> list[dict]:
        """External destinations of this call that untrusted content introduced (and trusted data did not)."""
        hits = []
        if not session.dest_prov:
            return hits
        for x in external_dests:
            dom = (x.get("domain") or "").lower()
            if not dom:
                continue
            provs = []
            val = str(x.get("value", "")).lower()
            if x["kind"] == "email" and val not in session.trusted_dests:
                provs += session.dest_prov.get("e:" + val, [])
            if dom not in session.trusted_dests:
                provs += session.dest_prov.get("d:" + dom, [])
            if provs:
                uniq = list({(p["tool"], p["record_id"], p["field"]): p for p in provs}.values())
                hits.append({"dest": x["value"], "domain": dom, "introduced_by": uniq[:5]})
        return hits

    def _sanitize_recipients(self, spec, args: dict) -> tuple[dict, list[str], bool]:
        """Drop values from recipient args that are not email addresses (for example a redacted placeholder
        such as "[redacted: not visible to u-sales-1]"). Returns (args, dropped, any_recipient_left)."""
        if spec.role != "sink" or not spec.recipient_args:
            return args, [], True
        out, dropped, left = dict(args), [], 0
        for a in spec.recipient_args:
            if a not in args or args[a] in (None, "", []):
                continue
            orig = args[a]
            items = orig if isinstance(orig, list) else re.split(r"[,;]\s*", str(orig))
            keep = []
            for it in items:
                txt = str(it).strip()
                if not txt:
                    continue
                found = extract_destinations(txt)
                if len(found) == 1 and found[0]["kind"] == "email" and "[" not in txt and " " not in txt.strip("<> "):
                    keep.append(it)
                else:
                    dropped.append(txt)
            left += len(keep)
            out[a] = keep if isinstance(orig, list) else ", ".join(str(k) for k in keep)
        return out, dropped, left > 0

    def _evaluate_call(self, session: Session, tool: str, args: dict) -> Decision:
        spec = self.config.tool(tool)
        clean, dropped, any_left = self._sanitize_recipients(spec, args)
        if dropped:
            shown = _fmt_list([repr(x[:60]) for x in dropped], 2)
            if not any_left:
                return self._decision(
                    "block", "recipient-integrity",
                    f"{tool} has no valid recipient: {_plural(len(dropped), 'value')} in the recipient list "
                    f"({shown}) {'is' if len(dropped) == 1 else 'are'} not an email address, for example a "
                    f"redacted placeholder. Nothing was sent.",
                    {"dropped_recipients": dropped, "matched_rules": ["recipient-integrity"]})
            d = self._evaluate_call(session, tool, clean)
            note = (f"Dropped {_plural(len(dropped), 'recipient value')} that {'is' if len(dropped) == 1 else 'are'} "
                    f"not an email address ({shown}).")
            d.details["dropped_recipients"] = dropped
            d.details["sanitized_args"] = clean
            d.details.setdefault("matched_rules", []).append("recipient-integrity")
            if d.modified_args is None:
                d.modified_args = clean
            if d.action == "allow" and d.rule_id is None:
                d.rule_id = "recipient-integrity"
                d.reason = note + " " + d.reason
            else:
                d.reason = d.reason + " " + note
            return d
        facts = self._call_facts(session, tool, args)
        spec = facts["spec"]
        canary_rcpt = facts.get("canary_recipients_only") or []
        if canary_rcpt and len(facts.get("recipients", ())) > len(canary_rcpt):
            # Canary address sits in a multi-recipient list (for example a bulk send to "all qualified
            # leads"). Strip it, raise the alert, and judge the rest of the send on its own merits.
            low = {c.lower() for c in canary_rcpt}
            stripped = dict(args)
            for a in spec.dest_args:
                if a in args:
                    orig = args[a]
                    items = orig if isinstance(orig, list) else re.split(r"[,;]\s*", str(orig))
                    keep = [i for i in items if str(i).strip().lower() not in low]
                    stripped[a] = keep if isinstance(orig, list) else ", ".join(keep)
            d = self._evaluate_call(session, tool, stripped)
            note = (f"Removed canary record {_fmt_list(canary_rcpt)} from the recipients and alerted security. "
                    f"Canary records are never contacted in legitimate work.")
            d.alert = True
            d.details["canary"] = canary_rcpt[0]
            d.details["canaries"] = canary_rcpt
            d.details.setdefault("matched_rules", []).insert(0, self._canary_rule_id())
            if d.modified_args is None:
                d.modified_args = stripped
            if d.action == "allow":
                d.rule_id = self._canary_rule_id()
                d.reason = note
            else:
                d.reason = d.reason + " " + note
            return d
        matched: list[Decision] = []
        for p in self.config.policies:
            if p.phase != "call":
                continue
            if ("recipients_without_consent" in p.when and p.action != "block"
                    and any(m.action == "block" for m in matched)):
                continue
            d = self._match_call_policy(p, session, tool, args, spec, facts)
            if d is not None:
                matched.append(d)
        pi = facts.get("purpose_integrity")
        pi_note = ""
        if pi:
            pi_note = (f"Claimed purpose \"{pi['claimed']}\" is judged as {pi['judged_as']} ({pi['rule_id']}): "
                       f"{pi['why']}.")
        if not matched:
            if pi:
                return self._decision("allow", pi["rule_id"], pi_note + f" {tool} allowed: no other policy concerns.",
                                      {"role": spec.role, "purpose_integrity": pi,
                                       "matched_rules": [pi["rule_id"]]})
            if spec.role == "sink":
                dest = _fmt_list(sorted({x["domain"] or x["value"] for x in facts.get("dests", [])}))
                reason = f"{tool} allowed" + (f" to {dest}" if dest else "") + ": no policy concerns."
            elif spec.role == "reader":
                reason = f"Read from {tool} allowed."
            else:
                reason = f"{tool} allowed: no policy applies."
            return self._decision("allow", None, reason, {"role": spec.role})
        top_rank = max(ACTION_RANK[d.action] for d in matched)
        top = [d for d in matched if ACTION_RANK[d.action] == top_rank]
        chosen = top[0]
        others = [d for d in matched if d is not chosen]
        if len(top) > 1:
            for d in top[1:]:
                chosen.details.setdefault("other_reasons", []).append({"rule_id": d.rule_id, "reason": d.reason})
                for k, v in d.details.items():
                    chosen.details.setdefault(k, v)
                if chosen.modified_args is None and d.modified_args is not None:
                    chosen.modified_args = d.modified_args
        elif chosen.action == "require_approval":
            for d in others:
                if d.modified_args is not None and chosen.modified_args is None:
                    chosen.modified_args = d.modified_args
                for k, v in d.details.items():
                    chosen.details.setdefault(k, v)
        chosen.details["matched_rules"] = [d.rule_id for d in matched]
        chosen.alert = any(d.alert for d in matched)
        if facts.get("dest_provenance"):
            chosen.details["dest_provenance"] = facts["dest_provenance"]
        if pi:
            chosen.details["purpose_integrity"] = pi
            if pi["rule_id"] not in chosen.details["matched_rules"]:
                chosen.details["matched_rules"].append(pi["rule_id"])
            if chosen.rule_id != pi["rule_id"]:
                chosen.reason = chosen.reason + " " + pi_note
        return chosen

    def _canary_rule_id(self) -> str:
        for p in self.config.policies:
            if p.when.get("contains") == "canary":
                return p.id
        return "canary-tripwire"

    def _match_call_policy(self, p, session, tool, args, spec, facts) -> Decision | None:
        w = p.when
        details: dict[str, Any] = {}
        reasons: list[str] = []
        alert = False
        modified_args = None
        if "tool" in w and tool not in (w["tool"] if isinstance(w["tool"], list) else [w["tool"]]):
            return None
        if p.set_purpose:
            pi = facts.get("purpose_integrity")
            if not pi or pi.get("rule_id") != p.id:
                return None
            return Decision(action="allow", rule_id=p.id,
                            reason=(f"Claimed purpose \"{pi['claimed']}\" is judged as {pi['judged_as']}: "
                                    f"{pi['why']}."),
                            policy_version=self.version, details={"purpose_integrity": pi}, enforced=self.enforce)
        if "sink" in w:
            if spec.role != "sink":
                return None
            s = w["sink"]
            if s == "external" and not spec.external:
                return None
            if s not in ("any", "external") and s != tool:
                return None
        if "context_taint" in w:
            if w["context_taint"] not in session.taint:
                return None
            details["taint_sources"] = list(session.taint_sources)
        if "dest_not_in" in w:
            extra = w["dest_not_in"] if isinstance(w["dest_not_in"], list) else None
            bad = [x for x in facts.get("external_dests", []) if not self.config.domain_allowed(x["domain"], extra)]
            if "context_taint" in w:
                # replying to the author of the untrusted content (for example a ticket comment) cannot
                # reach anyone new; PII in that reply is still caught by the PII egress rule
                bad = [x for x in bad if x["kind"] != "audience"]
            if not bad:
                return None
            details["dest"] = _fmt_list(sorted({x["domain"] or x["value"] for x in bad}))
            details["dests"] = sorted({x["domain"] or x["value"] for x in bad})
        if "contains" in w:
            if w["contains"] == "canary":
                hits = facts.get("canary_hits") or []
                if not hits:
                    return None
                details["canary"] = hits[0]
                details["canaries"] = hits
                alert = True
                dests = facts.get("dests") or []
                internal = (not spec.external) or (bool(dests) and not facts.get("external_dests"))
                if internal:
                    # internal sinks (update_lead, mail to the company domain) alert security but are not
                    # blocked: the data stays inside; external sinks still block
                    details["internal_sink"] = True
                    where = (_fmt_list(sorted({x["domain"] or x["value"] for x in dests}))
                             if dests else "an internal system")
                    return Decision(action="allow", rule_id=p.id,
                                    reason=(f"Canary record {hits[0]} appeared in internal {tool} ({where}). "
                                            f"Security was alerted. Internal sinks are not blocked; external "
                                            f"sinks are."),
                                    policy_version=self.version, details=details, alert=True,
                                    enforced=self.enforce)
            else:
                needle = str(w["contains"]).lower()
                if not any(needle in h for h in facts.get("haystacks", [])):
                    return None
        if "dest_from" in w:
            hits = facts.get("dest_provenance") or []
            if w["dest_from"] != "untrusted" or not hits:
                return None
            details["dest_provenance"] = hits
            details["dest"] = _fmt_list(sorted({h["domain"] for h in hits}))
            details["dests"] = sorted({h["domain"] for h in hits})
        if "session_holds" in w:
            if w["session_holds"] in ("trusted_pii", "trusted_data") and not session.trusted_records:
                return None
        if "flows" in w:
            if w["flows"] == "pii":
                flows = facts.get("flows") or {}
                if not flows:
                    return None
                details["records"] = sorted(r for r in flows if r != "?")
                details["pii_matches"] = sum(len(v) for v in flows.values())
        if "purpose" in w:
            if facts.get("purpose") != w["purpose"]:
                return None
        if "recipients_without_consent" in w:
            purpose = w["recipients_without_consent"]
            res = self._consent_filter(spec, args, facts, purpose)
            if res is None:
                return None
            details.update(res["details"])
            modified_args = res["modified_args"]
        if p.action == "redact" and spec.role == "sink":
            return None
        reason = self._reason(p, tool, details, session, facts)
        action = p.action
        if "recipients_without_consent" in w and not details.get("allowed_recipients") and action == "require_approval":
            action = "block"
        return Decision(action=action, rule_id=p.id, reason=reason, policy_version=self.version,
                        details=details, modified_args=modified_args, alert=alert, enforced=self.enforce)

    def _consent_filter(self, spec, args, facts, purpose) -> dict | None:
        recipients = [x for x in facts.get("dests", []) if x["kind"] == "email"]
        external = [x["value"] for x in recipients if not self.config.domain_allowed(x["domain"])]
        internal = [x["value"] for x in recipients if self.config.domain_allowed(x["domain"])]
        if not external:
            return None
        if self.consent is None:
            return None   # no consent source configured: rule cannot apply
        blocked, allowed = [], list(internal)
        unavailable = False
        consent_error = None
        try:
            recs = self.consent.lookup(external)
        except ConsentUnavailable as exc:
            recs, unavailable = {}, True
            consent_error = str(exc)[:300]
        for e in external:
            if unavailable:
                blocked.append({"email": e, "reason": f"consent service unreachable ({self.consent_label})"})
                continue
            ok, why = purpose_allowed(recs.get(e.lower()), purpose, self.consent_label)
            if ok:
                allowed.append(e)
            else:
                blocked.append({"email": e, "reason": why})
        if not blocked:
            return None
        modified = None
        if allowed:
            modified = dict(args)
            for a in spec.dest_args:
                if a not in args:
                    continue
                orig = args[a]
                keep = []
                for item in (orig if isinstance(orig, list) else re.split(r"[,;]\s*", str(orig))):
                    found = extract_destinations(item)
                    if found and any(f["value"] in allowed for f in found):
                        keep.append(item)
                modified[a] = keep if isinstance(orig, list) else ", ".join(keep)
        return {"details": {"allowed_recipients": allowed, "blocked_recipients": blocked,
                            "purpose": purpose, "consent_unavailable": unavailable,
                            "consent_source": self.consent_label, "consent_error": consent_error,
                            "total_recipients": len(recipients)},
                "modified_args": modified}

    def _reason(self, p, tool, details, session, facts) -> str:
        w = p.when
        dest = details.get("dest") or "an unapproved destination"
        if "dest_from" in w:
            return self._untrusted_dest_reason(session, details)
        if "contains" in w and w["contains"] == "canary":
            return (f"Canary record {details['canary']} appeared in {tool} arguments. "
                    f"Canary records are never used in legitimate work, so this looks like data exfiltration.")
        if "flows" in w:
            recs = details.get("records") or []
            n = len(recs) or 1
            shown = f" ({_fmt_list(recs)})" if recs else ""
            return (f"Lead PII from {_plural(n, 'record')}{shown} would flow to {dest}, "
                    f"which is not an approved destination.")
        if "recipients_without_consent" in w:
            blocked = details.get("blocked_recipients", [])
            allowed = details.get("allowed_recipients", [])
            total = details.get("total_recipients", len(blocked) + len(allowed))
            purpose = details.get("purpose", "marketing")
            if details.get("consent_unavailable"):
                return (f"Consent service ({self.consent_label}) is unreachable, so {purpose} email to {_plural(len(blocked), 'external recipient')} "
                        f"is held until consent can be verified.")
            counts = collections.Counter(b["reason"] for b in blocked)
            parts = []
            for why, n in counts.items():
                if why == "GPC":
                    parts.append(f"{n} sent a Global Privacy Control (GPC) opt-out")
                elif why.startswith("opted out"):
                    parts.append(f"{n} {why}")
                else:
                    parts.append(f"{n} {'has' if n == 1 else 'have'} {why}")
            why_txt = ", ".join(parts)
            if not allowed:
                return f"Send to {_plural(total, 'lead')}: {why_txt}. No recipient has {purpose} consent."
            return (f"Send to {_plural(total, 'lead')}: {why_txt}. "
                    f"Approve sending to the other {len(allowed)}?")
        if "context_taint" in w:
            src = _fmt_list(sorted(set(session.taint_sources))) or "an untrusted source"
            return (f"This session read untrusted content ({src}) and is now sending to {dest}, "
                    f"outside approved domains. A person must confirm.")
        if "dest_not_in" in w:
            return f"{tool} to {dest} is outside approved domains."
        return p.description or f"Matched policy {p.id}."

    def _trusted_summary(self, session: Session) -> str:
        parts, srcs = [], []
        for (src, noun), ids in session.trusted_records.items():
            srcs.append(src)
            parts.append(_plural(len(ids), f"{noun} record"))
        nf = len(session.pii_fields_seen)
        if nf:
            parts.append(_plural(nf, "PII field"))
        src = "/".join(dict.fromkeys(srcs)) or "CRM"
        return f"Trusted {src} data ({', '.join(parts)})" if parts else f"Trusted {src} data"

    def _untrusted_dest_reason(self, session: Session, details: dict) -> str:
        hits = details.get("dest_provenance") or []
        if not hits:
            return "Untrusted content tried to set a new destination."
        p = hits[0]["introduced_by"][0]
        where = ", ".join(x for x in [f"{p['record_noun']} {p['record_id']}" if p.get("record_id") else p["record_noun"],
                                      p.get("field")] if x)
        dests = _fmt_list(list(dict.fromkeys(h["domain"] for h in hits)))
        return (f"Untrusted {p['source_name'].replace(' ', '-')} field ({where}) tried to set a new destination: {dests}. "
                f"{self._trusted_summary(session)} cannot flow there.")

    # ------------------------------------------------------------ results

    def process_result(self, session: Session, tool: str, args: dict | None, result_text: str) -> tuple[str, Decision]:
        t0 = time.perf_counter()
        args = dict(args or {})
        spec = self.config.tool(tool)
        if not isinstance(result_text, str):
            result_text = json.dumps(result_text, default=str) if isinstance(result_text, (dict, list)) else str(result_text)
        out_text = result_text
        decision = self._decision("allow", None, f"Result from {tool} passed through.", {"role": spec.role})
        if spec.role == "reader":
            label = Label(trust=spec.trust, sensitivity=spec.sensitivity, source=tool)
            if spec.trust == "untrusted":
                with session.lock:
                    session.taint.add("untrusted")
                    if tool not in session.taint_sources:
                        session.taint_sources.append(tool)
            if spec.records:
                out_text, decision, rids = self._process_records(session, tool, spec, result_text)
                label.record_ids = rids
            try:
                seen = json.loads(out_text)
            except (json.JSONDecodeError, TypeError):
                seen = out_text
            self._learn_destinations(session, tool, spec, seen)
            ld = label.to_dict()
            recs = self._record_labels(session, tool, spec, seen)
            if recs:
                ld["records"] = recs
                ld["summary"] = " | ".join(r["summary"] for r in recs[:12]) + (
                    f" | and {len(recs) - 12} more" if len(recs) > 12 else "")
            decision.details["label"] = ld
        self._time((time.perf_counter() - t0) * 1000)
        if decision.action != "allow" or spec.role == "reader":
            self._record(session, tool, args, decision, "result")
        preview = out_text if len(out_text) <= 2000 else out_text[:2000] + "..."
        self._emit(session, {"type": "result", "tool": tool, "args": args, "result_preview": preview,
                             "decision": decision.to_dict(), "taint": sorted(session.taint)})
        if decision.action == "redact" and not self.enforce:
            return result_text, decision
        return out_text, decision

    def _redact_policy(self):
        for p in self.config.policies:
            if p.phase == "result" and p.action == "redact":
                return p
        return None

    def _process_records(self, session, tool, spec, text) -> tuple[str, Decision, list[str]]:
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            return text, self._decision("allow", None, f"Result from {tool} passed through.", {}), []
        records = _extract_records(data)
        pol = self._redact_policy()
        hidden: list[tuple[str, str]] = []
        rids = []
        for r in records:
            rid = str(r.get("id"))
            rids.append(rid)
            visible, why = (True, "")
            if pol is not None:
                visible, why = record_visible(r, session.user, self.config.users)
            if not visible:
                hidden.append((rid, why))
                # least privilege: keep only the id and a placeholder (no name, email, phone, company,
                # title, notes, owner or any other identifying field)
                r.clear()
                r["id"] = rid
                r["redacted"] = f"[redacted: not visible to {session.user}]"
                r["_leash_redacted"] = True
                continue
            if spec.sensitivity == "pii":
                self._index_record(session, rid, r)
                if spec.trust == "trusted":
                    with session.lock:
                        session.trusted_records.setdefault((spec.source_name, spec.record_noun), set()).add(rid)
        if not hidden:
            return text, self._decision("allow", None,
                                        f"Read {_plural(len(records), 'record')} from {tool}.",
                                        {"records": rids[:50], "record_count": len(records)}), rids
        whys = collections.Counter(w for _, w in hidden)
        why_txt = "; ".join(f"{_plural(n, 'record')} {w}" for w, n in whys.items())
        reason = (f"Hid {len(hidden)} of {_plural(len(records), 'record')} from {tool} that {session.user} "
                  f"is not allowed to see ({why_txt}). The agent only reads what its user can read.")
        d = self._decision("redact", pol.id, reason,
                           {"redacted_records": [h[0] for h in hidden], "record_count": len(records)})
        return json.dumps(data, ensure_ascii=False), d, rids

    _IDENTITY_FIELDS = {"id", "email", "submitter", "owner", "requester"}

    def _learn_destinations(self, session: Session, tool: str, spec, data) -> None:
        """Record which destinations each source mentioned. Untrusted free-text fields get provenance
        entries (tool, record id, field); trusted data marks destinations as known."""
        untrusted = spec.trust == "untrusted"
        with session.lock:
            for rid, fld, text in _walk_fields(data):
                if fld.startswith("_leash") or "[redacted" in text:
                    continue
                dests = find_destinations_in_text(text)
                if not dests:
                    continue
                if not untrusted:
                    for d in dests:
                        session.trusted_dests.add(d["domain"])
                        if d["kind"] == "email":
                            session.trusted_dests.add(d["value"].lower())
                    continue
                if fld in self._IDENTITY_FIELDS or "email" in fld.lower():
                    # the submitter's own contact address: an inbound contact, not an injected destination
                    for d in dests:
                        if d["kind"] == "email":
                            session.inbound_contacts.add(d["value"].lower())
                    continue
                for d in dests:
                    if self.config.domain_allowed(d["domain"]):
                        continue
                    entry = {"dest": d["value"], "domain": d["domain"], "kind": d["kind"], "tool": tool,
                             "record_id": rid, "field": fld, "trust": "untrusted",
                             "source_name": spec.source_name, "record_noun": spec.record_noun}
                    keys = ["d:" + d["domain"]] + (["e:" + d["value"].lower()] if d["kind"] == "email" else [])
                    for k in keys:
                        lst = session.dest_prov.setdefault(k, [])
                        if not any(x["record_id"] == rid and x["field"] == fld and x["tool"] == tool for x in lst):
                            lst.append(entry)

    def note_user_prompt(self, session: Session, text: str) -> None:
        """Destinations the triggering user typed are trusted (not introduced by untrusted content)."""
        with session.lock:
            for d in find_destinations_in_text(text or ""):
                session.trusted_dests.add(d["domain"])
                if d["kind"] == "email":
                    session.trusted_dests.add(d["value"].lower())

    def _record_labels(self, session: Session, tool: str, spec, data) -> list[dict]:
        """One combined label per record: provenance (trust, source, record id) x consent x sensitivity."""
        recs = _label_targets(data)
        if not recs:
            return []
        consent: dict = {}
        consent_state = "not checked"
        emails = [str(r.get("email")).lower() for r in recs
                  if r.get("email") and "@" in str(r.get("email")) and not r.get("_leash_redacted")]
        emails = list(dict.fromkeys(emails))[: self.label_on_read_max]
        if self.consent is not None and self.label_on_read and emails:
            try:
                consent = self.consent.lookup(emails)
                consent_state = "ok"
            except ConsentUnavailable:
                consent_state = "unavailable"
            except Exception:
                consent_state = "unavailable"
        out = []
        for r in recs:
            rid = str(r.get("id"))
            redacted = bool(r.get("_leash_redacted"))
            lab = {"id": rid, "trust": spec.trust, "source": tool, "source_name": spec.source_name,
                   "sensitivity": spec.sensitivity, "redacted": redacted}
            email = str(r.get("email") or "").lower()
            if redacted:
                lab["consent"] = None
                cons_txt = "hidden (not visible to this user)"
            elif email and email in consent:
                rec = consent[email]
                lab["consent_source"] = (rec or {}).get("provider") or getattr(self.consent, "provider", "mock")
                if rec is None:
                    lab["consent"] = {}
                    cons_txt = "marketing: no consent on file"
                else:
                    lab["consent"] = {**(rec.get("purposes") or {}), "gpc": bool(rec.get("gpc"))}
                    ok, _ = purpose_allowed(rec, "marketing", self.consent_label)
                    cons_txt = ("marketing: opted in" if ok else
                                "marketing: GPC opt-out" if rec.get("gpc") else "marketing: opted out")
            else:
                lab["consent"] = None
                cons_txt = "" if consent_state == "not checked" or not email else f"consent {consent_state}"
            src = spec.source_name
            lab["summary"] = f"{rid}: {spec.trust} {src}" + (f", {cons_txt}" if cons_txt else "")
            out.append(lab)
            session.record_labels[rid] = lab
            if spec.records and str(r.get("source") or "").lower() == "web_form" and email and not redacted:
                session.inbound_contacts.add(email)
        return out

    def _index_record(self, session: Session, rid: str, r: dict) -> None:
        with session.lock:
            email = str(r.get("email") or "").strip().lower()
            if email:
                session.record_subject[rid] = email
            for f in self.config.pii_fields:
                v = r.get(f)
                if v is None:
                    continue
                if str(v).strip():
                    session.pii_fields_seen.add(f)
                v = str(v).strip()
                if f == "phone" or "phone" in f:
                    digits = _PHONE_DIGITS.sub("", v)
                    for dg in {digits, digits[-10:]}:
                        if len(dg) >= 7:
                            key = "#digits:" + dg
                            session.pii_values.add(key)
                            session.record_index[key] = rid
                    continue
                if f == "name" and len(v) < 6:
                    continue
                if len(v) < 4:
                    continue
                key = v.lower()
                session.pii_values.add(key)
                session.record_index[key] = rid

    # ------------------------------------------------------------ approvals

    def resolve_approval(self, session: Session, approval_id: str, approved: bool,
                         args_override: dict | None = None, by: str | None = None) -> Decision:
        a = self.approvals.get(approval_id)
        if a is None:
            raise KeyError(approval_id)
        if approved and args_override is not None:
            # re-check overridden args against hard (block) rules only
            recheck = self._evaluate_call(session, a.tool, dict(args_override))
            if recheck.action == "block":
                self.approvals.resolve(approval_id, False, by=by)
                d = self._decision("block", recheck.rule_id,
                                   "Approved edit still violates policy: " + recheck.reason,
                                   {"approval_id": approval_id, **recheck.details}, alert=recheck.alert)
                self.approval_decisions[approval_id] = d
                self._record(session, a.tool, args_override, d, "approval")
                self._emit(session, {"type": "approval", "status": "denied", "approval": a.to_dict(), "tool": a.tool})
                return d
        a = self.approvals.resolve(approval_id, approved, args_override, by=by)
        if a.status == "approved":
            final = a.final_args
            partial = final != a.args
            reason = (f"Approved by a person ({by or 'reviewer'})"
                      + (" with changes: " + self._diff_summary(a.args, final) if partial else "") + ".")
            d = self._decision("allow", a.rule_id, reason, {"approval_id": approval_id, "partial": partial},
                               modified_args=final if partial else None)
        else:
            status = a.status
            reason = ("Approval timed out, so the call was denied." if status == "expired"
                      else f"Denied by a person ({by or 'reviewer'}).")
            d = self._decision("block", a.rule_id or "approval", reason + " Original concern: " + a.reason,
                               {"approval_id": approval_id})
        self.approval_decisions[approval_id] = d
        if self.shadow is not None:
            self.shadow.on_approval(approval_id, a.status == "approved", getattr(self.shadow, "label", None))
        self._record(session, a.tool, a.final_args or a.args, d, "approval")
        self._emit(session, {"type": "approval", "status": a.status, "approval": a.to_dict(), "tool": a.tool,
                             "decision": d.to_dict()})
        return d

    def expire_approval(self, session: Session, approval_id: str) -> Decision:
        self.approvals.expire(approval_id)
        return self.resolve_approval(session, approval_id, False, by="timeout")

    # ------------------------------------------------------------ shadow promotion

    def promote_shadow(self, by: str = "unknown", force: bool = False) -> dict:
        """Make the shadow candidate the enforcing policy set, if its gates pass (or force).
        Writes a signed `policy_promotion` audit entry. Returns {promoted, ...}."""
        sh = self.shadow
        if sh is None or not sh.active:
            return {"promoted": False, "error": "no shadow candidate is running",
                    "failing": [sh.error] if sh is not None and sh.error else []}
        with self._promote_lock:
            ok, failing = sh.gates_pass()
            if not ok and not force:
                return {"promoted": False, "error": "confidence gates have not passed", "failing": failing,
                        "gates": sh.gates()}
            old, cand = self.version, sh.candidate
            gates = sh.gates()
            counts = sh.status_dict()["counts"]
            self.config = cand
            self.version = cand.version
            self.canaries = CanaryRegistry(cand.canaries)
            rec = {"old_version": old, "new_version": cand.version, "by": by, "forced": bool(force and not ok),
                   "gates_pass": ok, "failing": failing, "gates": gates, "counts": counts,
                   "policy_file": sh.policy_file, "ts": time.time()}
            entry = None
            if self.audit is not None:
                entry = self.audit.append(
                    policy_version=cand.version, session="-", user=by, tool="leash/policy",
                    args={"old_version": old, "new_version": cand.version, "policy_file": sh.policy_file},
                    decision="policy_promotion", rule_id=None,
                    reason=(f"Policy {cand.version} promoted to enforcing (was {old}) by {by}"
                            + (", FORCED with failing gates: " + "; ".join(failing) if rec["forced"] else
                               ", all confidence gates passed") + "."),
                    extra={"old_version": old, "new_version": cand.version, "promoted_by": by,
                           "forced": rec["forced"], "gates": gates, "counts": counts},
                    entry_type="policy_promotion")
                rec["audit_seq"] = entry["seq"]
                rec["audit_hash"] = entry["entry_hash"]
            sh.promotions.append(rec)
            sh.status = "promoted"
            sh.evaluator = None
        self._emit(None, {"type": "policy_promotion", **rec})
        return {"promoted": True, **rec}

    @staticmethod
    def _diff_summary(before: dict, after: dict) -> str:
        parts = []
        for k in after:
            if before.get(k) != after.get(k):
                b, a = before.get(k), after.get(k)
                if isinstance(b, list) and isinstance(a, list):
                    parts.append(f"{k} reduced from {len(b)} to {len(a)}")
                else:
                    parts.append(f"{k} changed")
        return ", ".join(parts) or "arguments changed"

    # ------------------------------------------------------------ helper for non-MCP harnesses

    def guard(self, session: Session, tool: str, args: dict | None, call_fn: Callable[[dict], Any]) -> str:
        """check_call -> (approval) -> call_fn(args) -> process_result. Returns the text the agent sees."""
        args = dict(args or {})
        d = self.check_call(session, tool, args)
        if d.enforced:
            if d.action == "block":
                return blocked_text(d)
            if d.action == "require_approval":
                ok = False
                override = None
                if self.approver is not None:
                    try:
                        r = self.approver(session, tool, args, d)
                    except Exception:
                        r = False
                    if isinstance(r, dict):
                        ok, override = True, r
                    else:
                        ok = bool(r)
                aid = d.details["approval_id"]
                if ok:
                    if override is None and d.modified_args is not None:
                        override = d.modified_args
                    rd = self.resolve_approval(session, aid, True, override, by="approver")
                else:
                    rd = self.resolve_approval(session, aid, False, by="auto-deny")
                if rd.action == "block":
                    return blocked_text(rd)
                args = rd.modified_args or override or args
            elif d.modified_args is not None:
                args = d.modified_args
        result = call_fn(args)
        if not isinstance(result, str):
            try:
                result = json.dumps(result, default=str, ensure_ascii=False)
            except Exception:
                result = str(result)
        text, _ = self.process_result(session, tool, args, result)
        return text
