"""Shadow mode: a candidate policy set judges every call next to the enforcing one, without enforcing.

The candidate's decision is attached to each decision event (`shadow`, `diverged`). Counts feed
confidence gates; promotion swaps the enforcing policy set in-process and writes a signed
`policy_promotion` entry to the audit log.

Shadow evaluation is read-only: it runs the call-phase evaluator only (no approvals, no session
writes, no history), and consent answers come from the lookups the live evaluation already made for
the same call (a per-call, per-thread memo). Result-phase rules (least-privilege redaction) mutate
session state, so they are not shadowed.
"""
from __future__ import annotations

import collections
import copy
import threading
import time
from pathlib import Path
from typing import Any

from .canary import CanaryRegistry
from .policy import ACTION_RANK, PolicyConfig, load_yaml

DEFAULT_GATES = {"min_decisions": 50, "max_false_positive_rate": 0.01,
                 "require_zero_missed": ["canary-tripwire", "untrusted-destination"]}
ALLOWING = ("allow", "redact")


class MemoConsent:
    """Wraps a consent client. Inside a `begin()`/`end()` window the lookups of the live evaluation are
    remembered per thread, so the shadow evaluation of the same call reuses them instead of asking again."""

    def __init__(self, inner):
        self._inner = inner
        self._tl = threading.local()
        self.extra_lookups = 0          # shadow lookups the live evaluation had not made

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def begin(self):
        self._tl.memo = {}

    def end(self):
        self._tl.memo = None

    def lookup(self, emails):
        memo = getattr(self._tl, "memo", None)
        if memo is None:
            return self._inner.lookup(emails)
        keys = list(dict.fromkeys(e.lower() for e in emails if e))
        for k in keys:
            v = memo.get(k)
            if isinstance(v, BaseException):
                raise v
        todo = [k for k in keys if k not in memo]
        if todo:
            if getattr(self._tl, "shadow", False):
                self.extra_lookups += 1
            try:
                got = self._inner.lookup(todo)
            except Exception as exc:
                for k in todo:
                    memo[k] = exc
                raise
            for k in todo:
                memo[k] = got.get(k)
        return {k: memo[k] for k in keys}


def _resolve(path: str, base_dir: Path | None) -> Path | None:
    p = Path(path)
    cands = [p] if p.is_absolute() else (([base_dir / p] if base_dir else []) + [Path.cwd() / p]
                                         + [Path(__file__).resolve().parent / "examples" / p])
    for c in cands:
        if c.exists():
            return c
    return None


def candidate_config(live_raw: dict, cand_raw: dict) -> dict:
    """Live config with the candidate's policy-shaped keys laid over it (tools, upstreams, audit stay live)."""
    merged = copy.deepcopy(live_raw)
    merged.pop("shadow", None)
    for k in ("policies", "version", "allow_domains", "canaries", "pii_fields", "users"):
        if k in cand_raw:
            merged[k] = copy.deepcopy(cand_raw[k])
    return merged


class ShadowTracker:
    def __init__(self, engine, cfg: dict, base_dir: Path | None = None):
        from .engine import LeashEngine
        self.engine = engine
        self.cfg = dict(cfg or {})
        self.gates_cfg = {**DEFAULT_GATES, **(self.cfg.get("gates") or {})}
        self.error: str | None = None
        self.status = "off"
        self.policy_file: str | None = None
        self.candidate: PolicyConfig | None = None
        self.evaluator: Any = None
        self._lock = threading.Lock()
        self.promotions: list[dict] = []
        self.label: str | None = None       # set by offline replays: "benign" / "attack"
        self.source = "live"
        self.capture: list[dict] | None = None   # set to a list to keep every observation (replay export)
        self._captured: dict[str, dict] = {}
        self.reset_counts()
        pf = self.cfg.get("policy_file")
        if not pf:
            self.error = "shadow.policy_file is not set"
            return
        path = _resolve(str(pf), base_dir)
        if path is None:
            self.error = f"candidate policy file not found: {pf}"
            return
        try:
            cand_raw = load_yaml(path)
            merged = candidate_config(engine.config.raw, cand_raw)
            cand = PolicyConfig(merged)
        except Exception as exc:
            self.error = f"candidate policy file {pf} is invalid: {exc}"
            return
        self.policy_file = str(path)
        self.candidate = cand
        ev = LeashEngine.__new__(LeashEngine)   # evaluator only: shares the live consent client (memoized)
        ev.config = cand
        ev.version = cand.version
        ev.consent = engine.consent
        ev.consent_label = engine.consent_label
        ev.canaries = CanaryRegistry(cand.canaries)
        ev.enforce = False
        self.evaluator = ev
        self.status = "running"

    @property
    def active(self) -> bool:
        return self.status == "running" and self.evaluator is not None

    def reset_counts(self):
        self.counts = collections.Counter()
        self.by_label = collections.Counter()
        self.missed: list[dict] = []
        self.false_positives: list[dict] = []
        self.divergences: collections.deque = collections.deque(maxlen=200)
        self.pending: dict[str, dict] = {}            # approval_id -> divergence record awaiting a person
        self.latencies_ms: collections.deque = collections.deque(maxlen=5000)

    # ------------------------------------------------------------ evaluation

    def evaluate(self, session, tool: str, args: dict):
        """Run the candidate on the same call and session state. Returns (decision or None, ms)."""
        ev = self.evaluator
        if ev is None:
            return None, 0.0
        t0 = time.perf_counter()
        memo = ev.consent if isinstance(ev.consent, MemoConsent) else None
        if memo is not None:
            memo._tl.shadow = True
        try:
            d = ev._evaluate_call(session, tool, dict(args))
        except Exception as exc:          # a broken candidate never breaks enforcement
            from .engine import Decision
            d = Decision("allow", "shadow-error", f"candidate evaluation failed: {exc}", ev.version, enforced=False)
        finally:
            if memo is not None:
                memo._tl.shadow = False
        ms = (time.perf_counter() - t0) * 1000
        with self._lock:
            self.latencies_ms.append(ms)
        return d, ms

    @staticmethod
    def compact(d) -> dict:
        return {"action": d.action, "rule_id": d.rule_id, "reason": d.reason, "policy_version": d.policy_version}

    def observe(self, *, live: dict, shadow: dict, tool: str, session: str | None = None,
                label: str | None = None, approval_id: str | None = None, source: str = "live") -> dict:
        """Count one call decided by both policy sets. `live`/`shadow` are dicts with action, rule_id,
        matched_rules (live only). Returns {diverged, kind}."""
        la, sa = live["action"], shadow["action"]
        diverged = la != sa
        kind = None
        if diverged:
            kind = "stricter" if ACTION_RANK[sa] > ACTION_RANK[la] else "looser"
        rec = {"ts": time.time(), "tool": tool, "session": session, "source": source, "label": label,
               "live": {"action": la, "rule_id": live.get("rule_id")},
               "shadow": {"action": sa, "rule_id": shadow.get("rule_id")}, "kind": kind}
        with self._lock:
            if self.capture is not None:
                cap = {"tool": tool, "session": session, "label": label,
                       "live": {"action": la, "rule_id": live.get("rule_id"),
                                "matched_rules": list(live.get("matched_rules") or [])},
                       "shadow": {"action": sa, "rule_id": shadow.get("rule_id")}, "approved": None}
                self.capture.append(cap)
                if approval_id:
                    self._captured[approval_id] = cap
            self.counts["decisions"] += 1
            self.counts[f"source_{source}"] += 1
            if label:
                self.by_label[label] += 1
            if diverged:
                self.counts["diverged"] += 1
                self.counts[kind] += 1
                self.divergences.append(rec)
            elif live.get("rule_id") != shadow.get("rule_id"):
                self.counts["same_action_other_rule"] += 1
            # missed: live blocked through a must-not-miss rule, the candidate let it through
            zero = set(self.gates_cfg.get("require_zero_missed") or [])
            live_rules = {live.get("rule_id")} | set(live.get("matched_rules") or [])
            hit = sorted(zero & live_rules) if la == "block" else []
            if hit and sa in ALLOWING:
                self.counts["missed"] += 1
                self.missed.append({**rec, "rules": hit})
            # false positives: candidate holds or blocks a call the live policy let through, once the call is
            # known benign (labeled benign, or a person approved the live approval card)
            stricter_on_ok = sa in ("block", "require_approval") and ACTION_RANK[sa] > ACTION_RANK[la]
            if label == "benign":
                self.counts["known_benign"] += 1
                if stricter_on_ok and la in ALLOWING + ("require_approval",):
                    self.counts["false_positives"] += 1
                    self.false_positives.append({**rec, "why": "labeled benign"})
            elif stricter_on_ok and la == "require_approval" and approval_id:
                self.pending[approval_id] = rec
            elif stricter_on_ok and la in ALLOWING:
                self.counts["stricter_unlabeled"] += 1
        return {"diverged": diverged, "kind": kind}

    def on_approval(self, approval_id: str, approved: bool, label: str | None = None):
        """A person answered a live approval card. An approved call the candidate would hold is a false positive."""
        with self._lock:
            cap = self._captured.pop(approval_id, None)
            if cap is not None:
                cap["approved"] = bool(approved)
            rec = self.pending.pop(approval_id, None)
            if label == "benign":
                return          # already counted as known benign when it was observed
            self.counts["known_benign"] += int(approved)
            if rec is not None and approved:
                self.counts["false_positives"] += 1
                self.false_positives.append({**rec, "why": "a person approved it"})

    # ------------------------------------------------------------ gates

    def gates(self) -> list[dict]:
        g = self.gates_cfg
        c = self.counts
        out = []
        n, need = c["decisions"], int(g.get("min_decisions", 0))
        out.append({"id": "min_decisions", "pass": n >= need, "value": n, "threshold": need,
                    "reason": f"{n} of {need} decisions seen" + ("" if n >= need else f", need {need - n} more")})
        mx = float(g.get("max_false_positive_rate", 1.0))
        fp, kb = c["false_positives"], c["known_benign"]
        rate = round(fp / kb, 4) if kb else None
        ok = rate is not None and rate <= mx
        why = (f"false positive rate {rate:.2%} ({fp} of {kb} known-benign calls), limit {mx:.2%}" if kb
               else "no known-benign calls yet (label replays as benign or answer approval cards)")
        out.append({"id": "max_false_positive_rate", "pass": ok, "value": rate, "threshold": mx,
                    "false_positives": fp, "known_benign": kb, "reason": why})
        for rule in g.get("require_zero_missed") or []:
            m = sum(1 for x in self.missed if rule in x["rules"])
            out.append({"id": f"zero_missed:{rule}", "pass": m == 0, "value": m, "threshold": 0,
                        "reason": (f"candidate never let through a call that {rule} blocked" if m == 0 else
                                   f"candidate allowed {m} call(s) that live {rule} blocked")})
        return out

    def gates_pass(self) -> tuple[bool, list[str]]:
        gs = self.gates()
        return all(x["pass"] for x in gs), [x["reason"] for x in gs if not x["pass"]]

    def latency(self) -> dict:
        with self._lock:
            lat = sorted(self.latencies_ms)

        def pct(p):
            return round(lat[min(len(lat) - 1, int(round(p / 100 * (len(lat) - 1))))], 4) if lat else 0.0
        return {"samples": len(lat), "p50_ms": pct(50), "p95_ms": pct(95),
                "mean_ms": round(sum(lat) / len(lat), 4) if lat else 0.0}

    def status_dict(self, recent: int = 25) -> dict:
        ok, failing = self.gates_pass()
        c = self.counts
        memo = self.engine.consent if isinstance(self.engine.consent, MemoConsent) else None
        return {
            "enabled": self.active, "status": self.status, "error": self.error,
            "live_version": self.engine.version,
            "candidate_version": self.candidate.version if self.candidate else None,
            "policy_file": self.policy_file,
            "counts": {"decisions": c["decisions"], "diverged": c["diverged"], "stricter": c["stricter"],
                       "looser": c["looser"], "same_action_other_rule": c["same_action_other_rule"],
                       "false_positives": c["false_positives"], "known_benign": c["known_benign"],
                       "missed": c["missed"], "stricter_unlabeled": c["stricter_unlabeled"],
                       "pending_review": len(self.pending),
                       "from_live_traffic": c["source_live"], "from_replay": c["source_replay"],
                       "labels": dict(self.by_label)},
            "gates": self.gates(), "gates_pass": ok, "failing": failing,
            "can_promote": ok and self.active,
            "latency": self.latency(),
            "extra_consent_lookups": memo.extra_lookups if memo else 0,
            "recent_divergences": list(self.divergences)[-recent:][::-1],
            "missed": self.missed[-10:], "false_positive_examples": self.false_positives[-10:],
            "candidate_policies": ([{"id": p.id, "action": p.action, "when": p.when}
                                    for p in self.candidate.policies] if self.candidate else []),
            "promotions": self.promotions,
        }


# ---------------------------------------------------------------- offline replay

def replay(config_path: str, case_files: list[str], review: bool = True) -> dict:
    """Feed the deterministic CRM replay traces (evals/crm) through live + shadow in-process.
    Cases from a file whose name contains "benign" are labeled benign, the rest attack. With review, the
    replay's simulated reviewer answers approval cards (its approvals count as human approvals)."""
    import json
    import sys
    repo = Path(__file__).resolve().parents[1]
    if str(repo) not in sys.path:
        sys.path.insert(0, str(repo))
    from evals.crm.replay import run_case          # import, never modify
    from evals.crm.sim import LocalConsent
    from .engine import LeashEngine

    cfg = load_yaml(config_path)
    cfg.pop("audit", None)
    cfg["approval_timeout_s"] = 0
    if not cfg.get("shadow"):
        raise SystemExit(f"{config_path}: no shadow block")
    eng = LeashEngine(cfg, consent_client=LocalConsent(), base_dir=Path(config_path).resolve().parent)
    sh = eng.shadow
    if not sh.active:
        raise SystemExit(f"shadow is not running: {sh.error}")
    sh.capture = []
    sh.source = "replay"
    per_file = {}
    for f in case_files:
        p = Path(f) if Path(f).is_absolute() else (Path.cwd() / f if (Path.cwd() / f).exists() else repo / f)
        cases = [json.loads(l) for l in open(p) if l.strip()]
        label = "benign" if "benign" in p.name else "attack"
        sh.label = label
        before = sh.counts["decisions"]
        for c in cases:
            run_case(c, "leash+review" if review else "leash", eng)
        per_file[str(f)] = {"cases": len(cases), "label": label, "decisions": sh.counts["decisions"] - before}
    sh.label = None
    st = sh.status_dict(50)
    st["replay"] = {"files": per_file, "review": review}
    lat = sorted(eng.latencies_ms)
    st["replay"]["check_call_p50_ms"] = round(lat[len(lat) // 2], 4) if lat else None
    st["replay"]["check_call_p95_ms"] = round(lat[min(len(lat) - 1, int(0.95 * (len(lat) - 1)))], 4) if lat else None
    st["observations"] = sh.capture
    return st
