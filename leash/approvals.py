"""In-memory approval store: pending / approved / denied, with optional partial approve."""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field, asdict


@dataclass
class Approval:
    id: str
    session: str
    user: str
    tool: str
    args: dict
    rule_id: str | None
    reason: str
    details: dict
    modified_args: dict | None
    created_at: float = field(default_factory=time.time)
    status: str = "pending"           # pending | approved | denied | expired
    resolved_at: float | None = None
    final_args: dict | None = None
    resolved_by: str | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


class ApprovalStore:
    def __init__(self):
        self._items: dict[str, Approval] = {}
        self._events: dict[str, threading.Event] = {}
        self._lock = threading.Lock()

    def create(self, session: str, user: str, tool: str, args: dict, decision) -> Approval:
        aid = "apr-" + uuid.uuid4().hex[:10]
        a = Approval(id=aid, session=session, user=user, tool=tool, args=args,
                     rule_id=decision.rule_id, reason=decision.reason,
                     details=dict(decision.details), modified_args=decision.modified_args)
        with self._lock:
            self._items[aid] = a
            self._events[aid] = threading.Event()
        return a

    def get(self, aid: str) -> Approval | None:
        return self._items.get(aid)

    def pending(self) -> list[Approval]:
        return [a for a in self._items.values() if a.status == "pending"]

    def all(self) -> list[Approval]:
        return list(self._items.values())

    def resolve(self, aid: str, approved: bool, args_override: dict | None = None, by: str | None = None) -> Approval:
        with self._lock:
            a = self._items.get(aid)
            if a is None:
                raise KeyError(aid)
            if a.status != "pending":
                return a
            a.status = "approved" if approved else "denied"
            a.resolved_at = time.time()
            a.resolved_by = by
            if approved:
                a.final_args = args_override if args_override is not None else (a.modified_args or a.args)
            ev = self._events.get(aid)
        if ev:
            ev.set()
        return a

    def expire(self, aid: str) -> Approval | None:
        with self._lock:
            a = self._items.get(aid)
            if a and a.status == "pending":
                a.status = "expired"
                a.resolved_at = time.time()
        return a

    def wait(self, aid: str, timeout: float) -> Approval | None:
        ev = self._events.get(aid)
        if ev is None:
            return self._items.get(aid)
        ev.wait(timeout)
        return self._items.get(aid)
