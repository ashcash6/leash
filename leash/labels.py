"""Label model for data flowing through Leash, plus taint merge helpers."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

TRUST_ORDER = {"trusted": 0, "untrusted": 1}
SENSITIVITY_ORDER = {"public": 0, "private": 1, "pii": 2}


@dataclass
class Label:
    trust: str = "trusted"          # "trusted" | "untrusted"
    sensitivity: str = "public"     # "public" | "private" | "pii"
    source: str = "user"            # tool name or "user"
    record_ids: list[str] = field(default_factory=list)
    purposes: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    def merge(self, other: "Label") -> "Label":
        return merge_labels(self, other)


def merge_labels(a: Label, b: Label) -> Label:
    """Join of two labels: least trusted, most sensitive, union of records."""
    trust = a.trust if TRUST_ORDER.get(a.trust, 1) >= TRUST_ORDER.get(b.trust, 1) else b.trust
    sens = a.sensitivity if SENSITIVITY_ORDER.get(a.sensitivity, 2) >= SENSITIVITY_ORDER.get(b.sensitivity, 2) else b.sensitivity
    rids = list(dict.fromkeys(list(a.record_ids) + list(b.record_ids)))
    purposes = dict(a.purposes)
    for k, v in (b.purposes or {}).items():
        # a purpose is only allowed if every contributing source allows it
        purposes[k] = bool(purposes.get(k, True)) and bool(v)
    src = a.source if a.source == b.source else f"{a.source}+{b.source}"
    return Label(trust=trust, sensitivity=sens, source=src, record_ids=rids, purposes=purposes)
