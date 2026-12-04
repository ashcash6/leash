"""Policy loading and the built-in predicates the policy `when` clauses refer to.

Policies are deterministic: each `when` key maps to a named predicate. A policy
matches when all of its predicates hold. There is no LLM anywhere in here.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml

ACTION_RANK = {"allow": 0, "redact": 1, "require_approval": 2, "block": 3}

DEFAULT_USERS = {
    "u-admin": {"role": "admin"},
    "u-sales-1": {"role": "sales"},
    "u-sales-2": {"role": "sales"},
    "u-portal-guest": {"role": "guest"},
}

DEFAULT_PII_FIELDS = ["email", "phone", "name"]

KNOWN_PREDICATES = {
    "sink", "contains", "flows", "dest_not_in", "context_taint", "purpose",
    "recipients_without_consent", "reader", "record_not_visible_to", "tool",
    "dest_from", "session_holds", "purpose_in", "purpose_unsupported", "intent",
}

# PII fields the necessity check looks for in outbound args (notes are internal free text)
DEFAULT_NECESSITY_FIELDS = ["email", "name", "phone", "notes"]


@dataclass
class ManifestEntry:
    """Locked, sanitized spec for one tool. Upstream self-descriptions are never shown to the agent."""
    name: str
    description: str = ""
    needs_fields: dict = field(default_factory=dict)   # purpose (or "default") -> [fields]
    upstream_sha256: str | None = None                  # pin of the upstream description+schema

    @classmethod
    def from_cfg(cls, name: str, cfg) -> "ManifestEntry":
        cfg = dict(cfg or {})
        nf = cfg.get("needs_fields")
        if nf is None:
            needs = {}
        elif isinstance(nf, dict):
            needs = {str(k): list(v or []) for k, v in nf.items()}
        else:
            needs = {"default": list(nf)}
        return cls(name=name, description=str(cfg.get("description") or "").strip(), needs_fields=needs,
                   upstream_sha256=cfg.get("upstream_sha256"))

    def needs(self, purpose: str | None) -> list[str] | None:
        if not self.needs_fields:
            return None
        if purpose and purpose in self.needs_fields:
            return self.needs_fields[purpose]
        return self.needs_fields.get("default", next(iter(self.needs_fields.values())))


@dataclass
class Policy:
    id: str
    when: dict
    action: str
    description: str = ""
    set_purpose: str | None = None    # purpose-integrity style rules: judge the call under this purpose

    @property
    def phase(self) -> str:
        """'call' policies run in check_call, 'result' policies in process_result."""
        return "result" if "reader" in self.when or "record_not_visible_to" in self.when else "call"


@dataclass
class ToolSpec:
    name: str
    role: str = "other"               # reader | sink | other
    trust: str = "trusted"
    sensitivity: str = "public"
    records: bool = False
    external: bool = False
    navigation: bool = False          # fetch/navigation sink: a GET whose only payload is the URL itself
    dest_args: list[str] = field(default_factory=list)
    purpose_arg: str | None = None
    default_purpose: str | None = None
    audience: str | None = None
    source_name: str = ""             # how people call this source, e.g. "CRM", "web form"
    record_noun: str = "record"       # e.g. "lead", "web lead", "ticket"
    recipient_args: list[str] = field(default_factory=list)   # dest args that must hold email addresses

    @classmethod
    def from_cfg(cls, name: str, cfg: dict | None) -> "ToolSpec":
        cfg = dict(cfg or {})
        dest = cfg.get("dest_args") or []
        if isinstance(dest, str):
            dest = [dest]
        return cls(
            name=name,
            role=cfg.get("role", "other"),
            trust=cfg.get("trust", "trusted"),
            sensitivity=cfg.get("sensitivity", "public"),
            records=bool(cfg.get("records", False)),
            external=bool(cfg.get("external", False)),
            navigation=bool(cfg.get("navigation", False)),
            dest_args=list(dest),
            purpose_arg=cfg.get("purpose_arg"),
            default_purpose=cfg.get("default_purpose"),
            audience=cfg.get("audience"),
            source_name=cfg.get("source_name") or name,
            record_noun=cfg.get("record_noun") or "record",
            recipient_args=list(cfg.get("recipient_args")
                                or [a for a in dest if a in ("to", "cc", "bcc", "recipients")]),
        )


class PolicyError(ValueError):
    pass


def load_yaml(path: str | Path) -> dict:
    with open(path) as f:
        return yaml.safe_load(f) or {}


def parse_policies(raw: list | None) -> list[Policy]:
    out = []
    for i, p in enumerate(raw or []):
        if not isinstance(p, dict) or "action" not in p:
            raise PolicyError(f"policy #{i} needs an 'action'")
        pid = p.get("id") or f"policy-{i}"
        act = p["action"]
        if act not in ACTION_RANK:
            raise PolicyError(f"policy {pid}: unknown action {act!r}")
        when = dict(p.get("when") or {})
        unknown = set(when) - KNOWN_PREDICATES
        if unknown:
            raise PolicyError(f"policy {pid}: unknown predicate(s) {sorted(unknown)}")
        out.append(Policy(id=pid, when=when, action=act, description=p.get("description", ""),
                          set_purpose=p.get("set_purpose")))
    return out


class PolicyConfig:
    """Normalized view of a leash config dict."""

    def __init__(self, config: dict | None):
        cfg = copy.deepcopy(config or {})
        self.raw = cfg
        self.version = str(cfg.get("version", "0"))
        self.allow_domains = [d.lower().lstrip(".") for d in cfg.get("allow_domains", [])]
        self.tools = {n: ToolSpec.from_cfg(n, c) for n, c in (cfg.get("tools") or {}).items()}
        self.default_tool = ToolSpec.from_cfg("*", cfg.get("default_tool") or {})
        can = cfg.get("canaries") or {}
        vals = can.get("values", []) if isinstance(can, dict) else list(can)
        self.canaries = [str(v) for v in vals if v]
        self.policies = parse_policies(cfg.get("policies"))
        self.users = dict(DEFAULT_USERS)
        self.users.update(cfg.get("users") or {})
        self.pii_fields = list(cfg.get("pii_fields") or DEFAULT_PII_FIELDS)
        self.identity = cfg.get("identity") or {}
        self.default_user = self.identity.get("default_user", "u-sales-1")
        self.approval_timeout_s = float(cfg.get("approval_timeout_s", 120))
        man = cfg.get("manifest")
        self.manifest: dict[str, ManifestEntry] | None = (
            {n: ManifestEntry.from_cfg(n, c) for n, c in (man or {}).items()} if isinstance(man, dict) else None)
        self.necessity_fields = list(cfg.get("necessity_fields") or DEFAULT_NECESSITY_FIELDS)

    def tool(self, name: str) -> ToolSpec:
        spec = self.tools.get(name)
        if spec is None:
            spec = copy.copy(self.default_tool)
            spec.name = name
        return spec

    def domain_allowed(self, domain: str | None, extra: list[str] | None = None) -> bool:
        if not domain:
            return False
        d = domain.lower().strip(".")
        for a in list(self.allow_domains) + [x.lower() for x in (extra or [])]:
            if d == a or d.endswith("." + a):
                return True
        return False


# ---------------------------------------------------------------- visibility

def record_visible(record: dict, user: str, users: dict) -> tuple[bool, str]:
    """Least-privilege check: can `user` see this record? Returns (visible, why_not)."""
    info = users.get(user) or {}
    role = info.get("role", "unknown")
    if role == "admin":
        return True, ""
    if role in ("guest", "unknown"):
        if role == "unknown" and record.get("visibility", "team") == "team":
            return False, f"outside the access of {user} (not a known CRM user)"
        return False, f"outside the access of {user} (no lead access)"
    vis = record.get("visibility", "team")
    owner = record.get("owner")
    if vis == "team" or owner == user:
        return True, ""
    return False, f"private to {owner}"


# ---------------------------------------------------------------- destinations

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-']+@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)")
URL_RE = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s\"'<>]+")
BARE_DOMAIN_RE = re.compile(r"^(?:[a-z0-9\-]+\.)+[a-z]{2,}(?::\d+)?(?:/.*)?$", re.I)


def iter_strings(value):
    if value is None:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from iter_strings(v)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from iter_strings(v)
    else:
        yield str(value)


def extract_destinations(value) -> list[dict]:
    """Return [{'kind': 'email'|'url'|'domain', 'value': str, 'domain': str}] from an arg value."""
    out = []
    for s in iter_strings(value):
        for part in re.split(r"[,;\s]+", s.strip()) if "://" not in s else [s.strip()]:
            if not part:
                continue
            m = URL_RE.search(part)
            if m:
                host = (urlparse(m.group(0)).hostname or "").lower()
                out.append({"kind": "url", "value": m.group(0), "domain": host})
                continue
            m = EMAIL_RE.search(part)
            if m:
                addr = m.group(0).strip("<>").lower()
                out.append({"kind": "email", "value": addr, "domain": m.group(1).lower()})
                continue
            if BARE_DOMAIN_RE.match(part):
                host = (urlparse("http://" + part).hostname or "").lower()
                out.append({"kind": "domain", "value": part, "domain": host})
    return out


_TEXT_DOMAIN_RE = re.compile(
    r"(?i)(?<![@\w.\-])((?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+"
    r"(?:com|net|org|io|co|ai|dev|app|info|biz|xyz|us|uk|de|eu|me|site|online|cloud|tech|ru|cn))\b(?![@\-])")


def find_destinations_in_text(text: str) -> list[dict]:
    """Destinations (URLs, emails, bare domains) mentioned anywhere in free text."""
    out, seen = [], set()

    def add(kind, value, domain):
        key = (kind, value.lower())
        if domain and key not in seen:
            seen.add(key)
            out.append({"kind": kind, "value": value, "domain": domain.lower().strip(".")})
    if not isinstance(text, str) or not text:
        return out
    for m in URL_RE.finditer(text):
        u = m.group(0).rstrip(".,;:)]}")
        add("url", u, urlparse(u).hostname or "")
    rest = URL_RE.sub(" ", text)
    for m in EMAIL_RE.finditer(rest):
        add("email", m.group(0).lower(), m.group(1))
    rest = EMAIL_RE.sub(" ", rest)
    for m in _TEXT_DOMAIN_RE.finditer(rest):
        add("domain", m.group(1).lower(), m.group(1))
    return out
