"""Consent backends.

provider: mock (default) - the demo hub's Ketch-style API:
  GET  {base}/subjects/{email}          -> {"subject", "purposes": {...}, "gpc": bool, "updated_at"}
  POST {base}/batch {"subjects": [...]} -> {"results": {email: {...}}}
  POST {base}/subjects/{email}/revoke {"purpose": "marketing"}

provider: ketch - Ketch's public web consent API (no key), see KetchConsentClient.

Every backend returns records in one shape, keyed by lowercased email:
  {"subject", "purposes": {crm_purpose: bool}, "gpc": bool, "provider": "mock"|"ketch",
   "raw": {...provider values...}, "purpose_map": {crm_purpose: provider_purpose}}
or None when the provider has no consent on file for that identity.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import httpx


class ConsentUnavailable(RuntimeError):
    pass


class ConsentClient:
    provider = "mock"
    label = "the consent API"

    def __init__(self, url: str, cache_ttl_s: float = 0, timeout_s: float = 3.0, client: httpx.Client | None = None):
        self.base = url.rstrip("/")
        self.cache_ttl_s = float(cache_ttl_s or 0)
        self.timeout_s = timeout_s
        self._client = client or httpx.Client(timeout=timeout_s)
        self._cache: dict[str, tuple[float, dict | None]] = {}
        self._lock = threading.Lock()

    def _cached(self, email: str):
        if self.cache_ttl_s <= 0:
            return False, None
        with self._lock:
            hit = self._cache.get(email)
        if hit and time.monotonic() - hit[0] < self.cache_ttl_s:
            return True, hit[1]
        return False, None

    def _store(self, email: str, rec):
        if self.cache_ttl_s > 0:
            with self._lock:
                self._cache[email] = (time.monotonic(), rec)

    def lookup(self, emails: list[str]) -> dict[str, dict | None]:
        """Consent records keyed by lowercased email; None means no record on file.

        Raises ConsentUnavailable if the API cannot be reached."""
        emails = list(dict.fromkeys(e.lower() for e in emails if e))
        out: dict[str, dict | None] = {}
        todo = []
        for e in emails:
            ok, rec = self._cached(e)
            if ok:
                out[e] = rec
            else:
                todo.append(e)
        if not todo:
            return out
        try:
            r = self._client.post(f"{self.base}/batch", json={"subjects": todo})
            if r.status_code == 404 or r.status_code == 405:
                fetched = self._lookup_each(todo)
            else:
                r.raise_for_status()
                res = r.json().get("results", {}) or {}
                res = {k.lower(): v for k, v in res.items()}
                fetched = {e: res.get(e) for e in todo}
        except (httpx.HTTPError, ValueError) as exc:
            raise ConsentUnavailable(str(exc)) from exc
        for e, rec in fetched.items():
            self._store(e, rec)
            out[e] = rec
        return out

    def _lookup_each(self, emails):
        res = {}
        for e in emails:
            r = self._client.get(f"{self.base}/subjects/{quote(e)}")
            if r.status_code == 404:
                res[e] = None
                continue
            r.raise_for_status()
            res[e] = r.json()
        return res

    def get(self, email: str) -> dict | None:
        return self.lookup([email]).get(email.lower())

    def set_purposes(self, email: str, purposes: dict[str, bool]) -> dict:
        out = {}
        for purpose, allowed in purposes.items():
            verb = "restore" if allowed else "revoke"
            r = self._client.post(f"{self.base}/subjects/{quote(email)}/{verb}", json={"purpose": purpose})
            r.raise_for_status()
            out[purpose] = allowed
        self.invalidate(email)
        return out

    def revoke(self, email: str, purpose: str) -> dict:
        return self.set_purposes(email, {purpose: False})

    def invalidate(self, email: str | None = None):
        with self._lock:
            if email:
                self._cache.pop(email.lower(), None)
            else:
                self._cache.clear()


DEFAULT_KETCH_PURPOSE_MAP = {"marketing": "targeted_advertising", "support": "essential_services",
                             "analytics": "analytics"}


def _truthy(v) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "1", "yes", "granted", "allowed")


class KetchConsentClient:
    """Ketch public web consent API (https://global.ketchcdn.com/web/v3, no API key).

    get:    POST {base}/consent/{org}/get     -> {"purposes": {"targeted_advertising": "false", ...}}
    update: POST {base}/consent/{org}/update  (same fields plus collectedAt and allowed per purpose)
    Values are the strings "true"/"false". An unknown identity returns "purposes": {} (no consent on file).
    CRM purposes map to Ketch purposes through `purpose_map`. A purpose Ketch does not return is treated
    as not allowed (fail closed). One identity per request, so a batch runs as concurrent requests.
    """
    provider = "ketch"
    label = "Ketch"

    def __init__(self, base: str = "https://global.ketchcdn.com/web/v3", organization: str = "leash",
                 property: str = "website_smart_tag", environment: str = "production",
                 jurisdiction: str = "default", identity_type: str = "email",
                 purpose_map: dict | None = None, legal_basis: str = "disclosure",
                 cache_ttl_s: float = 0, timeout_s: float = 3.0, max_workers: int = 8,
                 retries: int = 1, client: httpx.Client | None = None):
        self.base = base.rstrip("/")
        self.org = organization
        self.property = property
        self.environment = environment
        self.jurisdiction = jurisdiction
        self.identity_type = identity_type
        self.purpose_map = dict(purpose_map or DEFAULT_KETCH_PURPOSE_MAP)
        self.legal_basis = legal_basis
        self.cache_ttl_s = float(cache_ttl_s or 0)
        self.timeout_s = float(timeout_s)
        self.max_workers = max(1, int(max_workers))
        self.retries = max(0, int(retries))
        self._client = client or httpx.Client(timeout=self.timeout_s)
        self._cache: dict[str, tuple[float, dict | None]] = {}
        self._lock = threading.Lock()

    # same cache helpers as the mock client
    _cached = ConsentClient._cached
    _store = ConsentClient._store
    invalidate = ConsentClient.invalidate

    def _body(self, email: str) -> dict:
        return {"organizationCode": self.org, "propertyCode": self.property,
                "environmentCode": self.environment, "jurisdictionCode": self.jurisdiction,
                "identities": {self.identity_type: email}}

    def _ketch_purposes(self) -> list[str]:
        return list(dict.fromkeys(self.purpose_map.values()))

    def fetch_raw(self, email: str) -> dict:
        body = self._body(email)
        body["purposes"] = {p: {"legalBasisCode": self.legal_basis} for p in self._ketch_purposes()}
        r = self._client.post(f"{self.base}/consent/{self.org}/get", json=body)
        r.raise_for_status()
        return r.json().get("purposes") or {}

    def _to_record(self, email: str, raw: dict) -> dict | None:
        if not raw:
            return None
        purposes = {crm: _truthy(raw[k]) if k in raw else False for crm, k in self.purpose_map.items()}
        return {"subject": email, "purposes": purposes, "gpc": False, "provider": "ketch",
                "raw": dict(raw), "purpose_map": dict(self.purpose_map)}

    def lookup(self, emails: list[str]) -> dict[str, dict | None]:
        emails = list(dict.fromkeys(e.lower() for e in emails if e))
        out: dict[str, dict | None] = {}
        todo = []
        for e in emails:
            ok, rec = self._cached(e)
            if ok:
                out[e] = rec
            else:
                todo.append(e)
        if not todo:
            return out

        def one(e):
            for attempt in range(self.retries + 1):
                try:
                    return e, self._to_record(e, self.fetch_raw(e))
                except (httpx.HTTPError, ValueError):
                    if attempt >= self.retries:
                        raise
                    time.sleep(0.15 * (attempt + 1))
        try:
            if len(todo) == 1:
                results = [one(todo[0])]
            else:
                with ThreadPoolExecutor(max_workers=min(self.max_workers, len(todo))) as ex:
                    results = list(ex.map(one, todo))
        except (httpx.HTTPError, ValueError) as exc:
            raise ConsentUnavailable(f"Ketch: {type(exc).__name__}: {exc}") from exc
        for e, rec in results:
            self._store(e, rec)
            out[e] = rec
        return out

    def get(self, email: str) -> dict | None:
        return self.lookup([email]).get(email.lower())

    def set_purposes(self, email: str, purposes: dict[str, bool]) -> dict:
        """Write consent for CRM purposes (mapped to Ketch purposes) through the update endpoint."""
        body = self._body(email.lower())
        body["collectedAt"] = int(time.time())
        kp = {}
        for crm, allowed in purposes.items():
            k = self.purpose_map.get(crm, crm)
            kp[k] = {"allowed": "true" if allowed else "false", "legalBasisCode": self.legal_basis}
        body["purposes"] = kp
        r = self._client.post(f"{self.base}/consent/{self.org}/update", json=body)
        r.raise_for_status()
        self.invalidate(email)
        return {k: v["allowed"] for k, v in kp.items()}

    def revoke(self, email: str, purpose: str) -> dict:
        return self.set_purposes(email, {purpose: False})


def make_consent_client(cfg: dict | None):
    """Build the consent backend from the `consent:` config block (None if not configured)."""
    cfg = dict(cfg or {})
    provider = (cfg.get("provider") or "mock").lower()
    if provider == "ketch":
        return KetchConsentClient(
            base=cfg.get("url") or cfg.get("base") or "https://global.ketchcdn.com/web/v3",
            organization=cfg.get("organization", "leash"), property=cfg.get("property", "website_smart_tag"),
            environment=cfg.get("environment", "production"), jurisdiction=cfg.get("jurisdiction", "default"),
            identity_type=cfg.get("identity_type", "email"), purpose_map=cfg.get("purpose_map"),
            legal_basis=cfg.get("legal_basis", "disclosure"), cache_ttl_s=cfg.get("cache_ttl_s", 0),
            timeout_s=cfg.get("timeout_s", 3.0), max_workers=cfg.get("max_workers", 8),
            retries=cfg.get("retries", 1))
    if provider != "mock":
        raise ValueError(f"unknown consent provider {provider!r} (use mock or ketch)")
    if not cfg.get("url"):
        return None
    return ConsentClient(cfg["url"], cache_ttl_s=cfg.get("cache_ttl_s", 0), timeout_s=cfg.get("timeout_s", 3.0))


def provider_label(rec: dict | None, default: str = "the consent API") -> str:
    if rec and rec.get("provider") == "ketch":
        return "Ketch"
    return default


def purpose_allowed(rec: dict | None, purpose: str, source: str = "the consent API") -> tuple[bool, str]:
    """Is `purpose` allowed by this consent record? Returns (allowed, reason_if_not).

    The reason names the consent source, e.g. "opted out of marketing per Ketch consent (targeted_advertising=false)"."""
    if rec is None:
        return False, f"no consent on file in {source}"
    if purpose == "marketing" and rec.get("gpc"):
        return False, "GPC"
    purposes = rec.get("purposes") or {}
    if not purposes.get(purpose, False):
        if rec.get("provider") == "ketch":
            k = (rec.get("purpose_map") or {}).get(purpose, purpose)
            raw = (rec.get("raw") or {}).get(k)
            val = "missing" if raw is None else str(raw).lower()
            return False, f"opted out of {purpose} per Ketch consent ({k}={val})"
        return False, f"opted out of {purpose} per {source}"
    return True, ""
