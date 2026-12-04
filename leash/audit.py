"""Hash-chained, Ed25519-signed JSONL audit log.

entry_hash = sha256(canonical_json(entry without entry_hash/signature)), chained by prev_hash.
signature  = Ed25519(private_key, entry_hash) as hex. Public key stored at <log>.pub (hex).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

GENESIS = "0" * 64
DEFAULT_KEY_PATH = Path(os.environ.get("LEASH_AUDIT_KEY", str(Path.home() / ".leash" / "audit_key")))


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def digest(obj) -> str:
    return hashlib.sha256(canonical_json(obj).encode()).hexdigest()


def load_or_create_key(path: str | Path | None = None) -> Ed25519PrivateKey:
    p = Path(path) if path else DEFAULT_KEY_PATH
    if p.exists():
        return Ed25519PrivateKey.from_private_bytes(p.read_bytes()[:32])
    p.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    return key


def pub_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def pub_path(log_path: str | Path) -> Path:
    return Path(str(log_path) + ".pub")


class AuditLog:
    def __init__(self, path: str | Path, key_path: str | Path | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = load_or_create_key(key_path)
        pp = pub_path(self.path)
        if not pp.exists():
            pp.write_text(pub_hex(self.key) + "\n")
        self._lock = threading.Lock()
        self.seq = 0
        self.last_hash = GENESIS
        if self.path.exists():
            last = None
            with open(self.path) as f:
                for line in f:
                    if line.strip():
                        last = line
            if last:
                e = json.loads(last)
                self.seq = int(e["seq"])
                self.last_hash = e["entry_hash"]

    def append(self, *, policy_version: str, session: str, user: str, tool: str, args, decision: str,
               rule_id: str | None, reason: str, extra: dict | None = None,
               entry_type: str | None = None) -> dict:
        with self._lock:
            entry = {
                "seq": self.seq + 1,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time() * 1000) % 1000:03d}Z",
                "prev_hash": self.last_hash,
                "policy_version": policy_version,
                "session": session,
                "user": user,
                "tool": tool,
                "args_digest": digest(args),
                "decision": decision,
                "rule_id": rule_id,
                "reason": reason,
            }
            if extra:
                entry["extra"] = extra
            if entry_type:
                entry["type"] = entry_type      # e.g. "policy_promotion"; plain decisions carry no type
            h = digest(entry)
            entry["entry_hash"] = h
            entry["signature"] = self.key.sign(bytes.fromhex(h)).hex()
            with open(self.path, "a") as f:
                f.write(canonical_json(entry) + "\n")
            self.seq = entry["seq"]
            self.last_hash = h
            return entry


def verify(path: str | Path, pubkey_hex: str | None = None) -> dict:
    """Verify chain + signatures. Returns {"ok", "entries", "first_bad_seq", "error"}."""
    path = Path(path)
    if pubkey_hex is None:
        pp = pub_path(path)
        pubkey_hex = pp.read_text().strip() if pp.exists() else None
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex)) if pubkey_hex else None
    prev = GENESIS
    n = 0
    if not path.exists():
        return {"ok": False, "entries": 0, "first_bad_seq": None, "error": f"log not found: {path}"}
    with open(path) as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                return {"ok": False, "entries": n, "first_bad_seq": n + 1, "error": f"line {lineno} is not valid JSON"}
            seq = e.get("seq")
            if seq != n + 1:
                return {"ok": False, "entries": n, "first_bad_seq": n + 1, "error": f"sequence gap: expected {n + 1}, found {seq}"}
            if e.get("prev_hash") != prev:
                return {"ok": False, "entries": n, "first_bad_seq": seq, "error": f"entry {seq} does not chain to entry {seq - 1}"}
            body = {k: v for k, v in e.items() if k not in ("entry_hash", "signature")}
            h = digest(body)
            if h != e.get("entry_hash"):
                return {"ok": False, "entries": n, "first_bad_seq": seq, "error": f"entry {seq} content was modified (hash mismatch)"}
            if pub is not None:
                try:
                    pub.verify(bytes.fromhex(e.get("signature", "")), bytes.fromhex(h))
                except Exception:
                    return {"ok": False, "entries": n, "first_bad_seq": seq, "error": f"entry {seq} signature is invalid"}
            prev = h
            n += 1
    return {"ok": True, "entries": n, "first_bad_seq": None, "error": None,
            "signed": pub is not None, "head_hash": prev}


def export(path: str | Path, out: str | Path) -> dict:
    """Verify then copy the log (and its public key) to `out`. Returns the verify report."""
    rep = verify(path)
    shutil.copyfile(path, out)
    pp = pub_path(path)
    if pp.exists():
        shutil.copyfile(pp, pub_path(out))
    rep["exported_to"] = str(out)
    return rep
