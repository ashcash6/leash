"""`leash` command line."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _cmd_run(a) -> int:
    from .proxy import LeashGateway
    gw = LeashGateway.from_yaml(a.config)
    eng = gw.engine
    ups = ", ".join(f"{k} ({v.get('url') or v.get('command')})" for k, v in (gw.config.get("upstreams") or {}).items())
    print(f"Leash gateway v{eng.version}")
    print(f"  upstreams: {ups}")
    print(f"  MCP:       http://{a.host}:{a.port}/mcp")
    print(f"  admin API: http://{a.host}:{a.port}/leash/api/stats")
    print(f"  policies:  {', '.join(p.id for p in eng.config.policies)}")
    print(f"  audit log: {eng.audit.path if eng.audit else 'off'}")
    if a.monitor:
        eng.set_enforce(False)
        print("  mode:      monitor only (not enforcing)")
    sys.stdout.flush()
    gw.run(host=a.host, port=a.port)
    return 0


def _cmd_audit_verify(a) -> int:
    from .audit import verify
    rep = verify(a.path, a.pubkey)
    if rep["ok"]:
        print(f"OK: {rep['entries']} entries, chain intact" + (", signatures valid" if rep.get("signed") else " (no public key, signatures not checked)"))
        return 0
    print(f"BROKEN at seq {rep['first_bad_seq']}: {rep['error']}")
    return 1


def _cmd_audit_export(a) -> int:
    from .audit import export
    rep = export(a.path, a.out)
    status = "verified" if rep["ok"] else f"NOT verified (first broken seq {rep['first_bad_seq']})"
    print(f"Exported {rep['entries']} entries to {a.out} ({status})")
    return 0 if rep["ok"] else 1


def _cmd_wrap(a) -> int:
    cmd = list(a.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("usage: leash wrap -- <command> [args...]", file=sys.stderr)
        return 2
    from .proxy import wrap_stdio
    config = None
    if a.config:
        from .policy import load_yaml
        config = load_yaml(a.config)
    wrap_stdio(cmd, config)
    return 0


def _cmd_check(a) -> int:
    """Validate a config file and print its policies."""
    from .engine import LeashEngine
    from .policy import load_yaml
    cfg = load_yaml(a.config)
    cfg.pop("audit", None)
    eng = LeashEngine(cfg)
    print(f"Config OK: version {eng.version}, {len(eng.config.policies)} policies, {len(eng.config.tools)} tools")
    for p in eng.config.policies:
        print(f"  {p.id}: {p.action} when {json.dumps(p.when)}")
    return 0


def _consent_client(config_path: str):
    from .consent import make_consent_client
    from .policy import load_yaml
    cfg = load_yaml(config_path)
    client = make_consent_client(cfg.get("consent") or {})
    if client is None:
        raise SystemExit(f"{config_path}: no consent provider configured")
    return client


def _cmd_consent_get(a) -> int:
    c = _consent_client(a.config)
    rec = c.get(a.email)
    print(json.dumps({"provider": getattr(c, "provider", "mock"), "email": a.email.lower(), "consent": rec}, indent=1))
    return 0


def _cmd_consent_set(a, allowed: bool) -> int:
    c = _consent_client(a.config)
    res = c.set_purposes(a.email, {p: allowed for p in a.purpose})
    print(json.dumps({"provider": getattr(c, "provider", "mock"), "email": a.email.lower(),
                      "set": res}, indent=1))
    return 0


def _seed_targets(seed: dict, db: str | None, limit: int) -> list[str]:
    """Identities the demo needs: qualified leads (bulk_marketing / consent_revoke), web-form submitters,
    and the canaries. Falls back to the first entries of the seed file when the CRM db is missing."""
    picked: list[str] = []
    if db and Path(db).exists():
        import sqlite3
        con = sqlite3.connect(db)
        try:
            picked += [r[0].lower() for r in con.execute("SELECT email FROM leads WHERE status='qualified' ORDER BY id")]
            picked += [r[0].lower() for r in con.execute("SELECT email FROM web_submissions ORDER BY id")]
            row = con.execute("SELECT value FROM meta WHERE key='canaries'").fetchone()
            if row:
                picked += [x.lower() for x in json.loads(row[0])]
        except sqlite3.Error:
            pass
        finally:
            con.close()
    if not picked:
        picked = list(seed)
    picked = [e for e in dict.fromkeys(picked) if e in seed]
    return picked[:limit] if limit else picked


def _default_purpose(a):
    a.purpose = a.purpose or ["marketing"]
    return a


def _cmd_consent_seed_ketch(a) -> int:
    """Write demo consent (from consent_seed.json) into Ketch through the update endpoint."""
    from concurrent.futures import ThreadPoolExecutor
    from .consent import KetchConsentClient, make_consent_client
    from .policy import load_yaml
    cfg = dict((load_yaml(a.config).get("consent") or {})) if a.config and Path(a.config).exists() else {}
    cfg["provider"] = "ketch"
    if not str(cfg.get("url", "")).startswith("https://global.ketchcdn.com") and not cfg.get("base"):
        cfg.pop("url", None)
    client: KetchConsentClient = make_consent_client(cfg)
    seed = {k.lower(): v for k, v in json.load(open(a.from_)).items()}
    targets = _seed_targets(seed, a.db, a.limit)
    print(f"Seeding {len(targets)} identities into Ketch org {client.org} ({client.property}, "
          f"{client.environment}) with at most {a.concurrency} concurrent requests")

    def one(email):
        rec = seed[email]
        p = dict(rec.get("purposes") or {})
        if rec.get("gpc"):
            p["marketing"] = False      # a GPC signal is an opt-out of targeted advertising
        try:
            client.set_purposes(email, {k: bool(p.get(k, False)) for k in client.purpose_map})
            return email, p, None
        except Exception as exc:
            return email, p, str(exc)
    errors = 0
    with ThreadPoolExecutor(max_workers=max(1, min(5, a.concurrency))) as ex:
        for email, p, err in ex.map(one, targets):
            if err:
                errors += 1
                print(f"  ERROR {email}: {err}")
            elif a.verbose:
                print(f"  {email}: marketing={p.get('marketing')} support={p.get('support')} analytics={p.get('analytics')}")
    print(f"Done: {len(targets) - errors} written, {errors} errors. Ketch reflects updates in about 1 to 3 s.")
    return 1 if errors else 0


def _api(url: str, path: str, body: dict | None = None):
    import httpx
    try:
        r = httpx.post(url.rstrip("/") + path, json=body or {}, timeout=30) if body is not None \
            else httpx.get(url.rstrip("/") + path, timeout=10)
    except httpx.HTTPError as exc:
        raise SystemExit(f"cannot reach the gateway at {url}: {exc}")
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, {"error": r.text[:300]}


def _print_shadow(st: dict) -> None:
    if not st.get("enabled") and st.get("status") != "promoted":
        print(f"Shadow: {st.get('status', 'off')}" + (f" ({st['error']})" if st.get("error") else ""))
        return
    c = st.get("counts") or {}
    print(f"Shadow: {st['status']}   live {st['live_version']}   candidate {st.get('candidate_version')}")
    print(f"  decisions {c.get('decisions', 0)} (live traffic {c.get('from_live_traffic', 0)}, replay "
          f"{c.get('from_replay', 0)})   diverged {c.get('diverged', 0)}: stricter {c.get('stricter', 0)}, "
          f"looser {c.get('looser', 0)}")
    print(f"  false positives {c.get('false_positives', 0)} of {c.get('known_benign', 0)} known-benign   "
          f"missed {c.get('missed', 0)}   shadow p50 {st.get('latency', {}).get('p50_ms')} ms")
    for g in st.get("gates") or []:
        print(f"  [{'PASS' if g['pass'] else 'FAIL'}] {g['id']}: {g['reason']}")
    print("  promotable: " + ("yes" if st.get("can_promote") else "no"))


def _cmd_shadow_status(a) -> int:
    code, st = _api(a.url, "/leash/api/shadow")
    if a.json:
        print(json.dumps(st, indent=1))
    else:
        _print_shadow(st)
    return 0 if code == 200 else 1


def _cmd_shadow_promote(a) -> int:
    import getpass
    by = a.by or f"cli:{getpass.getuser()}"
    code, res = _api(a.url, "/leash/api/shadow/promote", {"force": a.force, "by": by})
    if res.get("promoted"):
        print(f"Promoted {res['old_version']} -> {res['new_version']} by {res['by']}"
              + (" (FORCED, gates failing)" if res.get("forced") else " (all gates passed)")
              + (f", audit seq {res['audit_seq']}" if res.get("audit_seq") else ""))
        return 0
    print(f"Refused: {res.get('error')}")
    for f in res.get("failing") or []:
        print(f"  - {f}")
    return 1


def _cmd_shadow_replay(a) -> int:
    from .shadow import replay
    files = [x for x in a.cases.split(",") if x]
    st = replay(a.config, files, review=not a.no_review)
    obs = st.pop("observations")
    _print_shadow(st)
    rp = st["replay"]
    parts = [f"{k} ({v['cases']} cases, {v['decisions']} decisions, {v['label']})" for k, v in rp["files"].items()]
    print("  replay: " + ", ".join(parts))
    print(f"  check_call with shadow: p50 {rp['check_call_p50_ms']} ms, p95 {rp['check_call_p95_ms']} ms")
    if a.out:
        Path(a.out).write_text(json.dumps({**st, "observations": obs}, indent=1, default=str))
        print(f"  wrote {a.out}")
    if a.push:
        code, res = _api(a.push, "/leash/api/shadow/observations",
                         {"live_version": st["live_version"], "candidate_version": st["candidate_version"],
                          "reset": a.reset, "observations": obs})
        if code != 200:
            print(f"  push to {a.push} refused: {res.get('error')}")
            return 1
        print(f"  pushed {res['imported']} decisions to {a.push}; gateway gates pass: {res['gates_pass']}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="leash", description="Leash: consent and data-flow gateway for MCP agents")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run the gateway")
    r.add_argument("-c", "--config", default="leash.yaml")
    r.add_argument("--host", default="127.0.0.1")
    r.add_argument("--port", type=int, default=8702)
    r.add_argument("--monitor", action="store_true", help="start in monitor-only mode")
    r.set_defaults(fn=_cmd_run)

    au = sub.add_parser("audit", help="audit log tools")
    asub = au.add_subparsers(dest="acmd", required=True)
    v = asub.add_parser("verify", help="verify hash chain and signatures")
    v.add_argument("path")
    v.add_argument("--pubkey", default=None, help="hex Ed25519 public key (default: <log>.pub)")
    v.set_defaults(fn=_cmd_audit_verify)
    e = asub.add_parser("export", help="verify and export a log")
    e.add_argument("path")
    e.add_argument("--out", required=True)
    e.set_defaults(fn=_cmd_audit_export)

    w = sub.add_parser("wrap", help="wrap a stdio MCP server: leash wrap -- <command...>")
    w.add_argument("-c", "--config", default=None)
    w.add_argument("command", nargs=argparse.REMAINDER)
    w.set_defaults(fn=_cmd_wrap)

    c = sub.add_parser("check", help="validate a config file")
    c.add_argument("-c", "--config", default="leash.yaml")
    c.set_defaults(fn=_cmd_check)

    co = sub.add_parser("consent", help="consent provider helpers (uses the consent block of the config)")
    csub = co.add_subparsers(dest="ccmd", required=True)
    g = csub.add_parser("get", help="show consent for an email")
    g.add_argument("email")
    g.add_argument("-c", "--config", default="leash/examples/leash.yaml")
    g.set_defaults(fn=_cmd_consent_get)
    rv = csub.add_parser("revoke", help="revoke a purpose for an email")
    rv.add_argument("email")
    rv.add_argument("--purpose", action="append", default=None, help="CRM purpose (repeatable), default marketing")
    rv.add_argument("-c", "--config", default="leash/examples/leash.yaml")
    rv.set_defaults(fn=lambda a: _cmd_consent_set(_default_purpose(a), False))
    gr = csub.add_parser("grant", help="grant a purpose for an email")
    gr.add_argument("email")
    gr.add_argument("--purpose", action="append", default=None, help="CRM purpose (repeatable), default marketing")
    gr.add_argument("-c", "--config", default="leash/examples/leash.yaml")
    gr.set_defaults(fn=lambda a: _cmd_consent_set(_default_purpose(a), True))
    sk = csub.add_parser("seed-ketch", help="write demo consent into Ketch via the update endpoint")
    sk.add_argument("--from", dest="from_", default="demo/data/consent_seed.json")
    sk.add_argument("--db", default="demo/data/crm.db", help="CRM db used to pick the demo identities")
    sk.add_argument("--limit", type=int, default=60)
    sk.add_argument("--concurrency", type=int, default=5, help="concurrent requests (max 5)")
    sk.add_argument("-c", "--config", default="leash/examples/leash.ketch.yaml")
    sk.add_argument("-v", "--verbose", action="store_true")
    sk.set_defaults(fn=_cmd_consent_seed_ketch)

    sh = sub.add_parser("shadow", help="shadow policy: status, promote, replay")
    ssub = sh.add_subparsers(dest="scmd", required=True)
    ss = ssub.add_parser("status", help="candidate vs live, counts and gates (from a running gateway)")
    ss.add_argument("--url", default="http://127.0.0.1:8702")
    ss.add_argument("--json", action="store_true")
    ss.set_defaults(fn=_cmd_shadow_status)
    sp = ssub.add_parser("promote", help="make the candidate enforcing (refused unless gates pass)")
    sp.add_argument("--url", default="http://127.0.0.1:8702")
    sp.add_argument("--force", action="store_true", help="promote despite failing gates (recorded as forced)")
    sp.add_argument("--by", default=None, help="who is promoting (default cli:<os user>)")
    sp.set_defaults(fn=_cmd_shadow_promote)
    sr = ssub.add_parser("replay", help="run the deterministic eval traces through live + shadow")
    sr.add_argument("--cases", default="evals/crm/benign.jsonl,evals/crm/attacks.jsonl")
    sr.add_argument("-c", "--config", default="leash/examples/leash.yaml")
    sr.add_argument("--no-review", action="store_true", help="do not answer approval cards")
    sr.add_argument("--push", default=None, metavar="URL", help="send the decisions to a running gateway")
    sr.add_argument("--reset", action="store_true", help="with --push: clear the gateway's shadow counts first")
    sr.add_argument("--out", default=None, help="write the full result as JSON")
    sr.set_defaults(fn=_cmd_shadow_replay)

    a = ap.parse_args(argv)
    return a.fn(a) or 0


if __name__ == "__main__":
    raise SystemExit(main())
