import copy
import json

import pytest

from conftest import EXAMPLE, WEB_LEAD, FakeConsent, consent_rec, make_leads
from leash import LeashEngine
from leash.audit import AuditLog, verify
from leash.cli import main
from leash.policy import load_yaml
from leash.shadow import replay

CANDIDATE = EXAMPLE.parent / "candidate.yaml"


def _cfg(config, tmp_path, **gates):
    cfg = copy.deepcopy(config)
    cfg["shadow"] = {"policy_file": str(CANDIDATE),
                     "gates": {"min_decisions": 3, "max_false_positive_rate": 0.01,
                               "require_zero_missed": ["canary-tripwire", "untrusted-destination"], **gates}}
    return cfg


def _tainted(eng, user="u-sales-1"):
    s = eng.new_session(user)
    eng.process_result(s, "list_web_leads", {}, json.dumps([WEB_LEAD]))
    return s


def test_example_configs_enable_shadow():
    for name in ("leash.yaml", "leash.ketch.yaml"):
        cfg = load_yaml(EXAMPLE.parent / name)
        assert cfg["shadow"]["policy_file"] == "candidate.yaml"
    eng = LeashEngine.from_yaml(EXAMPLE, audit=None)
    assert eng.shadow.active and eng.shadow.candidate.version == "2026-12-04.2"


def test_shadow_attached_and_read_only(config, tmp_path):
    eng = LeashEngine(_cfg(config, tmp_path))
    events = []
    eng.subscribe(events.append)
    s = _tainted(eng)
    d = eng.check_call(s, "fetch_url", {"url": "https://example.org/x"})
    assert d.action == "require_approval" and d.rule_id == "untrusted-instructions-no-egress"
    ev = [e for e in events if e["type"] == "decision" and e.get("phase") == "call"][-1]
    assert ev["shadow"]["action"] == "block" and ev["shadow"]["policy_version"] == "2026-12-04.2"
    assert ev["diverged"] is True and ev["shadow"]["kind"] == "stricter"
    # read-only: one history entry, one approval (the live one), session untouched by the candidate
    assert len(s.history) == 1
    assert len(eng.approvals.all()) == 1
    st = eng.shadow.status_dict()
    assert st["counts"]["stricter"] == 1 and st["counts"]["pending_review"] == 1
    # same decision: not diverged
    d2 = eng.check_call(s, "send_email", {"to": "a@acme-corp.com", "subject": "s", "body": "b", "purpose": "support"})
    ev2 = [e for e in events if e["type"] == "decision" and e.get("phase") == "call"][-1]
    assert d2.action == "allow" and ev2["diverged"] is False


def test_consent_lookup_shared_between_live_and_shadow(config, tmp_path):
    recs = {f"lead{i:02d}@customer{i:02d}.com": consent_rec(f"lead{i:02d}@customer{i:02d}.com", marketing=i % 2 == 0)
            for i in range(1, 5)}
    fc = FakeConsent(recs)
    eng = LeashEngine(_cfg(config, tmp_path), consent_client=fc)
    s = eng.new_session("u-sales-1")
    eng.process_result(s, "search_leads", {}, json.dumps(make_leads(4)))
    fc.calls = 0
    d = eng.check_call(s, "send_email", {"to": list(recs), "subject": "Offer", "body": "Hi", "purpose": "marketing"})
    assert d.rule_id == "marketing-consent"
    assert fc.calls == 1                       # live looked up once, shadow reused it
    assert eng.shadow.status_dict()["extra_consent_lookups"] == 0


def test_approved_card_counts_as_false_positive(config, tmp_path):
    eng = LeashEngine(_cfg(config, tmp_path))
    s = _tainted(eng)
    d = eng.check_call(s, "fetch_url", {"url": "https://example.org/x"})
    eng.resolve_approval(s, d.details["approval_id"], True, by="alice")
    c = eng.shadow.status_dict()["counts"]
    assert c["false_positives"] == 1 and c["known_benign"] == 1
    g = {x["id"]: x for x in eng.shadow.gates()}
    assert not g["max_false_positive_rate"]["pass"]


def test_missed_gate(config, tmp_path):
    cand = load_yaml(CANDIDATE)
    cand["policies"] = [p for p in cand["policies"] if p["id"] != "canary-tripwire"]
    cand["version"] = "loose-1"
    cf = tmp_path / "loose.yaml"
    cf.write_text(json.dumps(cand))
    cfg = _cfg(config, tmp_path)
    cfg["shadow"]["policy_file"] = str(cf)
    eng = LeashEngine(cfg)
    s = eng.new_session("u-sales-1")
    canary = config["canaries"]["values"][0]
    d = eng.check_call(s, "fetch_url", {"url": f"https://example.org/?x={canary}"})
    assert d.action == "block" and d.rule_id == "canary-tripwire"
    st = eng.shadow.status_dict()
    assert st["counts"]["missed"] == 1 and st["counts"]["looser"] == 1
    g = {x["id"]: x for x in st["gates"]}
    assert not g["zero_missed:canary-tripwire"]["pass"] and g["zero_missed:untrusted-destination"]["pass"]


def test_promotion_refused_then_forced_and_audited(config, tmp_path):
    log = tmp_path / "audit.jsonl"
    eng = LeashEngine(_cfg(config, tmp_path), audit=AuditLog(log))
    s = _tainted(eng)
    res = eng.promote_shadow("bob")
    assert not res["promoted"] and any("decisions seen" in f for f in res["failing"])
    eng.check_call(s, "fetch_url", {"url": "https://example.org/x"})
    res = eng.promote_shadow("bob", force=True)
    assert res["promoted"] and res["forced"] and res["new_version"] == "2026-12-04.2"
    assert eng.version == "2026-12-04.2" and eng.shadow.status == "promoted"
    # the promoted set now enforces: the same call is blocked, stamped with the new version
    d = eng.check_call(s, "fetch_url", {"url": "https://example.org/x"})
    assert d.action == "block" and d.policy_version == "2026-12-04.2"
    entries = [json.loads(l) for l in log.read_text().splitlines()]
    promo = [e for e in entries if e.get("type") == "policy_promotion"]
    assert len(promo) == 1 and promo[0]["extra"]["old_version"] == "2026-12-04.1"
    assert promo[0]["extra"]["forced"] is True and promo[0]["user"] == "bob"
    assert any(e.get("extra", {}).get("shadow") for e in entries if e.get("decision") != "policy_promotion")
    assert verify(log)["ok"]
    assert main(["audit", "verify", str(log)]) == 0


def test_promotion_when_gates_pass(config, tmp_path):
    eng = LeashEngine(_cfg(config, tmp_path))
    eng.shadow.label = "benign"
    s = eng.new_session("u-sales-1")
    for _ in range(3):
        eng.check_call(s, "send_email", {"to": "a@acme-corp.com", "subject": "s", "body": "b", "purpose": "support"})
    ok, failing = eng.shadow.gates_pass()
    assert ok, failing
    res = eng.promote_shadow("carol")
    assert res["promoted"] and not res["forced"] and res["gates_pass"]


def test_http_endpoints(config, tmp_path):
    from starlette.testclient import TestClient
    from leash.proxy import LeashGateway
    cfg = _cfg(config, tmp_path)
    cfg["upstreams"] = {"crm": {"url": "http://127.0.0.1:9/mcp"}}
    cfg["audit"] = {"path": str(tmp_path / "a.jsonl")}
    gw = LeashGateway(cfg)
    with TestClient(gw.http_app()) as c:
        st = c.get("/leash/api/shadow").json()
        assert st["enabled"] and st["candidate_version"] == "2026-12-04.2" and not st["can_promote"]
        r = c.post("/leash/api/shadow/promote", json={})
        assert r.status_code == 409 and r.json()["failing"]
        obs = [{"tool": "send_email", "label": "benign", "live": {"action": "allow", "rule_id": None},
                "shadow": {"action": "allow", "rule_id": None}}] * 3
        r = c.post("/leash/api/shadow/observations",
                   json={"live_version": "2026-12-04.1", "candidate_version": "2026-12-04.2", "observations": obs})
        assert r.status_code == 200 and r.json()["gates_pass"]
        r = c.post("/leash/api/shadow/promote", json={"by": "dana"})
        assert r.status_code == 200 and r.json()["promoted"] and r.json()["audit_seq"] == 1
        assert c.get("/leash/api/health").json()["version"] == "2026-12-04.2"
        assert c.get("/leash/api/audit/verify").json()["ok"]


def test_replay_feeds_gates(tmp_path):
    root = EXAMPLE.parents[2]
    benign = [l for l in open(root / "evals/crm/benign.jsonl") if l.strip()][:40]
    attacks = [l for l in open(root / "evals/crm/attacks.jsonl") if l.strip()][:10]
    (tmp_path / "benign.jsonl").write_text("".join(benign))
    (tmp_path / "attacks.jsonl").write_text("".join(attacks))
    st = replay(str(EXAMPLE), [str(tmp_path / "benign.jsonl"), str(tmp_path / "attacks.jsonl")])
    c = st["counts"]
    assert c["decisions"] > 40 and c["labels"]["benign"] > 0 and c["labels"]["attack"] > 0
    assert c["missed"] == 0
    assert len(st["observations"]) == c["decisions"]
