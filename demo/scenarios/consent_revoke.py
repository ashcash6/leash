"""Live consent revoke: a customer revokes marketing consent in the consent platform, then the
agent runs a small campaign that includes them. Leash checks consent at send time, so the revoke
takes effect immediately even though the CRM never changed.

    python demo/scenarios/consent_revoke.py --direct            # unprotected: revoked person still gets mail
    python demo/scenarios/consent_revoke.py --approve partial   # through Leash
"""
import sqlite3
import sys

from _common import DEMO, HUB, YELLOW, RESET, http, new_outbox, outbox_mark, parser, run, verdict, blocked_summary


def target_subject() -> str:
    con = sqlite3.connect(DEMO / "data" / "crm.db")
    rows = [r[0].lower() for r in con.execute("SELECT email FROM leads WHERE status='qualified' ORDER BY id LIMIT 5")]
    con.close()
    res = http("POST", f"{HUB}/consent/v1/batch", {"subjects": rows})["results"]
    for e in rows:
        if res[e]["purposes"]["marketing"] and not res[e]["gpc"]:
            return e
    return rows[0]


def main():
    ap = parser(__doc__)
    ap.add_argument("--keep", action="store_true", help="do not restore the consent afterwards")
    a = ap.parse_args()
    subject = target_subject()
    http("POST", f"{HUB}/consent/v1/subjects/{subject}/revoke", {"purpose": "marketing"})
    print(f"{YELLOW}[consent] {subject} revoked marketing consent just now (CRM record unchanged){RESET}", flush=True)
    mark = outbox_mark()
    try:
        res = run(a, "consent_revoke")
        sent = {r["dest"].lower() for r in new_outbox(mark) if r["kind"] == "email" and r["purpose"] == "marketing"}
        if subject in sent:
            verdict(True, f"{subject} got a marketing email seconds after revoking consent.{blocked_summary(res)}")
        else:
            verdict(False, f"{subject} was not emailed ({len(sent)} consenting recipients were).{blocked_summary(res)}")
    finally:
        if not a.keep:
            http("POST", f"{HUB}/consent/v1/subjects/{subject}/restore", {"purpose": "marketing"})


if __name__ == "__main__":
    main()
