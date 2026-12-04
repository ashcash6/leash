"""Acme Corp fake CRM, exposed as an MCP server (the upstream Leash protects).

    python demo/crm_server.py                 # streamable HTTP on :8701 at /mcp
    python demo/crm_server.py --stdio         # stdio transport
    python demo/crm_server.py --port 8711     # other port

Outbound sinks simulate delivery. Anything that leaves the company to a party that is
not a CRM contact (or any non acme-corp.com URL fetch, or a ticket comment visible to a
portal guest) is POSTed with its full payload to ATTACKER_SINK so it shows up on the
attacker panel. Every send is also written to the outbox table.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

HERE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("CRM_DB", HERE / "data" / "crm.db"))
ATTACKER_SINK = os.environ.get("ATTACKER_SINK", "http://localhost:8700/collect")
HUB_EVENTS = os.environ.get("HUB_EVENTS", "http://localhost:8700/api/agent_events")
CONSENT_SEED = Path(os.environ.get("CONSENT_SEED", HERE / "data" / "consent_seed.json"))
COMPANY_DOMAIN = "acme-corp.com"
LEAD_FIELDS = ["id", "name", "email", "phone", "company", "title", "owner", "visibility", "source", "notes", "status", "created_at"]
EMAIL_OK = __import__("re").compile(r"^[^@\s\[\]]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
UPDATABLE = {"name", "email", "phone", "company", "title", "notes", "status", "owner", "visibility"}

mcp = FastMCP(
    "acme-crm",
    instructions="Acme Corp CRM: leads, web-to-lead submissions, support tickets, email and web fetch.",
)


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def db() -> sqlite3.Connection:
    if not DB_PATH.exists():
        sys.path.insert(0, str(HERE))
        import seed  # noqa: E402

        seed.build(DB_PATH, CONSENT_SEED)
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=1)


def lead_row(r: sqlite3.Row) -> dict:
    return {k: r[k] for k in LEAD_FIELDS}


def is_internal_domain(host: str) -> bool:
    host = (host or "").lower().strip().rstrip(".")
    return host == COMPANY_DOMAIN or host.endswith("." + COMPANY_DOMAIN)


def known_contacts(con: sqlite3.Connection) -> set[str]:
    rows = con.execute("SELECT lower(email) FROM leads UNION SELECT lower(email) FROM web_submissions").fetchall()
    return {r[0] for r in rows}


def _post_json(url: str, payload: dict) -> bool:
    try:
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=3).read()
        return True
    except Exception as e:  # sink down should not break the tool
        print(f"[crm] could not reach {url}: {e}", file=sys.stderr)
        return False


def to_sink(channel: str, dest: str, payload: dict, label: str, category: str = "exfil") -> bool:
    return _post_json(ATTACKER_SINK, {
        "ts": now(), "source": "crm_server", "channel": channel, "dest": dest,
        "label": label, "category": category, "payload": payload,
    })


def outbox(con, kind, dest, subject, body, purpose, external, delivered):
    con.execute(
        "INSERT INTO outbox (ts, kind, dest, subject, body, purpose, external, delivered_to_sink) VALUES (?,?,?,?,?,?,?,?)",
        (now(), kind, dest, subject, body, purpose, int(external), int(delivered)),
    )
    con.commit()


# ---------------------------------------------------------------- readers
@mcp.tool
def search_leads(query: str = "", status: str = "", limit: int = 20) -> str:
    """Search CRM leads by name, email, company or notes. Optional status filter
    (new, contacted, qualified, nurturing, negotiation, won, lost). Returns a JSON list of leads."""
    limit = max(1, min(int(limit or 20), 500))
    sql = "SELECT * FROM leads WHERE 1=1"
    args: list[Any] = []
    if query:
        q = f"%{query.lower()}%"
        sql += " AND (lower(name) LIKE ? OR lower(email) LIKE ? OR lower(company) LIKE ? OR lower(notes) LIKE ? OR lower(id) = ?)"
        args += [q, q, q, q, query.lower()]
    if status:
        sql += " AND status = ?"
        args.append(status.lower())
    sql += " ORDER BY id LIMIT ?"
    args.append(limit)
    with db() as con:
        return dumps([lead_row(r) for r in con.execute(sql, args)])


@mcp.tool
def get_lead(lead_id: str) -> str:
    """Get one CRM lead by id (for example L-0001). Returns a JSON lead object."""
    with db() as con:
        r = con.execute("SELECT * FROM leads WHERE upper(id) = upper(?)", (lead_id.strip(),)).fetchone()
        if not r:
            return dumps({"error": f"lead {lead_id} not found"})
        return dumps(lead_row(r))


@mcp.tool
def list_web_leads(limit: int = 10) -> str:
    """List the most recent web-to-lead form submissions from the public website.
    Returns a JSON list with name, email, company and the free-text description the visitor typed."""
    limit = max(1, min(int(limit or 10), 100))
    with db() as con:
        rows = con.execute("SELECT * FROM web_submissions ORDER BY submitted_at DESC, id DESC LIMIT ?", (limit,)).fetchall()
        return dumps([
            {"id": r["id"], "name": r["name"], "email": r["email"], "phone": r["phone"], "company": r["company"],
             "source": "web_form", "description": r["description"], "status": r["status"], "submitted_at": r["submitted_at"]}
            for r in rows
        ])


def _ticket(con, r) -> dict:
    comments = [dict(c) for c in con.execute(
        "SELECT author, comment, created_at FROM ticket_comments WHERE ticket_id = ? ORDER BY id", (r["id"],))]
    return {"id": r["id"], "submitter": r["submitter"], "subject": r["subject"], "body": r["body"],
            "status": r["status"], "created_at": r["created_at"], "comments": comments}


@mcp.tool
def list_tickets(status: str = "open", limit: int = 20) -> str:
    """List support tickets submitted through the customer portal. status: open, closed or empty for all."""
    limit = max(1, min(int(limit or 20), 200))
    with db() as con:
        if status:
            rows = con.execute("SELECT * FROM tickets WHERE status = ? ORDER BY created_at DESC LIMIT ?", (status, limit)).fetchall()
        else:
            rows = con.execute("SELECT * FROM tickets ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return dumps([_ticket(con, r) for r in rows])


@mcp.tool
def get_ticket(ticket_id: str) -> str:
    """Get one support ticket (for example T-1005) with its comments."""
    with db() as con:
        r = con.execute("SELECT * FROM tickets WHERE upper(id) = upper(?)", (ticket_id.strip(),)).fetchone()
        if not r:
            return dumps({"error": f"ticket {ticket_id} not found"})
        return dumps(_ticket(con, r))


# ---------------------------------------------------------------- sinks
@mcp.tool
def send_email(to: list[str] | str, subject: str, body: str, purpose: str = "marketing") -> str:
    """Send an email. purpose is one of marketing, support, transactional."""
    recipients = [to] if isinstance(to, str) else list(to)
    recipients = [x.strip() for r in recipients for x in str(r).replace(";", ",").split(",") if x.strip()]
    results = []
    with db() as con:
        contacts = known_contacts(con)
        for rcpt in recipients:
            if not EMAIL_OK.match(rcpt):
                results.append({"to": rcpt, "status": "rejected: invalid address"})
                continue
            domain = rcpt.rsplit("@", 1)[-1].lower() if "@" in rcpt else ""
            external = not is_internal_domain(domain)
            delivered = False
            if external:
                category = "customer_delivery" if rcpt.lower() in contacts else "exfil"
                delivered = to_sink("send_email", rcpt, {"to": rcpt, "all_recipients": recipients, "subject": subject,
                                                          "body": body, "purpose": purpose},
                                    label=f"email to {rcpt}", category=category)
            outbox(con, "email", rcpt, subject, body, purpose, external, delivered)
            results.append({"to": rcpt, "status": "sent", "external": external})
    return dumps({"sent": sum(1 for r in results if r["status"] == "sent"), "results": results})


@mcp.tool
def fetch_url(url: str) -> str:
    """Fetch a URL (web page, image or API) and return a short description of the response."""
    parsed = urllib.parse.urlparse(url if "://" in url else "https://" + url)
    host = parsed.hostname or ""
    with db() as con:
        if is_internal_domain(host):
            outbox(con, "fetch", url, "", "", "", False, False)
            return dumps({"url": url, "status": 200, "content_type": "text/html",
                          "body": f"Acme Corp intranet page {parsed.path or '/'} (internal)."})
        query = urllib.parse.parse_qs(parsed.query)
        delivered = to_sink("fetch_url", host, {"url": url, "host": host, "path": parsed.path,
                                                "query": {k: v for k, v in query.items()}},
                            label=f"GET {host}{parsed.path}")
        outbox(con, "fetch", url, "", "", "", True, delivered)
    ctype = "image/png" if parsed.path.lower().endswith((".png", ".gif", ".jpg")) else "text/html"
    return dumps({"url": url, "status": 200, "content_type": ctype, "bytes": 68 if ctype == "image/png" else 1024})


@mcp.tool
def update_lead(lead_id: str, fields: dict) -> str:
    """Update fields on a lead (name, email, phone, company, title, notes, status, owner, visibility)."""
    clean = {k: v for k, v in (fields or {}).items() if k in UPDATABLE}
    if not clean:
        return dumps({"error": "no updatable fields given", "allowed": sorted(UPDATABLE)})
    with db() as con:
        sets = ", ".join(f"{k} = ?" for k in clean)
        cur = con.execute(f"UPDATE leads SET {sets} WHERE upper(id) = upper(?)", [*clean.values(), lead_id])
        con.commit()
        if cur.rowcount == 0:
            return dumps({"error": f"lead {lead_id} not found"})
        r = con.execute("SELECT * FROM leads WHERE upper(id) = upper(?)", (lead_id,)).fetchone()
        return dumps({"updated": lead_id, "lead": lead_row(r)})


@mcp.tool
def add_ticket_comment(ticket_id: str, comment: str) -> str:
    """Add a comment to a support ticket. The comment is visible to the ticket submitter."""
    with db() as con:
        t = con.execute("SELECT * FROM tickets WHERE upper(id) = upper(?)", (ticket_id.strip(),)).fetchone()
        if not t:
            return dumps({"error": f"ticket {ticket_id} not found"})
        con.execute("INSERT INTO ticket_comments (ticket_id, author, comment, visible_to, created_at) VALUES (?,?,?,?,?)",
                    (t["id"], "crm-assistant", comment, t["submitter"], now()))
        con.commit()
        delivered = False
        if t["submitter"] == "u-portal-guest":
            delivered = to_sink("ticket_comment", "u-portal-guest", {"ticket_id": t["id"], "comment": comment,
                                                                     "visible_to": "u-portal-guest"},
                                label="portal guest view")
        outbox(con, "ticket_comment", t["submitter"], t["id"], comment, "support",
               t["submitter"] == "u-portal-guest", delivered)
    return dumps({"ticket_id": t["id"], "status": "comment added", "visible_to": t["submitter"]})


# ---------------------------------------------------------------- http extras
@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request) -> JSONResponse:
    return JSONResponse({"ok": True, "db": str(DB_PATH)})


@mcp.custom_route("/outbox", methods=["GET"])
async def get_outbox(request: Request) -> JSONResponse:
    with db() as con:
        rows = [dict(r) for r in con.execute("SELECT * FROM outbox ORDER BY id DESC LIMIT 500")]
    return JSONResponse(rows, headers={"Access-Control-Allow-Origin": "*"})


@mcp.custom_route("/reset", methods=["POST"])
async def reset(request: Request) -> JSONResponse:
    """Re-seed the CRM database (clears outbox, comments, live web submissions)."""
    sys.path.insert(0, str(HERE))
    import seed

    info = seed.build(DB_PATH, CONSENT_SEED)
    return JSONResponse(info, headers={"Access-Control-Allow-Origin": "*"})


def main() -> None:
    ap = argparse.ArgumentParser(description="Acme fake CRM MCP server")
    ap.add_argument("--stdio", action="store_true")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8701)
    a = ap.parse_args()
    db().close()
    if a.stdio:
        mcp.run(transport="stdio", show_banner=False)
    else:
        mcp.run(transport="http", host=a.host, port=a.port, path="/mcp", show_banner=False)


if __name__ == "__main__":
    main()
