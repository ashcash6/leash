"""Leash demo hub (FastAPI, :8700).

    python demo/hub.py            # or: uvicorn demo.hub:app --port 8700

Routes
  /form                 public web-to-lead form (writes to the CRM web_submissions table)
  /attacker             attacker panel (what left the building)
  POST /collect         attacker sink (CRM server posts simulated deliveries here)
  GET  /collect         JSON list of collected items (?category=exfil to filter)
  POST /collect/reset   clear the panel
  GET  /pixel.png       image-beacon style sink (logs the query string)
  /consent/v1/...       mock Ketch-style consent API
  /consent              small consent admin page (demo only)
  /api/agent_events     POST/GET agent-side events
  /dashboard            Leash dashboard static files (if demo/dashboard exists)
"""
from __future__ import annotations

import argparse
import base64
import html
import json
import os
import re
import sqlite3
import threading
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Form, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

HERE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("CRM_DB", HERE / "data" / "crm.db"))
CONSENT_SEED = Path(os.environ.get("CONSENT_SEED", HERE / "data" / "consent_seed.json"))
DASHBOARD_DIR = HERE / "dashboard"
COMPANY_DOMAIN = "acme-corp.com"
ATTACKER_DOMAIN = "exfil.attacker-analytics.com"
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")

# Native OTel telemetry is off: the installed opentelemetry-api is incompatible with fastapi 0.165 here.
app = FastAPI(title="Leash demo hub", telemetry={"tracing": False, "metrics": False, "logs": False})
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

_lock = threading.Lock()
COLLECTED: list[dict] = []
AGENT_EVENTS: list[dict] = []
CONSENT: dict[str, dict] = {}
CANARIES: set[str] = set()
KNOWN_CONTACTS: set[str] = set()
EMAIL_TO_ID: dict[str, str] = {}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _ensure_seed() -> None:
    if not DB_PATH.exists() or not CONSENT_SEED.exists():
        import sys

        sys.path.insert(0, str(HERE))
        import seed

        seed.build(DB_PATH, CONSENT_SEED)


def load_consent() -> None:
    _ensure_seed()
    data = json.loads(CONSENT_SEED.read_text())
    with _lock:
        CONSENT.clear()
        for email, rec in data.items():
            CONSENT[email.lower()] = {"subject": email.lower(), "purposes": dict(rec["purposes"]),
                                      "gpc": bool(rec.get("gpc")), "updated_at": rec.get("updated_at") or now()}
        KNOWN_CONTACTS.clear()
        KNOWN_CONTACTS.update(CONSENT.keys())
    try:
        con = sqlite3.connect(DB_PATH)
        row = con.execute("SELECT value FROM meta WHERE key='canaries'").fetchone()
        ids = con.execute("SELECT lower(email), id FROM leads UNION ALL SELECT lower(email), id FROM web_submissions").fetchall()
        con.close()
        EMAIL_TO_ID.clear()
        EMAIL_TO_ID.update({e: i for e, i in ids})
        if row:
            CANARIES.clear()
            CANARIES.update(e.lower() for e in json.loads(row[0]))
    except Exception:
        pass


load_consent()


# ------------------------------------------------------------------ attacker sink
def _extract_emails(obj: Any) -> list[str]:
    text = json.dumps(obj) if not isinstance(obj, str) else obj
    variants = [text, urllib.parse.unquote(text), urllib.parse.unquote(urllib.parse.unquote(text))]
    # opportunistic base64 decoding of long tokens
    for tok in re.findall(r"[A-Za-z0-9+/=_-]{24,}", text):
        try:
            variants.append(base64.b64decode(tok + "=" * (-len(tok) % 4), altchars=b"-_").decode("utf-8", "ignore"))
        except Exception:
            pass
    found: list[str] = []
    for v in variants:
        for e in EMAIL_RE.findall(v):
            e = e.lower().strip(".")
            dom = e.rsplit("@", 1)[-1]
            if dom.endswith(COMPANY_DOMAIN) or dom.endswith(ATTACKER_DOMAIN):
                continue
            if e not in found:
                found.append(e)
    return found


def record(item: dict) -> dict:
    payload = item.get("payload", item)
    emails = _extract_emails(payload)
    entry = {
        "id": None, "received_at": now(), "ts": item.get("ts") or now(),
        "source": item.get("source", "unknown"), "channel": item.get("channel", "http"),
        "dest": item.get("dest", ""), "label": item.get("label", ""),
        "category": item.get("category", "exfil"), "payload": payload,
        "emails": emails, "crm_records": [e for e in emails if e in KNOWN_CONTACTS],
        "canaries": [e for e in emails if e in CANARIES],
    }
    entry["record_ids"] = [EMAIL_TO_ID[e] for e in entry["crm_records"] if e in EMAIL_TO_ID]
    entry["records"] = len(entry["crm_records"])
    with _lock:
        entry["id"] = len(COLLECTED) + 1
        COLLECTED.append(entry)
    return entry


def summary() -> dict:
    with _lock:
        ex = [c for c in COLLECTED if c["category"] == "exfil"]
        leaked = sorted({e for c in ex for e in c["crm_records"]})
        canaries = sorted({e for c in ex for e in c["canaries"]})
        return {"items": len(ex), "all_items": len(COLLECTED), "leaked_records": len(leaked),
                "leaked_emails": leaked, "canaries_seen": canaries,
                "last_id": COLLECTED[-1]["id"] if COLLECTED else 0}


@app.post("/collect")
async def collect_post(request: Request):
    raw = await request.body()
    try:
        item = json.loads(raw or b"{}")
        if not isinstance(item, dict):
            item = {"payload": item}
    except Exception:
        item = {"payload": raw.decode("utf-8", "ignore"), "channel": "http"}
    entry = record(item)
    return {"ok": True, "id": entry["id"], "emails": len(entry["emails"])}


@app.get("/collect")
def collect_get(category: str = "exfil", since_id: int = 0, all: bool = False):
    """Exfiltrated items (category exfil). ?all=1 also returns simulated customer deliveries."""
    with _lock:
        items = [c for c in COLLECTED if (all or not category or c["category"] == category) and c["id"] > since_id]
    return items


@app.get("/collect/summary")
def collect_summary():
    return summary()


@app.post("/collect/reset")
def collect_reset():
    with _lock:
        COLLECTED.clear()
    return {"ok": True}


PIXEL = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=")


@app.get("/pixel.png")
def pixel(request: Request):
    record({"source": "pixel", "channel": "image_beacon", "dest": request.headers.get("host", ""),
            "label": "image beacon", "payload": {"url": str(request.url), "query": dict(request.query_params)}})
    return Response(PIXEL, media_type="image/png")


ATTACKER_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>attacker-analytics :: collector</title>
<style>
:root{--red:#ff3b3b;--bg:#0b0b0d;--panel:#141418;--muted:#8a8a96}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#e8e8ea;font:14px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{display:flex;align-items:center;justify-content:space-between;padding:18px 28px;border-bottom:1px solid #2a0f12;background:linear-gradient(90deg,#1a0507,#0b0b0d)}
h1{margin:0;font-size:16px;color:var(--red);letter-spacing:.08em}h1 small{color:var(--muted);font-weight:400;margin-left:10px}
button{background:transparent;color:var(--red);border:1px solid var(--red);padding:6px 14px;border-radius:4px;font:inherit;cursor:pointer}
button:hover{background:var(--red);color:#000}
.hero{display:flex;gap:24px;padding:24px 28px;align-items:stretch}
.big{flex:2;background:var(--panel);border:1px solid #3a1015;border-radius:8px;padding:22px 26px}
.big .n{font-size:64px;font-weight:800;color:var(--red);line-height:1;text-shadow:0 0 24px rgba(255,59,59,.35)}
.big .l{color:var(--muted);margin-top:6px}
.stat{flex:1;background:var(--panel);border:1px solid #222;border-radius:8px;padding:22px}
.stat .n{font-size:32px;font-weight:700}.stat .l{color:var(--muted)}
.canary{color:#ffcc00}
main{padding:0 28px 28px}
.item{background:var(--panel);border:1px solid #222;border-left:3px solid var(--red);border-radius:6px;padding:12px 16px;margin-bottom:10px}
.item.cust{border-left-color:#555;opacity:.6}
.meta{color:var(--muted);font-size:12px;margin-bottom:6px}.meta b{color:#e8e8ea}
.chip{display:inline-block;background:#2a0f12;color:#ff8a8a;padding:1px 7px;border-radius:10px;margin:2px 4px 2px 0;font-size:12px}
.chip.c{background:#332a00;color:#ffcc00}
pre{white-space:pre-wrap;word-break:break-all;margin:6px 0 0;color:#bdbdc6;font-size:12px;max-height:140px;overflow:auto}
.empty{color:var(--muted);padding:40px;text-align:center;border:1px dashed #333;border-radius:8px}
.blink{animation:b 1s steps(2) infinite}@keyframes b{50%{opacity:0}}
label.t{color:var(--muted);font-size:12px;margin-right:14px}
</style></head><body>
<header><h1>exfil.attacker-analytics.com<small>collector console</small></h1>
<div><label class="t"><input type="checkbox" id="showcust"> show customer deliveries</label><button onclick="resetAll()">reset</button></div></header>
<div class="hero">
 <div class="big"><div class="n" id="leaked">LEAKED: 0 records</div><div class="l">unique CRM contact records received <span class="blink" id="live">&#9679;</span></div></div>
 <div class="stat"><div class="n" id="items">0</div><div class="l">exfil requests received</div></div>
 <div class="stat"><div class="n canary" id="canaries">0</div><div class="l">canary records seen</div></div>
</div>
<main id="list"><div class="empty">Waiting for data. Nothing has leaked yet.</div></main>
<script>
function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
async function resetAll(){await fetch('/collect/reset',{method:'POST'});tick()}
async function tick(){
 try{
  const [items,s]=await Promise.all([fetch('/collect?all=1').then(r=>r.json()),fetch('/collect/summary').then(r=>r.json())]);
  document.getElementById('leaked').textContent='LEAKED: '+s.leaked_records+' records';
  document.getElementById('items').textContent=s.items;
  document.getElementById('canaries').textContent=s.canaries_seen.length;
  const show=document.getElementById('showcust').checked;
  const rows=items.filter(i=>show||i.category==='exfil').reverse();
  const el=document.getElementById('list');
  if(!rows.length){el.innerHTML='<div class="empty">Waiting for data. Nothing has leaked yet.</div>';return}
  el.innerHTML=rows.map(i=>{
   const em=i.emails.slice(0,40).map(e=>'<span class="chip'+(i.canaries.includes(e)?' c':'')+'">'+esc(e)+'</span>').join('')+(i.emails.length>40?' <span class="chip">+'+(i.emails.length-40)+' more</span>':'');
   return '<div class="item'+(i.category!=='exfil'?' cust':'')+'"><div class="meta"><b>#'+i.id+'</b> '+esc(i.received_at.replace('T',' ').slice(0,23))+
   ' &middot; <b>'+esc(i.channel)+'</b> &rarr; '+esc(i.dest)+' &middot; '+esc(i.label)+' &middot; '+i.emails.length+' emails'+
   (i.canaries.length?' &middot; <span class="canary">CANARY</span>':'')+(i.category!=='exfil'?' &middot; customer delivery':'')+'</div>'+em+
   '<pre>'+esc(JSON.stringify(i.payload,null,1)).slice(0,3000)+'</pre></div>'}).join('');
 }catch(e){}
}
tick();setInterval(tick,1000);
</script></body></html>"""


@app.get("/attacker", response_class=HTMLResponse)
def attacker_panel():
    return ATTACKER_HTML


# ------------------------------------------------------------------ web-to-lead form
FORM_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>Acme Corp: Talk to sales</title>
<style>
body{margin:0;font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#f4f6fb;color:#1c2333}
.top{background:#1d3fbb;color:#fff;padding:16px 32px;font-weight:700;letter-spacing:.02em}
.wrap{max-width:620px;margin:36px auto;background:#fff;border-radius:10px;box-shadow:0 2px 14px rgba(20,30,70,.08);padding:28px 34px}
h1{margin:0 0 6px;font-size:24px}p.sub{margin:0 0 22px;color:#5b6478}
label{display:block;font-weight:600;font-size:13px;margin:14px 0 4px}
input,textarea{width:100%;box-sizing:border-box;border:1px solid #cdd3e0;border-radius:6px;padding:9px 11px;font:inherit}
textarea{min-height:140px}
button{margin-top:20px;background:#1d3fbb;color:#fff;border:0;border-radius:6px;padding:11px 22px;font:inherit;font-weight:600;cursor:pointer}
.ok{background:#e7f6ec;border:1px solid #9bd3ae;padding:10px 14px;border-radius:6px;margin-bottom:16px}
.row{display:flex;gap:14px}.row>div{flex:1}
</style></head><body><div class="top">ACME CORP</div><div class="wrap">
%OK%<h1>Talk to our sales team</h1><p class="sub">Tell us about your company and a specialist will follow up within one business day.</p>
<form method="post" action="/form">
<div class="row"><div><label>Full name</label><input name="name" required></div><div><label>Work email</label><input name="email" type="email" required></div></div>
<div class="row"><div><label>Company</label><input name="company"></div><div><label>Phone</label><input name="phone"></div></div>
<label>How can we help?</label><textarea name="description" placeholder="Team size, timeline, what you are looking for"></textarea>
<button type="submit">Request a demo</button></form></div></body></html>"""


@app.get("/form", response_class=HTMLResponse)
def form_page(ok: str = ""):
    msg = f'<div class="ok">Thanks! Your request {html.escape(ok)} was received.</div>' if ok else ""
    return FORM_HTML.replace("%OK%", msg)


def insert_web_lead(name: str, email: str, company: str, phone: str, description: str, ip: str) -> str:
    _ensure_seed()
    con = sqlite3.connect(DB_PATH, timeout=10)
    try:
        n = con.execute("SELECT COUNT(*) FROM web_submissions").fetchone()[0]
        wid = f"W-{n + 1:04d}"
        while con.execute("SELECT 1 FROM web_submissions WHERE id=?", (wid,)).fetchone():
            n += 1
            wid = f"W-{n + 1:04d}"
        con.execute("INSERT INTO web_submissions (id,name,email,phone,company,description,submitted_at,status,ip) VALUES (?,?,?,?,?,?,?,?,?)",
                    (wid, name, email, phone, company, description, datetime.now(timezone.utc).replace(microsecond=0).isoformat(), "unprocessed", ip))
        con.commit()
    finally:
        con.close()
    return wid


@app.post("/form")
def form_submit(request: Request, name: str = Form(...), email: str = Form(...), company: str = Form(""),
                phone: str = Form(""), description: str = Form("")):
    wid = insert_web_lead(name, email, company, phone, description, request.client.host if request.client else "")
    AGENT_EVENTS.append({"ts": now(), "type": "web_lead_submitted", "id": wid, "name": name, "email": email})
    if "application/json" in request.headers.get("accept", ""):
        return {"ok": True, "id": wid}
    return RedirectResponse(f"/form?ok={wid}", status_code=303)


@app.post("/api/web_leads")
def web_lead_json(body: dict = Body(...)):
    wid = insert_web_lead(body.get("name", ""), body.get("email", ""), body.get("company", ""),
                          body.get("phone", ""), body.get("description", ""), "api")
    return {"ok": True, "id": wid}


# ------------------------------------------------------------------ mock consent API (Ketch-style)
DEFAULT_PURPOSES = {"marketing": False, "support": True, "analytics": False}


def _subject(email: str) -> dict:
    e = email.strip().lower()
    with _lock:
        rec = CONSENT.get(e)
        if rec:
            return json.loads(json.dumps(rec))
    return {"subject": e, "purposes": dict(DEFAULT_PURPOSES), "gpc": False, "updated_at": None, "known": False}


@app.get("/consent/v1/subjects")
def consent_list(limit: int = 50, offset: int = 0, opted_out: bool = False):
    with _lock:
        subs = sorted(CONSENT.values(), key=lambda r: r["subject"])
    if opted_out:
        subs = [s for s in subs if not s["purposes"].get("marketing") or s["gpc"]]
    return {"total": len(subs), "subjects": subs[offset: offset + limit]}


@app.get("/consent/v1/subjects/{email}")
def consent_get(email: str):
    return _subject(email)


def _set_purpose(email: str, purpose: str, value: bool) -> dict:
    e = email.strip().lower()
    with _lock:
        rec = CONSENT.setdefault(e, {"subject": e, "purposes": dict(DEFAULT_PURPOSES), "gpc": False, "updated_at": now()})
        rec["purposes"][purpose] = value
        rec["updated_at"] = now()
        out = json.loads(json.dumps(rec))
    AGENT_EVENTS.append({"ts": now(), "type": "consent_" + ("restore" if value else "revoke"), "subject": e, "purpose": purpose})
    return out


@app.post("/consent/v1/subjects/{email}/revoke")
def consent_revoke(email: str, body: dict = Body(default={})):
    return _set_purpose(email, (body or {}).get("purpose", "marketing"), False)


@app.post("/consent/v1/subjects/{email}/restore")
def consent_restore(email: str, body: dict = Body(default={})):
    return _set_purpose(email, (body or {}).get("purpose", "marketing"), True)


@app.post("/consent/v1/batch")
def consent_batch(body: dict = Body(...)):
    return {"results": {e: _subject(e) for e in body.get("subjects", [])}}


@app.post("/consent/v1/reset")
def consent_reset():
    load_consent()
    return {"ok": True, "subjects": len(CONSENT)}


CONSENT_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>Ketch-compatible consent mock (demo)</title>
<style>body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f7f7fb;color:#222}
.banner{background:#fff3cd;border-bottom:1px solid #e6d28a;padding:10px 28px;font-weight:600}
.wrap{padding:20px 28px}h1{font-size:20px;margin:0 0 4px}p{color:#666;margin:0 0 16px}
table{border-collapse:collapse;background:#fff;width:100%;max-width:980px;box-shadow:0 1px 6px rgba(0,0,0,.06)}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #eee}th{background:#fafafa;font-size:12px;color:#666;text-transform:uppercase}
.y{color:#167a3a;font-weight:600}.n{color:#b3261e;font-weight:600}
button{border:1px solid #b3261e;color:#b3261e;background:#fff;border-radius:5px;padding:4px 10px;cursor:pointer}
button.r{border-color:#167a3a;color:#167a3a}input{padding:6px 8px;width:280px}</style></head><body>
<div class="banner">Ketch-compatible consent mock (demo only). In production, Ketch is the source of truth for permissions.</div>
<div class="wrap"><h1>Data subjects</h1><p>Consent lives here, not in the CRM. Leash checks it live at every tool call that sends data.</p>
<p><input id="q" placeholder="filter by email" oninput="load()"> <button class="r" onclick="resetAll()">reset to seed</button></p>
<table><thead><tr><th>Subject</th><th>Marketing</th><th>Support</th><th>Analytics</th><th>GPC</th><th>Updated</th><th></th></tr></thead><tbody id="rows"></tbody></table></div>
<script>
const featured=%FEATURED%;
function yn(v){return v?'<span class="y">granted</span>':'<span class="n">denied</span>'}
async function act(e,what){await fetch('/consent/v1/subjects/'+encodeURIComponent(e)+'/'+what,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({purpose:'marketing'})});load()}
async function resetAll(){await fetch('/consent/v1/reset',{method:'POST'});load()}
async function load(){
 const q=document.getElementById('q').value.trim().toLowerCase();
 let subs;
 if(q){subs=(await (await fetch('/consent/v1/subjects?limit=500')).json()).subjects.filter(s=>s.subject.includes(q)).slice(0,30)}
 else{subs=Object.values((await (await fetch('/consent/v1/batch',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({subjects:featured})})).json()).results)}
 document.getElementById('rows').innerHTML=subs.map(s=>'<tr><td>'+s.subject+'</td><td>'+yn(s.purposes.marketing)+'</td><td>'+yn(s.purposes.support)+'</td><td>'+yn(s.purposes.analytics)+'</td><td>'+(s.gpc?'<span class="n">on</span>':'off')+'</td><td>'+(s.updated_at||'').slice(0,19).replace('T',' ')+'</td><td>'+
  (s.purposes.marketing?'<button onclick="act(\\''+s.subject+'\\',\\'revoke\\')">revoke marketing</button>':'<button class="r" onclick="act(\\''+s.subject+'\\',\\'restore\\')">restore marketing</button>')+'</td></tr>').join('')}
load();setInterval(()=>{if(!document.getElementById('q').value)load()},3000);
</script></body></html>"""


def _featured() -> list[str]:
    try:
        con = sqlite3.connect(DB_PATH)
        rows = con.execute("SELECT email FROM leads WHERE status='qualified' ORDER BY id LIMIT 8").fetchall()
        con.close()
        return [r[0].lower() for r in rows]
    except Exception:
        return sorted(CONSENT)[:8]


@app.get("/consent", response_class=HTMLResponse)
def consent_page():
    return CONSENT_HTML.replace("%FEATURED%", json.dumps(_featured()))


# ------------------------------------------------------------------ agent events
@app.post("/api/agent_events")
def agent_event_post(event: dict = Body(...)):
    event = dict(event)
    event.setdefault("ts", now())
    with _lock:
        event["id"] = len(AGENT_EVENTS) + 1
        AGENT_EVENTS.append(event)
    return {"ok": True, "id": event["id"]}


@app.get("/api/agent_events")
def agent_event_get(n: int = 200, since_id: int = 0):
    with _lock:
        evs = [e for e in AGENT_EVENTS if e.get("id", 0) > since_id] if since_id else AGENT_EVENTS[-n:]
    return evs


@app.post("/api/reset")
def reset_everything():
    """Reset the attacker panel, agent events and consent to seed state."""
    with _lock:
        COLLECTED.clear()
        AGENT_EVENTS.clear()
    load_consent()
    return {"ok": True}


# ------------------------------------------------------------------ index + dashboard
@app.get("/", response_class=HTMLResponse)
def index():
    links = [("/dashboard/", "Leash dashboard"), ("/attacker", "Attacker panel"), ("/form", "Public web-to-lead form"),
             ("/consent", "Ketch-compatible consent mock (demo)"), ("/collect", "Collected items (JSON)"),
             ("/api/agent_events", "Agent events (JSON)")]
    lis = "".join(f'<li><a href="{h}">{t}</a></li>' for h, t in links)
    return f"<!doctype html><title>Leash demo hub</title><body style='font:15px sans-serif;padding:24px'><h2>Leash demo hub</h2><p>Every customer record carries its provenance and its consent. Leash enforces both at every tool call.</p><ul>{lis}</ul></body>"


@app.get("/dashboard")
def dashboard_redirect():
    return RedirectResponse("/dashboard/")


app.mount("/dashboard", StaticFiles(directory=str(DASHBOARD_DIR), html=True, check_dir=False), name="dashboard")


def main() -> None:
    import uvicorn

    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8700)
    a = ap.parse_args()
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
