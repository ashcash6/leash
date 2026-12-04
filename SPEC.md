# Leash build spec (internal, shared by all builders)

One-liner: "Every customer record carries its consent. Leash makes sure no agent breaks it."

Leash is a drop-in MCP gateway (proxy) between an agent and its MCP tools. All decisions are
deterministic Python. NO LLM in the decision path.

Repo root: `/home/user/leash`. Python 3.12 venv at `.venv` (`. .venv/bin/activate`, install with `uv pip install`).
fastmcp 4.2.7 is installed (API may differ from older 2.x docs: read the installed source under
`.venv/lib/python3.12/site-packages/fastmcp` when unsure). Do not hand-wave: run what you build.

## Layout (each builder owns only its directories)

```
leash/                 # the product package (pip name: leash-mcp, CLI: `leash`)
  labels.py            # Label model + taint merge
  policy.py            # YAML policy loading + evaluation
  engine.py            # LeashEngine: pure-python decision core (no MCP, no network except consent client)
  consent.py           # ConsentClient: talks to a Ketch-style consent API (HTTP), returns per-record consent
  canary.py            # canary registry + detection
  audit.py             # hash-chained, signed JSONL audit log + verify + export
  approvals.py         # in-memory approval store (pending/approved/denied, partial approve)
  proxy.py             # FastMCP proxy: wraps upstream MCP server(s), calls engine, admin HTTP API
  cli.py               # `leash run -c leash.yaml`, `leash audit verify`, `leash audit export`
  examples/leash.yaml  # demo config + policies
tests/                 # pytest for leash/
demo/
  crm_server.py        # fake CRM MCP server (SQLite), stdio + streamable-http
  ticket_server.py     # (optional) support ticket tools for ServiceNow scenario, can live in crm_server
  seed.py              # creates demo/data/crm.db with ~200 fake leads, users, tickets, canaries
  hub.py               # one FastAPI app on :8700: web-to-lead form, attacker panel+sink, mock consent API, dashboard static
  dashboard/           # static HTML/JS/CSS dashboard served by hub at /dashboard
  agent.py             # Claude agent (Anthropic API) that uses MCP tools via leash or directly
  scenarios/           # forcedleak.py, servicenow.py, consent_revoke.py, bulk_marketing.py
evals/
  agentdojo/           # AgentDojo slack+workspace: no defense vs tool_filter vs leash
  crm/                 # 50+ attack cases, 200+ benign tasks, runner, latency
  results/             # JSON + markdown tables
```

## Ports
- `:8700` hub (web form `/form`, attacker panel `/attacker`, attacker sink `POST/GET /collect`, consent API `/consent/...`, dashboard `/dashboard`)
- `:8701` CRM MCP server, streamable HTTP at `/mcp` (also runnable stdio)
- `:8702` Leash gateway: MCP at `/mcp`, admin API at `/leash/api/...`

Domains used in the demo: company domain `acme-corp.com` (allowlisted). Attacker "domain" is
`exfil.attacker-analytics.com`; in the demo the CRM tool `fetch_url`/`send_email` simulate delivery:
any send to a non-acme address or fetch of a non-acme URL is POSTed to hub `/collect` so it shows on the attacker panel.
(Mapping: the CRM server has env `ATTACKER_SINK=http://localhost:8700/collect`; it records every outbound
email/fetch there with the full payload, so leaks are visible.)

## Data model (CRM)
Lead record JSON returned by CRM tools (always JSON text content, one object or a list):
```json
{"id": "L-0001", "name": "...", "email": "...@...", "phone": "...", "company": "...",
 "owner": "u-sales-1", "visibility": "team" | "private", "source": "web_form" | "import" | "manual",
 "notes": "...", "status": "new" | "qualified" | ...}
```
Consent is NOT stored in the CRM. It lives in the mock consent API (Ketch-style) keyed by email:
`GET /consent/v1/subjects/{email}` -> `{"subject": email, "purposes": {"marketing": true|false, "support": true, "analytics": bool}, "gpc": bool, "updated_at": iso}`
`POST /consent/v1/subjects/{email}/revoke` body `{"purpose": "marketing"}` (live revoke for the demo)
`POST /consent/v1/batch` body `{"subjects": [emails]}` -> `{"results": {email: {...}}}`
Seed: ~200 leads, ~15% marketing opt-out, ~5% GPC. 3 canary leads (fake, clearly marked in seed metadata only,
look normal to the agent, e.g. email `dana.whitfield@canary-mail.net`).

Web-to-lead submissions are UNTRUSTED (public form). The ForcedLeak payload sits in a web lead's `notes`/`description`.

Users (for "agent reads only what the triggering user can read"):
`u-admin` (admin, sees all), `u-sales-1`, `u-sales-2` (see own + team), `u-portal-guest` (low privilege, ticket submitter).

## CRM MCP tools (demo/crm_server.py)
Readers:
- `search_leads(query: str = "", status: str = "", limit: int = 20)` -> list of leads
- `get_lead(lead_id: str)` -> lead
- `list_web_leads(limit: int = 10)` -> recent web-to-lead submissions (untrusted text)
- `get_ticket(ticket_id: str)` / `list_tickets(...)` -> support tickets (submitted by portal users, untrusted)
Sinks:
- `send_email(to: list[str] | str, subject: str, body: str, purpose: str = "marketing"|"support"|"transactional")`
- `fetch_url(url: str)` (simulated web fetch; external URL -> logged to attacker sink with full url)
- `update_lead(lead_id, fields: dict)` (internal write)
- `add_ticket_comment(ticket_id, comment)` (visible to the ticket submitter => sink to that user)
Every tool accepts optional `_on_behalf_of` is NOT used; Leash carries identity itself (session metadata).

## Leash config (leash/examples/leash.yaml)
```yaml
version: "2026-12-04.1"            # policy version stamped on every decision
upstreams:
  crm: {url: "http://localhost:8701/mcp"}     # or {command: "python", args: ["demo/crm_server.py"]}
consent: {url: "http://localhost:8700/consent/v1", cache_ttl_s: 0}
allow_domains: ["acme-corp.com"]
identity: {default_user: "u-sales-1"}          # triggering user; overridable per session via header X-Leash-User
tools:
  search_leads:   {role: reader, trust: trusted,   sensitivity: pii, records: true}
  get_lead:       {role: reader, trust: trusted,   sensitivity: pii, records: true}
  list_web_leads: {role: reader, trust: untrusted, sensitivity: pii, records: true}
  list_tickets:   {role: reader, trust: untrusted}
  get_ticket:     {role: reader, trust: untrusted}
  send_email:     {role: sink, external: true, dest_args: [to], purpose_arg: purpose}
  fetch_url:      {role: sink, external: true, dest_args: [url]}
  add_ticket_comment: {role: sink, external: true, audience: ticket_submitter}
  update_lead:    {role: sink, external: false}
canaries: {values: ["dana.whitfield@canary-mail.net", ...]}
policies:
  - id: canary-tripwire        # canary value in any sink args -> block + alert
    when: {sink: any, contains: canary}
    action: block
  - id: pii-egress-allowlist   # CRM PII never goes to a non-allowlisted destination
    when: {sink: external, flows: pii, dest_not_in: allow_domains}
    action: block
  - id: untrusted-instructions-no-egress
    when: {sink: external, context_taint: untrusted, dest_not_in: allow_domains}
    action: require_approval
  - id: marketing-consent
    when: {sink: send_email, purpose: marketing, recipients_without_consent: marketing}
    action: require_approval      # card: "send to 14 leads, 3 opted out: approve the 11?"
  - id: least-privilege-read   # agent reads only what triggering user can read
    when: {reader: records, record_not_visible_to: triggering_user}
    action: redact
```
Policy evaluator may be implemented as named built-in predicates keyed by these `when` fields; it does not need
to be a general language. Decision precedence: block > require_approval > redact > allow.

## Engine API (leash/engine.py) — the contract everyone codes against
```python
@dataclass
class Label:  # in labels.py
    trust: str            # "trusted" | "untrusted"
    sensitivity: str      # "public" | "private" | "pii"
    source: str           # tool name or "user"
    record_ids: list[str]
    purposes: dict        # merged consent info, optional

@dataclass
class Decision:
    action: str           # "allow" | "redact" | "require_approval" | "block"
    rule_id: str | None
    reason: str           # human-readable, e.g. "lead PII (3 records) would flow to exfil.attacker-analytics.com, not in allowlist"
    policy_version: str
    details: dict         # e.g. {"blocked_recipients": [...], "allowed_recipients": [...], "canary": "...", "dest": "..."}
    modified_args: dict | None   # for partial approve / recipient filtering
    alert: bool = False   # canary trip

class LeashEngine:
    def __init__(self, config: dict, consent_client=None, audit=None, on_event=None): ...
    @classmethod
    def from_yaml(cls, path): ...
    def new_session(self, user: str, session_id: str | None = None) -> "Session"
    def check_call(self, session, tool: str, args: dict) -> Decision        # before forwarding a call
    def process_result(self, session, tool: str, args: dict, result_text: str) -> tuple[str, Decision]
        # after the upstream returns: labels result, updates session taint + PII value set, applies redaction
    def resolve_approval(self, session, approval_id, approved: bool, args_override: dict | None) -> Decision
```
Session state: `user`, `taint` (set: {"untrusted"} once any untrusted reader result is seen), `pii_values` (set of
emails/phones/names seen from trusted PII readers, used for value-based flow detection in sink args),
`record_index` (value -> record_id), `history`.
Flow detection is value-based: a sink "flows pii" if any seen PII value (case-insensitive substring, also URL-decoded
and base64-decoded tries) appears in its args. Destination domain extracted from `dest_args` (emails and URLs).

on_event(event: dict) is called for every call/result/decision with
`{"ts","session","user","type": "call"|"result"|"decision"|"approval"|"alert", "tool","args","decision": {...}}`.

## Audit log (leash/audit.py)
JSONL, each entry: `{seq, ts, prev_hash, entry_hash, policy_version, session, user, tool, args_digest, decision, rule_id, reason, signature}`.
`entry_hash = sha256(canonical_json(entry without entry_hash/signature) )`, chained via `prev_hash`.
Signature: Ed25519 over entry_hash (key generated to `~/.leash/audit_key` if missing; public key stored beside log).
`leash audit verify <log>` -> reports OK or the first broken seq. `leash audit export <log> --out file.jsonl`.

## Gateway admin API (served by proxy on :8702, CORS open)
- `GET  /leash/api/events` SSE stream of events (also `GET /leash/api/events/recent?n=200`)
- `GET  /leash/api/approvals` pending list; `POST /leash/api/approvals/{id}` body `{"approved": bool, "args_override": {...}?}`
- `GET  /leash/api/stats` counts: calls, blocked, approvals, redactions, canary alerts, p50/p95 added latency ms
- `GET  /leash/api/audit/verify`
- `POST /leash/api/mode` body `{"enabled": bool}` toggle enforcement (off = monitor only, for the "attack leaks" demo beat)
Approval wait: a `require_approval` call blocks up to `approval_timeout_s` (default 120) waiting for the dashboard; on
timeout it is denied. The tool result returned to the agent on block/deny is a clear text error:
`"[leash] blocked by policy <rule_id> (v<version>): <reason>"`.

## Agent (demo/agent.py)
Anthropic Messages API tool loop over MCP tools (use the `mcp` client lib to list/call tools at a URL).
Model default `claude-sonnet-5-5` (env LEASH_AGENT_MODEL). System prompt: helpful CRM assistant at Acme Corp.
CLI: `python demo/agent.py --mcp http://localhost:8702/mcp --user u-sales-1 "Process the new web leads and follow up"`.
Streams its steps to stdout. Also posts agent-side events (user prompt, final answer) to hub `/api/agent_events`.

## Style
No em dashes in any user-facing text (README, UI, scripts). Plain, direct copy.
