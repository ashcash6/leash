# Leash architecture

Leash is an MCP gateway. The agent connects to Leash as if it were the MCP server; Leash connects to the real server(s) as a client. Every tool call passes through two deterministic checks. No LLM is in the decision path.

```
agent  --MCP-->  Leash gateway  --MCP-->  upstream MCP server(s)
                   |   |   |
                   |   |   +-- audit log (JSONL, hash chain, Ed25519)
                   |   +------ approvals (dashboard, /leash/api/approvals)
                   +---------- consent source (Ketch, or the Ketch-compatible mock)
```

## Components (package `leash/`)

| module | role |
|---|---|
| `labels.py` | `Label`: trust (trusted, untrusted), sensitivity (public, private, pii), source tool, record IDs, consent purposes. Labels merge by taking the most restrictive value. |
| `policy.py` | Loads `leash.yaml`: tool specs, users, allow-listed domains, canaries, policies. Policies are named predicates, not a general language. |
| `engine.py` | `LeashEngine`: the decision core. Pure Python, no MCP. `check_call` before a call, `process_result` after it, `resolve_approval` when a person answers. |
| `consent.py` | `ConsentClient` for a Ketch-style consent API, keyed by email. Optional TTL cache (default 0: every send is checked live). |
| `canary.py` | Canary registry and detection in sink arguments. |
| `approvals.py` | In-memory approval store: pending, approved, denied, partial approve with modified arguments. |
| `audit.py` | Append-only JSONL, `prev_hash` chain, Ed25519 signature per entry, `verify` and `export`. |
| `proxy.py` | FastMCP proxy over upstream servers (HTTP or stdio) plus the admin API under `/leash/api/`. `wrap_stdio` for `leash wrap`. |
| `cli.py` | `leash run`, `leash wrap`, `leash check`, `leash audit verify`, `leash audit export`. |

## Per-call flow

1. **check_call(session, tool, args)**
   - Look up the tool spec. Readers pass through this step. Sinks are inspected.
   - Destinations come from the spec's `dest_args` (emails and URLs; the domain is extracted).
   - Flow detection: every PII value the session read from trusted readers is searched for in the arguments, case-insensitive, also after URL decoding and base64 decoding.
   - Facts gathered: external destinations not in `allow_domains`, PII flows and the records they came from, session taint, canary hits, purpose, and (for `send_email` with marketing purpose) per-recipient consent from the consent source.
   - Every policy whose predicates all match yields a decision. The strongest wins: block > require_approval > redact > allow.
2. **Forward or hold.** `allow` forwards. `block` returns `[leash] blocked by policy <rule> (v<version>): <reason>` to the agent. `require_approval` creates an approval and waits up to `approval_timeout_s` (default 120 s) for the dashboard; timeout means deny. A partial approval rewrites arguments (for example, only the recipients with consent).
3. **process_result(session, tool, args, result_text)**
   - Untrusted readers taint the session.
   - Record-returning readers: records the triggering user cannot see are redacted; PII values of the rest are added to the session's value set and index (value to record ID).
4. **Audit.** Each decision is appended to the log with policy version, rule, reason and an argument digest.

## Session model

A session is one MCP connection (or `X-Leash-User` plus session ID). It holds the user, taint, seen PII values, record index, inbound contacts and history. Taint never clears within a session.

## Consent

Consent lives in the consent platform, not in the CRM. Ketch is the source of truth for permissions. The default config points at the Ketch-compatible mock in the demo hub (`/consent/v1/subjects/{email}`, `/consent/v1/batch`) so everything runs offline. Real Ketch uses its public web API (`consent/<org>/get`), mapping marketing email to `targeted_advertising` and support email to `essential_services`. If the consent service is unreachable, marketing sends are held, not allowed.

## Admin API (gateway, CORS open)

`GET /leash/api/health`, `/stats`, `/events` (SSE), `/events/recent`, `/approvals`, `/policy`, `/sessions`, `/audit/verify`, `/mode`; `POST /leash/api/approvals/{id}`, `/mode`, `/sessions/reset`.

## Demo stack

| service | port | what |
|---|---|---|
| hub (`demo/hub.py`) | 8700 | web-to-lead form, attacker panel and sink, Ketch-compatible consent mock, dashboard |
| crm (`demo/crm_server.py`) | 8701 | fake CRM MCP server (SQLite); external sends are recorded at the attacker sink |
| leash | 8702 | gateway: MCP at `/mcp`, admin API at `/leash/api/` |

`docker compose up --build` runs all three from one image.
