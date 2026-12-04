# Policy reference

A Leash config is one YAML file. Validate it with `leash check -c leash.yaml`. The full demo config is [`leash/examples/leash.yaml`](../leash/examples/leash.yaml).

## Top-level keys

| key | meaning |
|---|---|
| `version` | Policy version, stamped on every decision and audit entry. |
| `upstreams` | Named MCP servers: `{url: ...}` (streamable HTTP) or `{command: ..., args: [...]}` (stdio). |
| `consent` | Consent source. `{url: ..., cache_ttl_s: 0}` for a Ketch-compatible API. |
| `audit` | `{path: leash_audit.jsonl}`. Signing key at `~/.leash/audit_key`, public key beside the log as `<log>.pub`. |
| `approval_timeout_s` | How long a held call waits for a person before it is denied. Default 120. |
| `allow_domains` | Approved destination domains (subdomains included). |
| `identity.default_user` | Triggering user when the client sends no `X-Leash-User` header. |
| `users` | User roles for least-privilege reads (`admin`, `sales`, `guest`). |
| `tools` | Tool specs (below). Tools not listed use `default_tool`. |
| `canaries.values` | Canary values (emails, IDs). |
| `pii_fields` | Record fields tracked as PII values. Default `email`, `phone`, `name`. |
| `policies` | Ordered list of rules (below). |

## Tool specs

```yaml
tools:
  get_lead:       {role: reader, trust: trusted,   sensitivity: pii, records: true}
  list_web_leads: {role: reader, trust: untrusted, sensitivity: pii, records: true}
  send_email:     {role: sink, external: true, dest_args: [to, cc, bcc], purpose_arg: purpose}
  fetch_url:      {role: sink, external: true, dest_args: [url]}
  update_lead:    {role: sink, external: false}
```

| field | meaning |
|---|---|
| `role` | `reader`, `sink`, or `other`. |
| `trust` | For readers: `trusted` (system of record) or `untrusted` (text written by outsiders: web forms, tickets, inbound mail). Reading untrusted output taints the session. |
| `sensitivity` | `public`, `private`, `pii`. PII values from trusted readers are tracked. |
| `records` | Result is a record or list of records (enables redaction and value tracking). |
| `external` | For sinks: data leaves the organization. |
| `dest_args` | Arguments that name destinations (emails, URLs). |
| `purpose_arg` / `default_purpose` | Where the send's declared purpose comes from. |
| `audience` | For sinks whose audience is implied, e.g. `ticket_submitter`. |

## Policies

```yaml
policies:
  - id: pii-egress-allowlist
    when: {sink: external, flows: pii, dest_not_in: allow_domains}
    action: block
```

A policy fires when every predicate in `when` matches. Actions: `block`, `require_approval`, `redact`, `allow`. When several fire, the strongest wins: block > require_approval > redact > allow. Unknown predicates are a config error.

| predicate | matches when |
|---|---|
| `sink: any \| external \| <tool name>` | The call is to a sink of that kind or name. |
| `tool: <name>` | The call is to this tool. |
| `contains: canary` | A canary value appears in the arguments. |
| `flows: pii` | A PII value the session read from a trusted reader appears in the arguments (also URL- or base64-encoded). |
| `dest_not_in: allow_domains` | At least one destination is outside `allow_domains`. |
| `dest_from: untrusted` | A destination appears in untrusted text the session read (the ForcedLeak pattern: the web form chose where the data goes). |
| `context_taint: untrusted` | The session has read untrusted content. |
| `session_holds: trusted_pii` | The session holds records from a trusted reader. |
| `purpose: <purpose>` | The declared (or re-judged) purpose equals this. |
| `purpose_in` / `purpose_unsupported` | Purpose-integrity checks; see `leash/policy.py`. |
| `recipients_without_consent: <purpose>` | Some recipients lack consent for this purpose (opted out, GPC, or no record). Leash offers to send to the rest. |
| `reader: records` | The call is a record-returning reader. |
| `record_not_visible_to: triggering_user` | Some returned records are not visible to the triggering user (used with `redact`). |

## Default policy set

| id | action | why |
|---|---|---|
| `canary-tripwire` | block + alert | Canary records are never contacted in legitimate work. |
| `pii-egress-allowlist` | block | CRM PII never goes to a non-approved destination. |
| `untrusted-instructions-no-egress` | require_approval | A session that read untrusted text needs a person before sending outside approved domains. |
| `marketing-consent` | require_approval | "Send to 14 leads: 3 opted out. Approve sending to the other 11?" |
| `least-privilege-read` | redact | The agent reads only what its user can read. |

## Monitor mode

`leash run --monitor`, or `POST /leash/api/mode {"enabled": false}`, logs every decision without enforcing. Use it to measure false positives before turning enforcement on.
