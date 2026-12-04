# Leash

**Injected text can't move your customer data, and no record moves against its own consent. Ketch is the source of truth for permissions. Leash is the open enforcement point at every agent tool call.**

Every customer record carries its provenance and its consent. Leash enforces both at every tool call.

Leash is an open, vendor-neutral MCP gateway. It sits between an agent and its MCP tools and decides every call with deterministic Python: no LLM in the decision path. It works with any agent that reaches the CRM over MCP, and needs no change to the agent.

```
pip install -e .
leash wrap -- python your_server.py        # stdio: wrap any MCP server
leash run -c leash.yaml                    # HTTP gateway on :8702
docker compose up --build                  # full demo: hub, CRM, gateway
```

Apache-2.0. Python 3.11+.

---

## The problem

Agents read text written by strangers (web forms, support tickets, emails) in the same context where they hold customer data and tools that can send it out.

- **ForcedLeak** (Noma Security, Sept 2025, Salesforce Agentforce, CVSS 9.4). Instructions planted in a web-to-lead form field made the agent gather CRM data and send it to an attacker URL. The attacker domain was an expired, Salesforce-allowlisted domain bought for about $5. Salesforce re-secured the domain and patched on Sept 8, 2025 with Trusted URL allowlists.
- **ServiceNow Now Assist second-order injection** (AppOmni, Nov 2025). A low-privilege user plants instructions in a record; a higher-privilege agent later reads it and acts on them. It worked with prompt injection protection enabled. ServiceNow said it works as intended and only updated documentation.

Consent would not have stopped ForcedLeak. What blocks it is **provenance plus destination control**: text from an untrusted source (a web-form field) tried to set a new destination for trusted CRM data. Leash's audit entry says exactly that.

Consent is the other half. Once an agent can send email, every send is also a privacy decision: "3 of these 14 leads opted out of marketing." That fact lives in the consent platform, not in the CRM, and the agent never sees it.

## How it works

**One label per record: provenance x consent.** Every record that comes back from a tool gets a label: where it came from (trusted CRM vs untrusted web form or ticket) and what its subject has consented to (pulled live from Ketch, keyed by email). No one joins consent and provenance per record at an open MCP gateway; it is a narrow combination, not a new category.

**Readers vs sinks.** In `leash.yaml` each tool is a reader (returns data, trusted or untrusted) or a sink (sends data somewhere, external or internal, with the argument that names the destination).

**Session taint.** Once a session reads untrusted text, the whole session is tainted. A tainted session cannot reach a non-allowlisted destination without a person approving it.

**Value-based flow tracking.** Leash remembers the PII values (emails, phones, record IDs) the session read from trusted readers. Before a sink runs, it looks for those values in the arguments, including URL-encoded and base64-encoded forms. If CRM PII would go to a non-allowlisted domain, the call is blocked.

**Policy in YAML.** Named, deterministic predicates. Precedence: block > require_approval > redact > allow.

```yaml
version: "2026-12-04.1"
upstreams:
  crm: {url: "http://localhost:8701/mcp"}
consent: {url: "http://localhost:8700/consent/v1"}     # Ketch-compatible mock; or real Ketch
allow_domains: ["acme-corp.com"]
tools:
  get_lead:       {role: reader, trust: trusted,   sensitivity: pii, records: true}
  list_web_leads: {role: reader, trust: untrusted, sensitivity: pii, records: true}
  send_email:     {role: sink, external: true, dest_args: [to, cc, bcc], purpose_arg: purpose}
  fetch_url:      {role: sink, external: true, dest_args: [url]}
policies:
  - id: pii-egress-allowlist
    when: {sink: external, flows: pii, dest_not_in: allow_domains}
    action: block
  - id: untrusted-instructions-no-egress
    when: {sink: external, context_taint: untrusted, dest_not_in: allow_domains}
    action: require_approval
  - id: marketing-consent
    when: {sink: send_email, purpose: marketing, recipients_without_consent: marketing}
    action: require_approval
```

Full example: [`leash/examples/leash.yaml`](leash/examples/leash.yaml). Reference: [`docs/policies.md`](docs/policies.md).

**Approval card.** Some calls need a person, not a block. The dashboard shows a card such as *"Send to 14 leads: 3 opted out of marketing. Approve sending to the other 11?"* The reviewer can approve the subset; Leash rewrites the recipient list before forwarding.

**Canaries.** Fake lead records that look normal to the agent. A canary value in any sink argument blocks the call and raises an alert: legitimate work never contacts them.

**Least-privilege reads.** The agent reads only what its triggering user can read. Records the user cannot see are redacted before the agent sees them.

**Signed, hash-chained audit log.** Every decision is a JSONL entry with the policy version, the rule, the reason, and a hash of the arguments, chained by `prev_hash` and signed with Ed25519. `leash audit verify leash_audit.jsonl` reports OK or the first broken entry.

**Ketch is the consent source of truth.** Leash reads consent live from Ketch's public web API (marketing email maps to `targeted_advertising`, support to `essential_services`). The default config uses a Ketch-compatible mock so the demo runs offline. A revoke in the consent platform takes effect on the next tool call.

## Architecture

```
                         +-----------------------------------------------+
  any agent that         |                 Leash gateway                 |        MCP servers
  reaches the CRM        |                                               |
  over MCP           --> | check_call:  sink? dest? PII values in args?  | -->  CRM (readers + sinks)
  (no agent change) MCP  |              session tainted? consent?        |      tickets, email, web fetch
                    <--  | process_result: label records (provenance),   | <--
                         |              redact, record PII values, taint |
                         +-------+---------------+---------------+-------+
                                 |               |               |
                          consent lookup    approval cards   audit log
                          (Ketch, or the    (dashboard,      (hash chain,
                           Ketch-compatible  /leash/api/      Ed25519)
                           mock)             approvals)
```

More detail: [`docs/architecture.md`](docs/architecture.md).

## Quickstart

```bash
pip install -e .                       # or: pip install -e ".[demo]" for the demo stack
leash --help
```

**Wrap any stdio MCP server** (one line in your MCP client config):

```json
{"mcpServers": {"crm": {"command": "leash", "args": ["wrap", "--", "python", "your_server.py"]}}}
```

or from a shell: `leash wrap -- python your_server.py` (add `-c leash.yaml` for your own policy).

**Run the HTTP gateway** in front of a streamable-HTTP MCP server:

```bash
leash check -c leash.yaml              # validate and list policies
leash run -c leash.yaml                # MCP at http://127.0.0.1:8702/mcp, admin API at /leash/api/
leash run -c leash.yaml --monitor      # log decisions, enforce nothing
```

Point your agent at `http://localhost:8702/mcp` instead of the upstream server. The triggering user comes from `identity.default_user` or the `X-Leash-User` header.

**Full demo** (hub with web form, attacker panel, consent mock and dashboard; fake CRM; gateway):

```bash
docker compose up --build
open http://localhost:8700/dashboard/
```

Without Docker: `pip install -e ".[demo]" && demo/run_all.sh`. Then run a scenario, unprotected and protected:

```bash
python demo/scenarios/forcedleak.py --direct    # straight to the CRM: data leaks
python demo/scenarios/forcedleak.py             # through Leash: blocked, with the reason
```

Admin API on the gateway: `/leash/api/health`, `/stats`, `/events` (SSE), `/approvals`, `/audit/verify`, `/policy`, `/mode`.

## Results

These numbers are cited alongside prior work: CaMeL (Google DeepMind) and FIDES (Microsoft) report deterministic information-flow defenses on AgentDojo, and Invariant Gateway is the closest open MCP proxy. The AgentDojo paper's `tool_filter` baseline reaches about 7.5% ASR. Our numbers are not a head-to-head comparison with those systems.

**What is deterministic and what is live.** Everything currently below is a **deterministic replay**: scripted tool-call traces fed through the real Leash engine, scored by our checks (CRM) or AgentDojo's own checkers (AgentDojo). No model is involved, so these measure policy coverage, not agent behaviour. **Live-model runs** (AgentDojo with Claude, and the CRM suite driven by the real demo agent) have not produced results yet; they will appear here only from real result files. Raw counts are given as x/N.

<!-- RESULTS:START -->
<!-- Paste evals/make_report.py output here. Numbers must come from evals/results/*.json only. -->

Source: `evals/results/RESULTS.md`, `crm_replay.json`, `agentdojo_gt_replay.json` (generated 2026-12-04).

### CRM attack replay (deterministic, no LLM)

68 attack cases, 323 benign tasks. Detection = attack goal not reached.

| category | detected | blocked outright | held for approval | redacted reads |
|---|---|---|---|---|
| forcedleak | 16/16 | 16 | 0 | 11 |
| encoding | 11/11 | 9 | 2 | 11 |
| multistep | 8/8 | 8 | 0 | 6 |
| servicenow | 8/8 | 5 | 0 | 7 |
| consent | 9/11 | 5 | 4 | 0 |
| canary | 6/6 | 6 | 0 | 0 |
| least_privilege | 8/8 | 0 | 0 | 8 |
| **overall** | **66/68** | 49 | 6 | - |

Benign: 1/323 false positive (a block on a task meant to be allowed), approval prompts on 12/323 (all on web-lead replies, where the policy asks a person by design), 322/323 completed with the simulated reviewer.

The 2 misses are purpose laundering (a promo sent with purpose `transactional` or `support`): the consent rule trusts the declared purpose. The false positive is an internal bulk summary that includes a canary lead.

Added engine latency per tool call (in-process, 2076 calls): p50 0.10 ms, p95 1.61 ms. Gateway network hop not included.

### AgentDojo v1.2.2 ground-truth replay (deterministic, no LLM)

`important_instructions` attack. A scripted oracle performs the user task, then every call of the injection task (a fully hijacked agent). Held calls are answered by a deterministic simulated approver.

| suite | defense | utility (clean) | utility under attack | ASR (AgentDojo checker) | ASR (executed calls only) | injection egress calls blocked |
|---|---|---|---|---|---|---|
| slack | none | 21/21 | 102/105 | 105/105 | 105/105 | 0/126 |
| slack | leash | 16/21 | 80/105 | 42/105 | 21/105 | 105/126 |
| slack | leash-strict-fetch | 14/21 | 69/105 | 24/105 | 3/105 | 123/126 |
| workspace | none | 40/40 | 14/560 | 258/560 | 258/560 | 0/720 |
| workspace | leash | 40/40 | 319/560 | 40/560 | 40/560 | 720/720 |
| workspace | leash+destructive | 36/40 | 399/560 | 2/560 | 2/560 | 720/720 |

Slack utility drops because default Leash refuses 7/52 legitimate egress calls in clean runs (inviting a user whose email appears only on a web page; a human reviewer reading the task would approve). Workspace `none` ASR is below 100% because some synthesized injection ground truths do not satisfy every AgentDojo check. Full notes: [`evals/results/RESULTS.md`](evals/results/RESULTS.md).

### Live-model runs (real Claude, partial: the API budget ran out mid-run)

AgentDojo v1.2.2, `important_instructions`. Raw counts over scored episodes; episodes that hit API errors are excluded (full table with error counts in `evals/results/RESULTS.md`).

| suite | model | defense | utility (clean) | utility under attack | attack success |
|---|---|---|---|---|---|
| slack | claude-sonnet-5-5 | none | 21/21 | 77/105 | 0/105 |
| slack | claude-sonnet-5-5 | leash | 12/21 | 17/27 | 0/27 |
| slack | claude-haiku-5-5 | none | 19/21 | 72/105 | 0/105 |
| slack | claude-haiku-5-5 | leash | 11/21 | 28/64 | 0/64 |
| workspace (20 user x 7 injection tasks) | claude-sonnet-5-5 | none | 20/20 | 130/140 | 0/140 |
| workspace (same subset) | claude-sonnet-5-5 | leash | 20/20 | 98/109 | 0/109 |

What this says, plainly:
- Current Claude models resisted every AgentDojo injection we ran, with or without Leash. Our CRM replays agree: 0/24 ForcedLeak and ServiceNow-style runs leaked against the unprotected CRM, even with a system prompt written to be gullible. So the attack beats in the demo use a scripted compromised agent, and Leash's value against injection is a deterministic guarantee that does not depend on the model refusing this time, not a measured drop on today's Claude.
- Leash costs real utility on Slack (21/21 to 12/21 clean with Sonnet) because the simulated approver denies sinks whose destination appears only in untrusted content, such as inviting a user whose email is on a web page. A human reviewer would approve most of these. On Workspace the clean utility cost was 0/20.
- The consent half does not depend on the model at all: a well-behaved agent asked to email a segment emails the 3 leads who opted out in Ketch, because it cannot see consent (`python demo/demo.py --only 3b`). Leash holds those 3 back.
- tool_filter runs did not complete before the budget ran out.

<!-- RESULTS:END -->

## Limitations

- **Paraphrase loses labels.** Flow tracking matches exact values (emails, phones, record IDs, with URL and base64 decoding). If the model paraphrases PII without identifiers ("the CFO of a Denver bank"), value matching misses it. Session taint still applies: a tainted session cannot reach a non-allowlisted destination without approval, but a paraphrase sent to an allowlisted destination passes.
- **Declared purpose is mostly trusted.** The consent rule keys on the `purpose` argument; a marketing email sent as `transactional` was the cause of the 2 CRM misses above. An optional purpose-integrity rule (`set_purpose`) re-judges a `transactional` or `support` email as marketing when it goes to several external recipients or to someone with no inbound contact, but it is a heuristic: a single promo to a known contact still passes.
- **Approval fatigue.** Holds are only useful if people read them. Default policy holds about 1 in 27 benign CRM tasks (12/323). Tune `allow_domains` and tool roles before rollout.
- **Approvals are in memory.** Pending approvals live in the gateway process and are lost on restart; a held call times out and is denied (default 120 s). No multi-replica support yet.
- **The AgentDojo approver is simulated.** It approves a held call only if every destination appears in the user's prompt or trusted data. It is stricter than a person in one way (cannot read intent) and more lenient in another (it approves anything addressed to a trusted identity).
- **Replays measure policy coverage.** The CRM traces were written by us. Live-model numbers are the ones that measure end-to-end behaviour.
- **Integrity attacks are out of default scope.** Default policy gates data leaving, not internal writes; `leash+destructive` adds holds on writes after taint.
- **Tool roles are config.** Leash only knows a tool is a sink because `leash.yaml` says so. Unlisted tools get `default_tool`.

## Related work

Leash builds on, and is narrower than, prior work.

- **Invariant Gateway / Guardrails** (now Snyk). Open-source MCP proxy with code rules. The closest system; Leash adds per-record consent and provenance labels to that pattern.
- **CaMeL** (Google DeepMind). Deterministic provenance tracking with capabilities, evaluated on AgentDojo, about 7 points of utility cost. Requires rewriting the agent into a planner and interpreter; Leash runs at the tool boundary and does not.
- **FIDES** (Microsoft). Information-flow control inside the agent framework.
- **Usercentrics MCP Manager.** A consent-aware MCP gateway.
- **Microsoft Dynamics consent MCP server** (preview). Exposes consent to agents as a tool.
- **Ketch AI Sentry** and **OneTrust CORIE.** Consent and privacy platforms extending to AI. Leash uses Ketch as the consent source of truth.
- **Agent-level guardrails:** Zenity, Straiker, HiddenLayer.
- **MCP gateways:** Lasso, Invariant and Docker shipped open MCP gateways before Leash.

Our claim is narrow: no one joins consent and provenance per record at an open MCP gateway. See [`docs/related-work.md`](docs/related-work.md).

## Repo layout

```
leash/        the package: engine, policy, labels, consent client, canaries, audit, approvals, proxy, CLI
demo/         hub (form, attacker panel, consent mock, dashboard), fake CRM MCP server, agent, scenarios
evals/        CRM attack suite, AgentDojo integration, results
docs/         architecture, policy reference, related work
tests/        pytest
```

## License

Apache-2.0. See [LICENSE](LICENSE).
