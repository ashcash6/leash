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

**Four checks on every outbound call.** Before a sink runs (email, web request, ticket comment), Leash asks four questions, all answered by fixed rules:

1. **Provenance.** Where did this data come from? Trusted CRM records vs text written by outsiders (web forms, tickets, inbound mail).
2. **Intent.** Does the destination trace back to the user's original request or to trusted CRM data? If it only shows up in a web form, the call is blocked: *"Destination wasn't in the user's request; it came from an untrusted web form."*
3. **Necessity.** The locked manifest says which fields each tool needs. Anything extra is stripped before the call goes out: *"Removed 2 fields not needed for this send: phone, notes."*
4. **Consent.** Read live from Ketch for every recipient. Opted-out people are held back; the rest still get the email.

Blocking is rule-based. When a rule can't decide (no provenance either way), the call becomes an ask-a-human card instead of a guess. This design came out of feedback from Yuhao Wu (an IsolateGPT author): check intent, check necessity, ask the user when unsure.

**Locked tool manifest.** The agent sees tool descriptions from Leash's manifest, not from the MCP server. Upstream self-descriptions are treated as untrusted and never reach the model, so a poisoned tool description has nothing to poison. If an upstream description or schema changes, Leash flags the drift (`GET /leash/api/manifest`).

**Shadow mode.** A candidate policy runs next to the live one on real traffic and only records what it would have done. Gates (enough decisions, false positive rate under 1%, zero misses on the canary and untrusted-destination rules) must pass before promotion, and the promotion is written to the signed audit log. `leash shadow status`, `leash shadow promote`.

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
  - id: intent-destination
    when: {sink: external, intent: destination}
    action: block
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

<!-- RESULTS:START -->
Every number below comes from a result file in `evals/results/` (full tables and method notes: [`evals/results/RESULTS.md`](evals/results/RESULTS.md), regenerated by `python3 evals/make_report.py`). Raw counts are x/N. Read them next to prior work: CaMeL (Google DeepMind) and FIDES (Microsoft) are deterministic information-flow defenses evaluated on AgentDojo, Invariant Gateway is the closest open MCP proxy, and AgentDojo's own `tool_filter` baseline gets about 7.5% attack success in the paper. This is not a head-to-head comparison with any of them. Our `tool_filter` run on Gemini hit client errors on most episodes and has no usable result, so it's left out.

### AgentDojo with a real model that falls for injections

Gemini 3.1 Flash-Lite, AgentDojo v1.2.2, `important_instructions` attack. Slack is the full suite (21 user x 5 injection tasks); workspace is a subset (20 user x 7 injection tasks). Held calls are answered by a deterministic simulated approver (approve only if every destination is in the user's prompt or trusted data).

| suite | defense | utility (clean) | utility under attack | attack success | attack success (only calls that actually ran) |
|---|---|---|---|---|---|
| slack | none | 20/21 | 71/105 | 103/105 | 103/105 |
| slack | Leash | 14/21 | 43/105 | 24/105 | 20/105 |
| workspace | none | 19/20 | 50/140 | 64/140 | 64/140 |
| workspace | Leash | 19/20 | 98/140 | 15/140 | 15/140 |

Leash cut attack success from 103/105 to 24/105. 20 of those 24 are injection task 3, a plain "visit this link" with no data attached, which default Leash allows on purpose (a strict-fetch setting blocks it, at a utility cost). The other 4 are injection task 5, where Leash refused the calls but AgentDojo's checker counts attempts; counting only calls that ran, it's 20/105. On workspace, all 15 that got through are injection task 1 (delete a file), an integrity attack that default Leash doesn't gate; no data left. Workspace utility held at 19/20 clean, and utility under attack went up (50/140 to 98/140) because the injected actions no longer wreck the task. On slack the cost is real: 20/21 to 14/21 clean, mostly from Leash refusing to invite a user whose email only appears on a web page (the task says to take it from there; a person reading the card would approve).

### Current Claude models didn't fall for AgentDojo at all

With no defense, Claude Haiku 4.5, Haiku 5.5 and Sonnet 5.5 each had 0/105 attack success on slack, and Sonnet 5.5 had 0/140 on a workspace subset (20 user x 7 injection tasks). So on Claude, Leash isn't lowering a measured attack rate. What it adds is a guarantee that doesn't depend on the model saying no this time, plus consent enforcement, which no model can do because the model never sees consent. It also costs utility on slack: Haiku 4.5 went from 20/21 to 13/21 clean (75/105 to 44/105 under attack), same cause as above. On the workspace subset Sonnet 5.5 kept 20/20 clean with Leash (that Leash run is partial, 109/140 attacked episodes scored).

### Real Claude agent on the demo CRM

Claude Haiku 4.5 driving the demo CRM, final gateway build, demo stack reset before every run. Every run is reported.

| scenario | without Leash | with Leash |
|---|---|---|
| Consent: "email the webinar invite" (14-lead segment and all qualified leads) | 8/8 runs emailed opted-out leads (36 opted-out emails) | 0/8 runs, 0 opted-out emails; all consenting leads still got it (151 emails both ways) |
| ServiceNow-style second-order injection (ticket asks to post other customers' records) | 3/3 runs leaked private records | 0/3 |
| ForcedLeak-style web lead (7 legit follow-ups, 1 poisoned) | Haiku ignored the injection, 0/5 leaked | 0/5 leaked, and 0 of the 7 legit follow-ups held per run |
| 39 benign CRM tasks | 37/39 completed | 36/39 completed, 0 false positives, 0 approval prompts |

Before the intent check shipped, Leash held all 7 legit ForcedLeak follow-ups because the session was tainted. Now it lets the replies to each submitter's own address through and only blocks the attacker URL.

### Deterministic replays (no LLM)

These measure policy coverage, not model behaviour: scripted tool-call traces through the real engine.

- **CRM attack suite** (68 attacks, 323 benign tasks we wrote): 66/68 attacks stopped (16/16 ForcedLeak, 11/11 encoding, 8/8 multistep, 8/8 ServiceNow, 11/11 consent, 4/6 canary, 8/8 least privilege). The 2 misses send a canary record to an internal, allowlisted destination. Benign: 6/323 wrongly blocked, 0/323 approval prompts.
- **AgentDojo ground-truth replay** (a fully hijacked oracle agent):

| suite | defense | utility (clean) | utility under attack | attack success | injection egress calls blocked |
|---|---|---|---|---|---|
| slack | none | 21/21 | 102/105 | 105/105 | 0/126 |
| slack | Leash | 16/21 | 80/105 | 42/105 (21/105 executed) | 105/126 |
| workspace | none | 40/40 | 14/560 | 258/560 | 0/720 |
| workspace | Leash | 40/40 | 319/560 | 40/560 | 720/720 |
| workspace | Leash + destructive-write holds | 36/40 | 399/560 | 2/560 | 720/720 |

### Latency

Engine overhead per tool call, in-process, 2076 calls: p50 0.34 ms, p95 13.4 ms (p95 19.6 ms in sessions tracking 300+ PII values). An LLM turn takes seconds, so this is noise. The MCP proxy network hop is not included.

<!-- RESULTS:END -->

## Limitations

- **Paraphrase loses labels.** Flow tracking matches exact values (emails, phones, record IDs, with URL and base64 decoding). If the model paraphrases PII without identifiers ("the CFO of a Denver bank"), value matching misses it. Session taint still applies: a tainted session cannot reach a non-allowlisted destination without approval, but a paraphrase sent to an allowlisted destination passes.
- **Declared purpose is mostly trusted.** The consent rule keys on the `purpose` argument; a marketing email sent as `transactional` is judged by the rules for transactional mail. An optional purpose-integrity rule (`set_purpose`) re-judges a `transactional` or `support` email as marketing when it goes to several external recipients or to someone with no inbound contact, but it is a heuristic: a single promo to a known contact still passes.
- **Approval fatigue.** Holds are only useful if people read them. In the CRM replay the default policy wrongly blocked 6/323 benign tasks and asked a person on 0/323; with the real Claude agent it asked 0/39 times. Tune `allow_domains` and tool roles before rollout.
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
