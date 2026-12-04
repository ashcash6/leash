# Related work and positioning

Leash is a narrow combination of existing ideas, not a new category. Our claim: **no one joins consent and provenance per record at an open MCP gateway.**

## MCP gateways and tool-call guardrails

- **Invariant Gateway / Guardrails** (Invariant Labs, now Snyk). Open-source MCP and LLM proxy with rules written in code. The closest system to Leash. Leash differs in carrying a per-record label (provenance x consent) and pulling consent live from a consent platform.
- **Lasso, Docker MCP Gateway.** Open MCP gateways that shipped before Leash.

## Deterministic provenance and information-flow control

- **CaMeL** (Google DeepMind). Separates a privileged planner from a quarantined parser and tracks capabilities on values; evaluated on AgentDojo with about a 7 point utility cost. It requires rewriting the agent. Leash enforces at the tool boundary, so the agent is unchanged, at the price of coarser tracking (exact values and session taint instead of per-value capabilities).
- **FIDES** (Microsoft). Information-flow control with confidentiality and integrity labels inside an agent framework.
- **AgentDojo** (benchmark). Its `tool_filter` baseline reaches about 7.5% ASR in the paper. We report our AgentDojo numbers beside CaMeL, FIDES and Invariant, not as a head-to-head comparison.

## Consent at the agent layer

- **Usercentrics MCP Manager.** Consent-aware MCP gateway.
- **Microsoft Dynamics consent MCP server** (preview). Exposes Dynamics consent to agents as tools.
- **Ketch AI Sentry.** Ketch's AI governance product. Leash treats Ketch as the source of truth for permissions and reads consent from its public web API.
- **OneTrust CORIE.** OneTrust's AI governance offering.

## Agent-level security platforms

- **Zenity, Straiker, HiddenLayer.** Detection, posture and runtime guardrails for agents, mostly model- or classifier-based. Leash is deterministic and open; they can sit alongside it.

## Incidents that shaped the design

- **ForcedLeak** (Noma Security, Sept 2025, Salesforce Agentforce, CVSS 9.4). A web-to-lead field carried instructions that sent CRM data to an expired, allowlisted domain bought for about $5. Salesforce re-secured it and patched on Sept 8, 2025 with Trusted URL allowlists. Consent would not have stopped it; provenance plus destination control does.
- **ServiceNow Now Assist second-order injection** (AppOmni, Nov 2025). Worked with prompt injection protection enabled. ServiceNow said it works as intended and only updated documentation. Leash's answer: untrusted ticket text taints the session, and the agent reads only what its triggering user can read.

## What we do not claim

- Not the first MCP security gateway.
- Not a replacement for consent platforms: Ketch stays the source of truth.
- Works with any agent that reaches the CRM over MCP; no specific vendor integration is claimed.
