# Positioning (from Ash's outside research, Dec 4) - follow in ALL copy

One-liner: "Injected text can't move your customer data, and no record moves against its own consent. Ketch is the source of truth for permissions. Leash is the open enforcement point at every agent tool call."
Short tagline: "Every customer record carries its provenance and its consent. Leash enforces both at every tool call."

Core idea: ONE label on every record = provenance (where it came from, trusted CRM vs untrusted web form/ticket) x consent/purpose (pulled live from Ketch). Enforced by deterministic code at an open, vendor-neutral MCP gateway. Plus the human approval step ("3 opted out, send to the other 11?"), canary leads, tamper-evident audit log, and real attack numbers.

ForcedLeak framing: consent would NOT have stopped ForcedLeak. What blocks it is provenance plus destination control: text from an untrusted source (a web-form field) tried to set a new destination for trusted CRM data. The audit reason must say that.

Claims allowed: "No one joins consent and provenance per record at an open MCP gateway." It is a narrow combination, not a new category.
NEVER say: "nobody does this", "first open-source MCP security gateway" (Lasso, Invariant, Docker came first), "works with Agentforce" (say "any agent that reaches the CRM over MCP"). Never show attack numbers without citing CaMeL, FIDES and Invariant.

Related work to cite: Invariant Gateway / Guardrails (Snyk; OSS MCP proxy with code rules, closest), Google DeepMind CaMeL (deterministic provenance, AgentDojo; ~7 pt utility cost; needs agent rewrite, Leash does not), Microsoft FIDES (information-flow control in Agent Framework), Usercentrics MCP Manager (consent MCP gateway), Microsoft Dynamics consent MCP server (preview), Ketch AI Sentry, OneTrust CORIE. Agent-level guardrails: Zenity, Straiker, HiddenLayer. AgentDojo tool_filter baseline reaches ~7.5% ASR in the paper.

Incidents: ForcedLeak (Noma Security, Sept 2025, Salesforce Agentforce, CVSS 9.4; attacker domain was an expired Salesforce-allowlisted domain bought for ~$5, Salesforce re-secured it and patched Sept 8 2025 with Trusted URL allowlists). ServiceNow Now Assist second-order injection (AppOmni, Nov 2025): worked with prompt injection protection enabled; ServiceNow said it works as intended and only updated documentation.

Known limitation to state honestly: labels can be lost when the model paraphrases data. Leash matches on exact values (emails, phones, record IDs, incl. URL/base64 decoding) and taints the whole session once it reads untrusted text, so paraphrased PII without identifiers can slip past value matching (but still cannot reach a non-allowlisted destination from a tainted session without approval).

Ketch: real Ketch consent works (Ash's free org "leash", public web API, no key). Base https://global.ketchcdn.com/web/v3, org=leash, property=website_smart_tag, env=production, jurisdiction=default, identity type email. Purposes: analytics, targeted_advertising, essential_services (legalBasisCode "disclosure"). Map CRM marketing email -> targeted_advertising, support -> essential_services.
 GET: POST {base}/consent/leash/get {"organizationCode":"leash","propertyCode":"website_smart_tag","environmentCode":"production","jurisdictionCode":"default","identities":{"email":E},"purposes":{"analytics":{"legalBasisCode":"disclosure"},"targeted_advertising":{"legalBasisCode":"disclosure"},"essential_services":{"legalBasisCode":"disclosure"}}} -> {"purposes":{"analytics":"true","targeted_advertising":"false",...}} (STRING values; unknown identity -> {} ).
 SET: POST {base}/consent/leash/update same fields plus "collectedAt": unix secs, purposes {"targeted_advertising":{"allowed":"false","legalBasisCode":"disclosure"},...}. Reflects in ~1-3 s.
 Seeded test identity: leash-test-1@example.com (targeted_advertising=false).
Style: no em dashes anywhere. Plain, direct copy.
