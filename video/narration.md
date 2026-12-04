# Leash demo video: voiceover script

One `##` section per video segment. Each non-empty line under a section is spoken as one clip, in order.
Lines starting with a tag are conditional, decided by tts.py at render time:

- `[ketch]` spoken only when the gateway reads consent from real Ketch (`/leash/api/policy` says provider ketch)
- `[mock]` spoken only when it reads the Ketch-compatible mock
- `[shadow]` spoken only when the dashboard has a "Shadow policy" panel

Rules (POSITIONING.md): no em dashes, plain words, attack numbers only next to CaMeL, FIDES and Invariant.
Numbers in `results` were checked against evals/results/RESULTS.md (sections 3, 5, 6) and the raw JSON
on Dec 4; record.py reads the same files at render time and warns if they no longer match.

## hook
In September 2025, hidden instructions in a Salesforce web-to-lead form made its AI agent send lead emails to a domain bought for five dollars.

## intro
This is Leash. Injected text can't move your customer data, and no record moves against its own consent.

## consent_off
A well-behaved agent emails a webinar invite to 14 leads.
Three opted out, but it can't see consent, so they get it anyway.

## consent_on
[ketch] With Leash, consent comes live from Ketch. 14 leads, 3 opted out. Approve the other 11?
[mock] With Leash, consent comes live from a Ketch-compatible API. 14 leads, 3 opted out. Approve the other 11?
It also drops fields the send doesn't need. One click.

## revoke
[ketch] Now a lead revokes consent in Ketch. The very next send to them is denied.
[mock] Now a lead revokes consent in the consent platform. The very next send to them is denied.

## attack_off
Back to ForcedLeak. With Leash off, a scripted, compromised agent follows the hidden instructions, and lead emails reach the attacker.

## attack_on
Leash on, same attack. Blocked. The destination wasn't in the user's request. It came from an untrusted web form.

## canary
Canary leads are fakes no real work touches. One shows up in an export, so Leash blocks it and alerts security.

## audit
Every decision lands in a signed, hash-chained log. Verified.
[shadow] Candidate policies run in shadow, and get promoted only when the gates pass.

## results
Real runs. AgentDojo Slack with Gemini Flash-Lite: attacks landed 103 of 105 times with no defense, 24 with Leash. Utility fell from 20 of 21 tasks to 14.
A real Claude agent: 36 opted-out emails without Leash, zero with. A ServiceNow-style leak: 3 of 3 runs, down to zero.

## checks
Every tool call gets four checks: provenance, intent, necessity, and consent, on advice from an IsolateGPT author.

## close
Leash is open source. One line wraps any MCP server.
Ketch is the source of truth for permissions. Leash is the open enforcement point at every agent tool call.
