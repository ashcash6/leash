# Leash demo video: voiceover script

One `##` section per video segment. Each non-empty line under a section is spoken as one clip, in order.
Lines starting with a tag are conditional, decided by tts.py at render time:

- `[ketch]` spoken only when the gateway reads consent from real Ketch (`/leash/api/policy` says provider ketch)
- `[mock]` spoken only when it reads the Ketch-compatible mock
- `[shadow]` spoken only when the dashboard has a "Shadow policy" panel

Rules (POSITIONING.md): no em dashes, plain words, attack numbers only next to CaMeL, FIDES and Invariant.
Numbers below come from evals/results/RESULTS.md sections 1 and 2 (deterministic replays).
If the approval card shows numbers other than 14 / 3 / 11, edit beat3 before the final render.

## hook
In September 2025, researchers hid instructions in a Salesforce web-to-lead form.
The agent followed them and sent lead emails to a domain the attacker bought for about five dollars.
Two months later, a similar attack hit ServiceNow. Their answer was a documentation update.

## intro
This is Leash. Injected text can't move your customer data, and no record moves against its own consent.

## beat1
Here's a demo CRM with Leash switched to monitor only.
A stranger's web form hides instructions, and our scripted, compromised agent follows them.
Lead emails pour into the attacker's server.

## beat2
Same attack, Leash on. Blocked.
The reason is right on the card. An untrusted web-form field tried to set a new destination for trusted CRM data.
Plain code made that call, not another model.

## beat3
Now a real job. Email a webinar invite to 14 leads.
[ketch] Leash pulls each person's consent live from Ketch.
[mock] Leash pulls each person's consent live from a Ketch-compatible consent API.
Three opted out. So instead of a dead end, it asks: send to the other eleven? One click.

## beat4
[ketch] Now a lead revokes marketing consent in Ketch. The CRM never changes.
[mock] Now a lead revokes marketing consent in the consent platform. The CRM never changes.
The very next send to them is denied.

## beat5
Canary leads are fakes that no real work touches. If one shows up in an outgoing call, Leash blocks it and alerts security.

## beat6
Every decision lands in a signed, hash-chained audit log. Verify. OK.
[shadow] A shadow policy tests a new rule on live traffic before you turn it on.
In replays of 68 CRM attacks, Leash stopped 66, with one false positive in 323 normal tasks. On AgentDojo, replayed attack success fell from 46 to 7 percent.
This work builds on CaMeL, FIDES and Invariant.

## close
Leash is open source. Pip install it, and wrap any MCP server with one line.
Ketch is the source of truth for permissions. Leash is the open enforcement point at every agent tool call.
