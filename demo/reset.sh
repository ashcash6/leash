#!/usr/bin/env bash
# Reset demo state between runs: re-seed the CRM, clear the attacker panel, agent events and consent changes.
HUB="${LEASH_HUB:-http://localhost:8700}"
CRM="${LEASH_CRM:-http://localhost:8701}"
curl -s -X POST "$CRM/reset" >/dev/null && echo "CRM re-seeded"
curl -s -X POST "$HUB/api/reset" >/dev/null && echo "hub reset (attacker panel, agent events, consent)"
