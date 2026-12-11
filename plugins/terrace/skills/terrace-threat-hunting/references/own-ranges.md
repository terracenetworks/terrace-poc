# Attack traffic leaving your own network

For "is something of ours compromised?" and "is our address space earning a bad reputation?".
Terrace matches what its sensors see against an account's verified IP ranges and ASNs, and
alerts per address. Two kinds of organisation use this: one looking for compromised devices of
its own, and one (a hosting or network provider) protecting the reputation of space its customers
use.

Needs `mcp:feeds`, and ranges that Terrace staff have verified as yours. If `list_alerts` with
`resource_type: "network"` returns nothing and you expected alerts, ask the user whether ranges
were registered with Terrace.

Data used: where Terrace alerts land, and the other detections and public lists you compare
against.

## Severity and frequency are separate

Each alert carries a tier and a frequency, and they answer different questions.

- **Tier** says how bad the worst single sighting was: `high` (completed connection, plus
  exploitation, taking orders from an attacker or causing damage), `medium` (completed
  connection, plus other malicious or suspicious behaviour) or `low` (anything else).
- **Frequency** is reported beside it as sightings, distinct days and distinct sensors over the
  trailing 30 days. It never changes the tier.

A team chooses what it receives by both together, for example "High, any frequency" or "Medium
on 3 or more days". Those filters live on the Terrace webhook; you never change them. To see
what a filter would select now, call `list_alerts` with `resource_type: "network"`, `tiers` and
`min_sightings`, `min_days` or `min_sensors`.

## Read the alerts

`list_alerts` with `resource_type: "network"` (newest first; page with `limit`). Each alert's
`network` object holds the tier, the sighting that set it, the frequency counts and any campaign
ids. Read from `list_alerts` even when a webhook delivers alerts: the webhook sends only what
passes the filters, and judging a filter needs the alerts it holds back too.

## Review a flagged address

1. **Terrace evidence:**
   - `lookup_ip` for behaviour, tags and first and last seen;
   - `ip_activity` to tell a one-off from sustained traffic;
   - `ip_campaigns` and `campaign_detail` for the operation and malware family.

   For a `high` alert, or any you cannot settle, follow the loop in the skill: the other members
   of the operation are what to search your own detections for, and the malware family is how
   one alert finds more devices.
2. **Your own view**, from endpoint telemetry, other detections, the asset inventory or hosting
   customer records: is the device or instance really doing this?
3. **Verdict:** `confirmed`, `false_positive` or `unclear`, with one line of reasoning.

Review a sample from every tier and across frequencies, not only the loudest: an address seen
once at `medium` tells you as much about a filter's accuracy as one seen daily.

## What to measure

- **Timeliness.** For each confirmed device, when did any other tool first alert? "No other tool
  alerted" is the strongest result and should be stated as that, not as a missing value.
- **Scope.** After a confirmed device, how many more turned up when the team looked for the same
  malware family?
- **Listings.** For a provider: each week, check flagged addresses against the public blocklists
  you watch. An address Terrace flagged that is fixed before it is listed is a listing avoided;
  the gap between Terrace's alert and a listing is your lead.
- **Misses.** A compromised or listed address of yours that Terrace never flagged. Send it to
  Terrace with the `feedback` tool. You only see the misses your own tools catch; say so when you
  quote a miss rate.

**Never contact a third party or take anything down yourself.** Draft the message or the ticket
for the team.

## In a Terrace POC

Playbooks B4A and B4B measure this. `b4-tier-review` says what to record for each.
