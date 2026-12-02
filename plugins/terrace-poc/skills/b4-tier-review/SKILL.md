---
name: b4-tier-review
description: Terrace POC playbooks B4A (compromised endpoint detection) and B4B (IP reputation defense). Record Terrace's alerts on the customer's own IP ranges, review a per-tier sample against Terrace evidence and the customer's other tools, and log timeliness against other detections (B4A) or lead time over public feeds and listings avoided (B4B). Use for B4A/B4B daily and weekly POC tasks.
---

# B4A / B4B · Traffic leaving the customer's network

Terrace matches what its sensors see against the customer's IP ranges (`profile.scope.ip_ranges`,
`profile.scope.asns`) and alerts per IP, with a severity tier and the campaign behind it.

**Severity and frequency are separate.** The tier says how bad the worst single sighting was:
`high` (completed connection, plus exploitation, taking orders from an attacker or causing damage),
`medium` (completed connection, plus other malicious or suspicious behaviour) or `low` (anything
else). How often Terrace saw the IP never changes its tier; it is reported next to it as sightings,
distinct days and distinct sensors. An IP keeps the highest tier it reaches during the POC.

- **B4A asks:** which severity tier gives the team the accuracy it needs, and how much earlier does
  it see compromised devices?
- **B4B asks:** does Terrace warn the team before their network lands on other blocklists?

Slots used: `alert_destination`, `comparison_detections`. Run the tasks marked for the playbook in
the profile. Most are shared.

## Record every flag

Terrace alerts only on ranges its staff have verified as the customer's. Before the run it checks
recent history on them; those alerts arrive first and carry `from_history: true`. After that:

1. Read new Terrace network alerts with `list_alerts` and `resource_type: "network"` (newest first;
   page with `limit`); the fields below are in each alert's `network` object. Use `list_alerts`
   even when `alert_destination` is the Terrace webhook: the webhook sends only what passes the
   team's filters, and the ledger needs every tier to measure each one. Without `mcp:feeds`, read
   `alert_destination` instead (each delivery is `{"alerts": [...]}`, one `{event, alert_id,
   alert}` per alert) and say in a `note` that tiers outside the team's filters are not recorded.
2. Append one `flag` per alert, and a new one when an alert is `escalated` to a higher tier:
   `{ip, tier, alert_ts, from_history, sightings, days, sensors, tier_sighting, network, asn,
   campaign_id}`. Copy `ip`, `tier`, `from_history`, `sightings`, `days`, `sensors`, `network` and
   `asn` from the alert; `alert_ts` is its `first_seen`; `campaign_id` is the first of its
   `campaign_ids`, if any; `tier_sighting` is one line from its `tier_sighting` (time, `tag` and
   whether the connection was verified). Pass the `list_alerts` `query_id` with `--query-id`.

The frequency counts cover the trailing `window_days` (30). They are a snapshot when you copy them;
the alert's own counts move on as Terrace keeps seeing the IP.

## Filters: severity and frequency together

The team chooses which alerts it receives by tier and frequency together, for example "High, any
frequency" or "Medium on 3 or more days". Those filters live on the Terrace webhook
(`network_filters` on its push config): an alert is sent when it passes any one, including when
its counts grow into one later. The customer sets them through the Terrace API, or Terrace staff
do it at setup; you never change them. Copy the same filters into `settings.b4_filters` whenever
they change, so the KPIs report each one:

```json
"b4_filters": [{"name": "High, any frequency", "tiers": ["high"]},
               {"name": "Medium on 3 or more days", "tiers": ["medium"], "min_days": 3}]
```

`tiers` lists the tiers included; `min_sightings`, `min_days` and `min_sensors` are optional
minimums. `poc.py validate` checks them. To list the IPs a filter selects, run `poc.py flags
--filter "<name>"`, or ad hoc with `--tier` (repeatable) and `--min-days` and so on. The
`b4.flagged` and `b4.tier_precision` KPIs report each filter alongside each tier, so the readout
can answer which filter gives the team the accuracy it needs. To see what a filter selects in
Terrace right now, call `list_alerts` with `resource_type: "network"`, `tiers` and the minimums.

## Weekly per-tier review

Take `settings.sample_size.b4_per_tier` flags (default 20) from each tier, spread across the week
and across frequency: include IPs seen once as well as IPs seen on several days, so each filter's
accuracy has cases behind it.
For each one:

1. **Terrace evidence:**
   - `lookup_ip` for behaviour, tags and first and last seen;
   - `ip_activity` to tell a one-off from sustained traffic;
   - `ip_campaigns` and `campaign_detail` for the operation and malware family.
2. **The customer's own view**, from `comparison_detections` (EDR, SIEM, asset inventory, hosting
   customer records): is the device or instance really doing this?
3. **Verdict:** `confirmed`, `false_positive` or `unclear`, with one line of reasoning. Append a
   `tier_verdict` with `{ip, tier, verdict}` and `--by "<reviewer>"` when a person decided. Terrace
   supplies ground truth on request. Note it in the reasoning when used.

When the customer's tools show an in-scope IP compromised or listed that Terrace never flagged,
append a `miss` with `{ip, found_by}`. The miss rate counts only misses the customer can see. Say
so whenever you quote it.

## B4A only

- **Timeliness:** for each confirmed device, search `comparison_detections` for the first alert
  from any other tool. Append `timeliness` with `{ip, terrace_ts, other_ts, other_tool}`. Use
  `other_ts: null` when no other tool alerted.
- **Scope:** after a confirmed device, the customer scans for the same malware family. Append
  `scope` with `{alert_ip, additional_devices}`.

## B4B only

- **Listings:** each week, check every flagged IP against the public feeds and aggregators the
  customer watches (listed in the `comparison_detections` slot). Append `listing` with `{ip,
  terrace_ts, listed_ts, feed}`. Use `listed_ts: null` while it is not listed. When it later
  appears, append a new entry with `--supersedes`.
- **Fixes:** when the team acts (contacts the hosting customer, takes down the instance), append
  `fix` with `{ip, fixed_ts, action}`.

Never contact a third party or take anything down yourself. Draft the message or the ticket for
the team.

## KPIs fed

Both: `b4.flagged`, `b4.campaigns`, `b4.tier_precision`, `b4.miss_rate`. B4A: `b4a.timeliness`,
`b4a.scope`. B4B: `b4b.lead_public`, `b4b.listings_avoided`, `b4b.time_to_action`. Definitions:
`poc.py kpis --playbook b4a` (or `b4b`).
