---
name: b1-triage-evidence
description: Terrace POC playbook B1 (AI SOC evidence). Pull first-hand Terrace attacker evidence (behaviour, intent, campaign) into alert triage, write the evidence summary an analyst sees with the proposal, and log what the KPIs need (with/without-Terrace arms, decisions, ratings, block outcomes). Use when triaging an in-scope alert during a B1 POC, or for B1's daily and weekly POC tasks.
---

# B1 · AI SOC evidence

The readout answers one question: **does Terrace data unlock the performance goals of the
customer's agentic SOC investment?** You triage in-scope alerts with Terrace evidence, and you log
enough to compare against alerts handled without it.

Slots used: `alert_source`, `decision_log`, `enforcement_point` (read). Field names come from each
slot's `field_map` in the profile.

## Which arm an alert is in

`settings.control_share` (for example `0.2`) is the share of in-scope alerts handled **without**
Terrace for comparison. The assignment is deterministic, so a re-run puts the same alert in the
same arm: take the first 8 hex digits of `sha256(alert_id)` as an integer; if `int % 100` is below
`control_share × 100`, the alert is in the `control` arm.

If `control_share` is 0, the profile carries `settings.b1_baseline_acceptance_pct` (last 30 days)
instead, and every alert is in the `terrace` arm.

In the control arm, triage exactly as the customer did before the POC. Do not call Terrace tools
for that alert.

## Triage an alert (terrace arm)

1. **Source IPs.** Read them from the alert using the `alert_source` field map.
2. **`batch_lookup_ips`** on all of them, even a single one. `seen=false` is an answer: Terrace has
   never observed this source. Say that plainly. It is not evidence of innocence.
3. For each source that was seen, call:
   - `lookup_ip` for classification, tags, first and last seen, CVEs and targeted ports;
   - `ip_campaigns` to tell a lone scanner from part of an operation;
   - `campaign_detail` on any campaign returned, for its morphology, confidence, TTPs and
     timeline;
   - `tag_detail` for any tag whose meaning you do not already know (the ID alone carries no
     severity);
   - `related_ips` with `by: "tags"` when the proposal might be "block the infrastructure", not
     just this IP.
4. **Write the evidence summary** in this order:

   ```
   Terrace: <one-line verdict, e.g. "Known VPN credential-stuffing source, part of campaign C-…">
   Seen by Terrace: first <date>, last <date>, <n> events; classification <…>
   Behaviour: <tags in plain words>; CVEs: <…>
   Campaign: <name/id, size, active since, what it targets>
   What this means for this alert: <one or two sentences>
   Proposed action: <block / escalate / close>, because <evidence>
   Terrace query IDs: <ids>
   Was this Terrace evidence useful?  [useful] [not useful]
   ```

5. **Record the evidence.** Append it as `evidence` with `{alert_id, alert_type, source_ip, seen}`,
   one entry per alert using the primary source, with every `query_id` passed via `--query-id`.

Never apply a block yourself. Proposals go through the customer's approval flow.

## Ratings

The usefulness rating is one click for the analyst. When an analyst answers:

1. Call the Terrace `feedback` tool with the evidence's `query_ids`, `rating` `useful` or
   `not_useful` (or `wrong` if the analyst says the evidence was incorrect, not just unhelpful),
   the alert id as `case_ref`, and the analyst's words, if any, as `comment`. Terrace counts it
   for the usefulness KPI.
2. Append a `rating` with `{useful, alert_id}`, the same `--query-id`s and `--by "<analyst>"`.

Do not rate your own evidence. If the analyst says more than a rating (a missing fact, a wrong
ASN), send that too: it is the feedback Terrace tunes on.

## Daily: decisions and blocks

- From `decision_log`, take every in-scope alert decided since the last run and append a
  `decision` for each one: `{alert_id, alert_type, arm, outcome, alert_ts, decided_ts, action}`.
  `outcome` is `accepted` if the analyst approved the proposal as made, `modified` if they changed
  it, and `rejected` if they overrode it.
- For each approved block now live at the `enforcement_point`, append a `block` with
  `{alert_id, source_ip, alert_ts, blocked_ts}`.

## Block outcomes (after `settings.block_effect_window_days`, default 7)

For each block older than the window, check the alert source for further activity from that source
against the customer's environment. Append `block_outcome` with `{source_ip, stopped,
window_days}`. Any complaint, or analysis showing a block was wrong, is a `false_positive` with
`{source_ip, reason}`, logged as it arrives.

## KPIs fed

`b1.useful_rate`, `b1.evidence_coverage`, `b1.acceptance_delta`, `b1.block_effect`,
`b1.false_positives`. Definitions: `poc.py kpis --playbook b1`.
