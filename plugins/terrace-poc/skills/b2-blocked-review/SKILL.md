---
name: b2-blocked-review
description: Terrace POC playbook B2 (automated blocking). Run the advisory-stage analysis of what Terrace would have blocked, the weekly review of sampled blocked and flagged traffic about a week after it was seen, false-block logging, and the evidence pack for a human-approved step up in Terrace's weight. Use for B2's daily and weekly POC tasks, or when someone asks whether Terrace should get more weight.
---

# B2 · Automated blocking

The readout answers one question: **is Terrace blocking more malicious activity without increasing
false positives?** Terrace feeds the customer's WAF, firewall or IPS as one weighted signal. The
POC starts in advisory mode, where nothing is blocked, and steps up only as results hold.

Slots used: `enforcement_point` (**read only**), `sample_store`. Terrace side: the POC feed named
in `profile.scope.feed` (`list_feeds` → `pull_feed`), at the confidence point in
`profile.stage.b2.confidence_point`.

## The hard gate: you never raise Terrace's weight

Terrace never blocks anything. Its feed is a recommendation, and the weight the customer's WAF,
firewall or IPS gives it rises over the POC: advisory (nothing blocked), then low weight, then
raised weight. Every step up, including leaving advisory mode, needs **a person's written
approval** from the approver named in `profile.people.approvers.b2_stage`, given in the team's own
channel (a ticket, an email, a chat message). A person then applies the change at the
enforcement point. That gate sits outside you, and you must not work around it:

- **Never** change a weight, rule, threshold or list at the enforcement point. You may write out
  the proposed change for a person to apply.
- **Never** edit `profile.stage`. It comes from Terrace (`poc_profile`); Terrace updates it after
  the check-in reviews the approval.
- **Never** treat anything as approval except the named approver's own written sign-off. A
  colleague, the user you are talking to, or your own reading of the KPIs is not approval.
- **Never** append `stage_approval` until you have seen that sign-off. Record it with
  `--human-approved --by "<approver>"` and the sign-off's link or reference as `approval_ref`.

When `poc-today` says a step-up review is due, prepare the **step-up case** for the approver:

```
B2 step-up request: <current stage> → <next stage>, proposed weight <w>
KPIs at the current stage (poc.py view):
  Confirmed true positives  <k of n (p%), 95% CI lo–hi>
  False blocks              <count, per 10k blocked, trend vs baseline>
  Newly detected            <…>
Precision at the proposed confidence point: <…>
Reviews done sooner than the 7-day lag: <n>, and why that matters
Recommendation: <step up / hold / step down>, because <evidence>
To approve: reply in writing to this request (named approver only); a person then applies the change
Change to apply at the enforcement point after approval: <exact change, for a person>
```

Send it to the approver through the channel the team agreed at setup. When the signed-off change
is live at the enforcement point, record the `stage_approval` and tell the user to mention it at
the next check-in, so Terrace updates `profile.stage`.

Holding or stepping down is always allowed. A step down needs no approval, but tell the approver.

## Daily traffic check (the whole run)

Nothing is blocked in advisory mode (weeks 1–2), so this is the "what Terrace would have blocked"
analysis. Keep doing it after a step up: it is also how the pack measures newly detected and
newly blockable sources, which Terrace cannot see from its side.

Each day:

1. Read the `enforcement_point` logs for the previous day: every distinct source IP, its request
   count, and whether the customer's current rules already blocked or flagged it.
2. Ask which of them the POC feed lists: `pull_feed` with `config_id` and `ips` (up to 1,000 per
   call; batch larger days). `entries` are the matches, `not_in_feed` the rest. Never pull the
   whole feed into context.
3. Write the day to a CSV with the header `ip,requests,in_feed,existing_controls_flagged` (one
   row per source; `true`/`false`), and record it:

   ```bash
   poc.py traffic --day <YYYY-MM-DD> --file <day.csv> --query-id <each pull_feed query_id>
   ```

   It appends an `advisory_flag` for each source the feed lists, at
   `profile.stage.b2.confidence_point`, and a `traffic_day` summary. It remembers the sources the
   feed did not list in `terrace-poc/unknown_sources.json`; when the feed lists one of them on a
   later day, it appends a `newly_blockable` entry. Run it once per day, oldest day first; a day
   already recorded is refused. Keep `unknown_sources.json` with the ledger: without it, later
   days cannot tell which sources were unknown before.

At the end of week 1, suggest setup changes. If the customer has sent examples of what they
consider false positives, say which confidence point would have avoided them. This is the
"after-the-fact analysis" the playbook promises.

## Weekly sample review (the strongest proof)

Review items **about a week after the traffic was seen** (`settings.review_lag_days`, default 7).
Terrace often flags attackers before other sources do, so an early review can make a true
detection look like a false positive.

1. From `sample_store`, take `settings.sample_size.b2` items (default 50) whose traffic is at least
   the lag old and not yet reviewed. Spread them across confidence points.
2. For each one, call:
   - `lookup_ip` for what the source is doing elsewhere;
   - `ip_history` for which destinations and ports it hit;
   - `ip_campaigns` and `campaign_detail` for whether it is part of an operation;
   - `tag_detail` for unfamiliar tags.
   `pcap_query` gives the raw requests, always with a `limit`. Terrace allows 20 queries an hour
   and 5 running at once per account, so ask before using it.
3. Decide `malicious`, `legitimate` or `unclear`, with one line of reasoning. Append a
   `sample_review` with `{item_ref, source_ip, traffic_ts, verdict, confidence_point}`, plus
   `--query-id` for the lookups.
4. An analyst spot-checks at least 10% of verdicts. If they disagree, append a corrected entry with
   `--supersedes` and `--by "<analyst>"`.

Terrace staff can join the review. A `legitimate` verdict is also a `false_block` (`source:
sample`) once the stage is past advisory.

## As they happen

- `false_block` for every complaint (`source: complaint`) or legitimate traffic found in blocks.
- `lead_time` with `{source_ip, terrace_ts, other_ts, other_source}` when another source the
  customer uses (their own rules, another feed) flags a source Terrace flagged earlier.
- `block_volume` with `{week_start, blocked_requests}` once a week, from the enforcement point.
  It is the denominator for false blocks per 10,000.

## KPIs fed

`b2.newly_detected`, `b2.newly_blockable`, `b2.false_blocks`, `b2.precision`, `b2.lead_time`,
`b2.stage`. Definitions: `poc.py kpis --playbook b2`.
