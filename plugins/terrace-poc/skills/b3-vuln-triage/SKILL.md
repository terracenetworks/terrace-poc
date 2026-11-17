---
name: b3-vuln-triage
description: Terrace POC playbook B3 (software vendor early warning). Pull the attacks Terrace's sensors record against the customer's own products, compare payloads with their source code to find what is being targeted, route new behaviours into their vulnerability process, and log actions and lead over public reports. Use for B3's daily and weekly POC tasks, or when asked what attackers are doing to the customer's product.
---

# B3 · Software vendor early warning

The readout answers one question: **how many attackers, campaigns and new behaviours did the
customer's team see that it couldn't see before?** Terrace emulates the customer's products on its
sensors and records the attackers who target them.

Slots used: `vuln_workflow`, `source_code` (optional). In-scope products and versions:
`profile.scope.products`. Terrace boosts their priority and delivers the archive of past attacks
in week 1.

## Find the attacks against an in-scope product

1. `list_tags` with `q` set to the product name, then `tag_detail` on each match. The tags for an
   emulated product say which behaviour and which CVE they describe. `profile.scope.products[].tags`
   lists the tags Terrace has already mapped. Start there.
2. `explore_sources` with `tag` and `window: "30d"` gives the counts and the 25 most recent
   sources per page. A page is about 40 KB, so take counts from `total_count` and the facets and
   read one page, not several. Use `lookup_ip` and `ip_campaigns` on a sample to see who they are. Use
   `tag_ips` only when the full list is needed, and write it to a file: pages are 100 sources by
   default, up to 1,000 with `limit`; `sort: "last_seen"` puts the most recently active first.
3. For payloads, use `pcap_query` with a filter such as `"tag:<tag>"`, a window of at most 30 days
   and **always a `limit`** (20 is plenty). With no limit it returns up to 100,000 events of
   about 3 KB each. Terrace allows 20 queries an hour and 5 running at once per account, so batch
   the questions and confirm before running more than the profile's `settings.pcap_budget`. Leave the Terrace sensor
   addresses (`flow.LocalIP`) out of anything you route to the customer's tickets.

Append an `attack_observation` (`{source_ip, product, version, asn, campaign_id}`) for the sources
you examine. The totals come from Terrace's own counts (`terrace_kpi` for `b3.attackers` and
`b3.campaigns`) whenever Terrace reports them.

## Triage against the source

When `source_code` is bound:

1. From the payloads, identify the targeted endpoint, parameter or function, and find it in the
   customer's code for the in-scope version.
2. Decide whether the behaviour is **already known**: in their reports, their tracker, or a public
   CVE they track. Ask the vulnerability owner when you are not sure.
3. For a behaviour that is new to them, create an item in `vuln_workflow` with the payload
   excerpt, the code location, the campaigns and sources using it, first seen, and the Terrace
   query IDs. Append a `behaviour_routed` with `{behaviour_id, description, product,
   previously_known, first_seen_ts, routed_to}`. Take `first_seen_ts` from the earliest
   `lookup_ip` first seen among the behaviour's sources, never from a `pull_feed` entry: the feed
   floors `first_seen` at its window start, which would shrink B3's lead.

Without `source_code`, route the behaviour with the payload and the endpoint, and let the engineer
locate it.

Never attempt to reproduce an exploit against a live system. The payloads are evidence for the
customer's engineers, not test cases to run.

## As they happen

- `action` with `{behaviour_id, type: fix|detection|priority, action_ts}` when the team acts on a
  routed behaviour.
- `vuln` with `{behaviour_id, description, fixed}` for a vulnerability found using Terrace data.
  This is a stretch KPI and never required.
- `public_report` with `{behaviour_id, public_ts, ref}` when a public report or CVE first covers a
  routed behaviour. Check weekly. The gap between `first_seen_ts` and `public_ts` is B3's lead.

## KPIs fed

`b3.attackers`, `b3.campaigns`, `b3.new_behaviours`, `b3.actions`, `b3.vulns`, `b3.lead_public`.
Definitions: `poc.py kpis --playbook b3`.
