# Hunting for what would improve your defences

For "what is hitting our stack?", "what is coming at our ranges?", "what is our sector facing?"
and the wider question behind them: **out of everything Terrace sees, what could we use to
defend our systems better?** The method is the one Terrace uses for its own studies: hypotheses
first, a defined population, then measurement, then a report built only on what held up.

Matching Terrace data to the products you run is the start, not the whole hunt. Most of what
Terrace learns is about attackers, and attackers are not organised by your asset list: the same
operation moves between products, a technique that works on one framework is tried on the next,
and a change in where attacks come from weakens a control whatever it protects. So hunt in three
rings, and judge every finding by one question: **which of our defences would this change?**

| ring | what it covers | example of a finding |
|---|---|---|
| 1. Direct | The products, ranges and networks that are yours | "Probing of our VPN gateway product doubled this week" |
| 2. Adjacent | Things like yours, and whoever targets yours: the same vendor or product class, the same protocol, the same flaw class, and everything else the sources hitting your stack do | "The operation probing our gateway also exploits a file-transfer product we run internally" |
| 3. Everything | Terrace-wide shifts in technique, sources, operations and noise, matched to your controls and not to your assets | "Path-traversal attempts now arrive double-encoded; our WAF rule only decodes once" |

A finding in ring 3 that changes no control of yours is not a finding for you. Drop it.

## 1. Write the hypotheses down

Two to four, each paired with the measurement that would confirm or kill it. For example:

- "Our VPN gateway product is being probed more this month than last." Measured by the source
  counts on that product's tags, this week against the four before.
- "The sources hitting our ranges are mostly one operation." Measured by campaign membership
  across the sources in your alerts.
- "Attackers still use a 2019 flaw in something we run." Measured by sources carrying that CVE
  over 30 days.
- "The operations probing our gateway also attack something else we run." Measured by the other
  tags and CVEs on those sources, checked against the asset inventory.
- "Our traversal rule misses how the technique is sent now." Measured by the evasion and
  encoding tags trending this month, tested against the rule.

Never write the conclusion from the hypothesis alone. Expect at least one to die, and keep it in
the report: "we looked for X and did not find it" is useful to the reader.

## 2. Define the population

A population is the set of sources a number is counted over. Pick one per hypothesis and name it
exactly in the result.

| population | how to build it | good for |
|---|---|---|
| Products you run | `list_tags` with `q` set to each product, `match` `name`; then `explore_sources` with `tag` | What attackers do to your stack, whether or not they have reached you |
| A vulnerability | `explore_sources` with `cve` | Who exploits something you run |
| Your own ranges | `list_alerts` with `resource_type` `network` (needs `mcp:feeds`); `search_ips` with `cidr` for the last 24 hours | Addresses of yours that Terrace sees sending attack traffic |
| Sources in your logs | Your edge logs, then `batch_lookup_ips` in batches of 100 | How much of your inbound traffic Terrace knows, and as what |
| A network or actor | `source_detail`, `explore_sources` with `asn` or `actor` | Whether a provider that keeps appearing is hostile as a whole |

In a Terrace POC, the profile's `scope` already lists the products, ranges and ASNs.

Those are ring 1. For the wider rings, build populations from attackers and techniques:

| population | how to build it | the defence it informs |
|---|---|---|
| What your attackers do elsewhere | From ring 1's sources: `related_ips` by `tags`, `ip_campaigns`, and the other tags and CVEs on `lookup_ip` | Where they go next: patch and watch those products before they are reached |
| A flaw class, across products | `list_tags` with `q` set to the technique (traversal, deserialisation, injection, default credentials) | Generic detections: a rule on the technique covers products Terrace does not emulate |
| Evasion | `list_tags` with `q` `evasion`, and the trending tags | Whether your WAF and IDS parse what attackers now send |
| Products like yours | `list_tags` with `q` set to the vendor or the product class | Early warning: attackers often rehearse on a sibling product |
| What is trending anywhere | `tag_trends`, `list_campaigns` with `active_only` | Techniques and operations worth a detection before they turn towards you |
| Where attacks come from | `list_sources` by `asns` and `countries`; `explore_sources` facets | How long an IP block list stays useful, and whether geography or reputation rules still filter anything |
| Old flaws still in use | `explore_sources` with `cve`, over 30 days | Patch order: what attackers use, against what a severity score says |
| Noise | `daily_summary`; benign and research classifications | What triage can drop |
| What attackers are looking for | New tags and recon campaigns for platforms you may be adopting | Exposure reviews before a new service goes live |

Report each population's size, window and the date measured. Nothing transfers between
populations: a result on one product's scanners does not describe the sources in your logs.

## 3. Measure

- **Volume and trend**, as a ratio against the same population's own baseline (`tag_trends`
  compares 24 hours with 7 days; `source_detail` carries a 90-day trend; `campaign_detail` a
  timeline of up to 30 days).
- **Composition**: networks, countries, hosting against residential, from `explore_sources`
  facets. Read the facets; do not page the list to count.
- **Verified sources**: the share that completed a real connection cannot be spoofed. A surge
  made of unverified sources deserves less weight.
- **Operations**: `ip_campaigns` on a sample, de-duplicated.
- **What Terrace cannot characterise**: `coverage_gaps` lists ports receiving traffic no handler
  claims. If a service you expose is on it, say that Terrace's picture of it is partial.

Check the artifact rules in the skill before calling any change new: tag age above all.

## 4. Match each finding to a defence

For every finding from rings 2 and 3, name the control it bears on and test that control. This is
what turns a trend into something you can use.

| if the finding is about | check this defence | by |
|---|---|---|
| A technique or an evasion | Detection: WAF, IDS and SIEM rules | Would the current rule match the request as attackers now send it? With `mcp:pcap`, take a captured payload and test the rule against it |
| Where sources come from | Filtering: block lists, reputation and geography rules, rate limits | How many of the sources in this population would your current lists have stopped? `batch_lookup_ips` and `pull_feed` with `ips` answer for Terrace's own feed |
| A CVE in real use | Patching: order and deadlines | Is it in your backlog, and where? Move it by evidence of use |
| An operation and its habits | Triage and response | Does the playbook for this alert type say what this operation does next? |
| What attackers seek | Exposure: inventory and review | Do you run it anywhere, including places the inventory misses? |
| Noise | Triage | Which alert rules fire mostly on these sources? |

Then write the recommendation as a change to that control, with the evidence behind it. "Technique
X is trending" is an observation. "Our rule for X misses the encoded form 40% of this week's
sources used; here is the pattern" is something a defender can act on.

## 5. Join back

For each hypothesis that held, search your telemetry for the population's sources and its
behaviour, bounded to when Terrace saw them active. Three outcomes, all worth reporting: it
reached you and alerted, it reached you and did not, or it has not reached you yet. The last is
the early-warning case: what is hitting others who run what you run.

## 6. Report what held

One finding per hypothesis: the claim, the ring and population, the number with its baseline and
date, the defence it bears on, the join result, and the change you recommend. Put ring 1 first:
it is what the reader asked about. Rings 2 and 3 are what they did not know to ask. Then the hypotheses that died, one line each. Then what you could
not measure.

Before you hand it over, re-read every sentence against its source: a claim that is not backed by
a result from this session comes out.
