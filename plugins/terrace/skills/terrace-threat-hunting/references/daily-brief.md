# The daily brief

A short, sourced answer to "what should we know today?", built from standing questions asked the
same way every run. Its value is the comparison with the last run, so keep the briefs somewhere
this organisation chooses (a ticket, a document, a file) and read the last seven before writing a
new one. Never report an item as new that an earlier brief already carried.

## Standing questions

Ask all of them. The list of products comes from your asset inventory, or from the profile's
`scope` in a Terrace POC.

| # | question | tools |
|---|---|---|
| 1 | What are attackers doing to each internet-facing product we run, compared with the last run? | `list_tags` with `q` per product and `match` `name`; `explore_sources` with `tag` |
| 2 | What did Terrace start recognising, and does any of it concern us? | `tag_trends` (new), `tag_detail` |
| 3 | Which behaviours jumped, and by what ratio against their 7-day baseline? | `tag_trends` (trending) |
| 4 | Which old flaws in software we still run draw sources every day? | `explore_sources` with `cve` |
| 5 | Which operations started, surged, or changed targets or infrastructure? | `list_campaigns` with `active_only`, `campaign_detail` |
| 6 | Who is new or growing: a network, a cloud region, a country, residential space? | `list_sources`, `explore_sources` with `asn` or `country` |
| 7 | What do the sources hitting our stack do elsewhere, and what technique or evasion is rising anywhere that our detections should already cover? | `related_ips`, `lookup_ip` on the top sources; `tag_trends`; `list_tags` with `q` `evasion` |
| 8 | What is new in our own Terrace alerts? | `list_alerts` (needs `mcp:feeds`) |
| 9 | How much of what looks like attack traffic is noise we can drop? | `daily_summary`; classifications and actors on `batch_lookup_ips` for sources in our alerts |
| 10 | Did anything from the last brief reach us since? | the join back, for each open item |

Keep probe tags and exploit tags apart in question 1. For the one or two strongest items, and
only with `mcp:pcap`, read what was sent and look up anything the payload fetches or calls.

## The bar for a signal

An item is a signal only when it has all five:

1. One Terrace fact with a number.
2. A baseline ratio (7-day average, day over day, week over week) or a first-seen date.
3. A reason it matters here: the product or range it concerns, or the defence it would change.
   An item need not mention anything you run, but it must name a control of yours.
4. The tag-age check done. For a new tag, a statement of whether the traffic is new or newly
   recognised.
5. The `query_id` that reproduces it.

| type | meaning |
|---|---|
| Signal | Clears the bar. Says what to do. |
| Check first | Has the numbers but needs one more query. Settle it on the next run. |
| Noise | Traffic that can be dropped or deprioritised, with the reason. |
| Watching | A movement that has not earned a signal. |

**Watching has a floor**: at least a 2x move against the 7-day baseline, or the same direction
three runs in a row. A 30% change in scanning for one protocol is ordinary variation. Each item
says what moved, over what window, the numbers at each end, and what would make it a signal.

## Leading indicators

A spike against one edge product (a VPN, a firewall, a gateway), under a probe tag or the tag of
an old flaw, can be reconnaissance ahead of a new vulnerability as well as persistence of an old
one. When such a tag clears the bar (2x or more against its 7-day baseline, or its busiest day in
30), mark the item **Leading indicator**, say what the same sources also do (`related_ips`, their
other tags), and recommend watching that product's logs and patch channel.

Never predict a disclosure. "Worth watching" is supportable; "a new CVE is coming" is not.

## Format

```
Terrace brief, <date>, <window compared>

Signals
1. <what, with the number and ratio> — <why it matters here> — <action> (<query_id>)

Check first
- <item>: <the one query that would settle it>

Noise
- <what can be dropped, and why>

Watching
- <what moved, from → to over <window>; becomes a signal if <condition>>

Since the last brief: <open items settled, and how>
Not checked: <tools locked, sources unreachable>
```

Ten signals at most, strongest first. When nothing clears the bar, the brief says "Nothing
cleared the bar today" and lists what was checked. A network that is always watched has
something to compare every day, but not always something to act on.

Any signal can be promoted to a full investigation with the loop in the skill.
