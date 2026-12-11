# Attacks on products you build

For a software or device vendor: "what are attackers doing to our product?". Terrace emulates
products on its sensors and records whoever targets them, so this is evidence of attacks against
your product in the field, including ones no customer of yours has reported.

Data used: the vulnerability workflow, and the source code when you have read access.

## 1. Find the attacks

1. `list_tags` with `q` set to the product name, then `tag_detail` on each match. The tags for an
   emulated product say which behaviour and which CVE they describe.
2. `explore_sources` with `tag` and `window: "30d"` gives the counts and the 25 most recent
   sources per page. A page is about 40 KB, so take counts from `total_count` and the facets and
   read one page, not several. Use `lookup_ip` and `ip_campaigns` on a sample to see who they
   are. Use `tag_ips` only when the full list is needed, and write it to a file: pages are 100
   sources by default, up to 1,000 with `limit`; `sort: "last_seen"` puts the most recently
   active first.
3. For payloads, use `pcap_query` with a filter such as `"tag:<tag>"`, a window of at most 30
   days and **always a `limit`** (20 is plenty). With no limit it returns up to 100,000 events of
   about 3 KB each. Terrace allows 20 queries an hour and 5 running at once per account, so batch
   the questions. Leave the Terrace sensor addresses (`flow.LocalIP`) out of anything you file.

If no tag matches the product, Terrace may not emulate it yet. Say so, check `coverage_gaps` for
the product's ports, and tell the user to ask Terrace: an emulation can be added.

## 2. Follow the sources to their operations

These sources are seeds, not the answer. Follow the loop in the skill from a sample of them:
campaign, behavioural siblings, and the other CVEs the same sources exploit. What an operation
tries next against the product is where new behaviours come from.

## 3. Triage against the source

With read access to the code:

1. From the payloads, identify the targeted endpoint, parameter or function, and find it in the
   code for the affected version.
2. Decide whether the behaviour is **already known**: in your reports, your tracker, or a public
   CVE. Ask the vulnerability owner when you are not sure.
3. For a behaviour that is new, create an item in the vulnerability workflow with the payload
   excerpt, the code location, the campaigns and sources using it, when Terrace first saw it, and
   the Terrace query IDs. Take first seen from the earliest `lookup_ip` first seen among the
   behaviour's sources, never from a `pull_feed` entry: a feed floors first seen at the start of
   its window.

Without the code, route the behaviour with the payload and the endpoint, and let an engineer
locate it.

**Never attempt to reproduce an exploit against a live system.** The payloads are evidence for
engineers, not test cases to run.

## 4. Keep the timeline

For each routed behaviour, note when the team acted (a fix, a detection, a priority change) and
check weekly for the first public report or CVE that covers it. The gap between Terrace's first
sighting and that report is the lead the data gave you; state it with both timestamps.

## In a Terrace POC

Playbook B3 measures this. `b3-vuln-triage` names the in-scope products and what to record.
