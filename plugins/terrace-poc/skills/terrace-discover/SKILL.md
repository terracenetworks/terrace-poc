---
name: terrace-discover
description: Learn which of the customer's own tools fill each job a Terrace POC playbook needs (alert source, decision log, enforcement point, sample store, alert destination, vulnerability workflow, source code, comparison detections, ticketing), and record the bindings in terrace-poc/profile.json. Use after terrace-connect, when a slot check fails, or when the user says a tool has changed.
---

# Discover the customer's environment

The POC skills never name a vendor. They name **slots**, and this skill binds each slot to whatever
the customer actually has, then records the binding so every other skill can read it. Run
`python3 <poc-ledger>/scripts/poc.py slots` to see which slots this POC needs and their current
state.

## Slots

| slot | needed by | learn | example bindings |
|---|---|---|---|
| `alert_source` | B1 | how to list in-scope alerts; fields for alert id, type, time, source IP | SIEM search, AI SOC platform API, queue export |
| `decision_log` | B1 | where an agent proposal and the analyst's decision on it are recorded; fields for alert id, outcome, decision time | platform audit log, case history, CSV export |
| `enforcement_point` | B1, B2 | how to read what was blocked and when. **Read only**: you never write here | WAF, firewall or IPS logs or API, the feed URL the device pulls |
| `sample_store` | B2 | where the sample of flagged and blocked traffic is kept, and how to fetch one item | log bucket, SIEM index, PCAP store |
| `alert_destination` | B4A, B4B | where Terrace alerts land, and how to list them | SIEM, webhook receiver, mailbox |
| `vuln_workflow` | B3 | how to create and read an item in the vulnerability process | Jira, Linear, GitHub issues, internal tracker |
| `source_code` | B3, optional | which repos hold the in-scope products, and read access | a local checkout, a code-host MCP |
| `comparison_detections` | B4A, B4B | the other tools and lists Terrace is compared against | EDR alerts, SIEM detections, public feeds and aggregators |
| `ticketing` | optional | where `poc-ledger-sync` may post | Jira, ServiceNow, SOAR case queue |

## Three sources, in this order

1. **The profile.** `scope` in `profile.json` already lists alert types, enforcement points,
   products, IP ranges and the feed. A customized pack may also arrive with some slots already
   bound. Never ask for something the profile already says.
2. **Introspection.** List the tools and MCP servers this agent can reach, and the CLIs on the
   machine when you have a shell. Match them to slots. For each candidate, make **one read-only
   probe**: fetch one alert, one decision record, one blocked-request log line, one sample item.
   From the sample, propose a **field map**, such as `{"source_ip": "src_ip", "alert_id":
   "event.id"}`, and show it to the operator with the sample record. **Save it only after they
   confirm.**
3. **Interview the operator for the gaps.** Ask one short question per empty slot, for example:
   "Where do analyst decisions on agent proposals end up? Paste one record or name the system."
   Never guess a binding.

## Fallback ladder

Bind each slot on the highest rung that works:

- `native`: a tool or command this agent can call directly.
- `file`: the customer drops an export (CSV or JSON) at a path you agree on, on a cadence you
  agree on.
- `manual`: a person does it from a ready prompt, which you write into `how`.
- `unbound`: not needed after all, or declined. Say what that costs: which KPIs lose their data.

A missing integration costs effort, but it never blocks the POC. Tell the operator what each
`file` or `manual` rung will cost them each week.

## Record the binding

Edit `profile.json` → `slots.<name>`:

```json
"alert_source": {
  "binding": "SIEM saved search 'terrace-poc-vpn' via the siem MCP server",
  "rung": "native",
  "how": "call siem.search with query=… ; one row per alert",
  "field_map": {"alert_id": "event_id", "alert_type": "rule_name", "alert_ts": "_time", "source_ip": "src"},
  "confirmed_by": "Jane Doe",
  "confirmed_ts": "2026-11-10T15:00:00Z"
}
```

`how` must let a later session repeat the probe without rediscovering anything.

## Prove each slot end to end

For each bound slot, run its probe on a known case: a past alert with a known-bad source, a block
from last week, an IP in range with known activity. Record the result:

```bash
poc.py append --playbook core --kind slot_check --body '{"slot":"alert_source","result":"pass","detail":"pulled alert 8812, src 203.0.113.7"}'
```

`core` entries are allowed only for `slot_check`. Use the primary playbook id for anything else.
These checks are the evidence for the Phase 3 checkpoint, and `poc-snapshot` repeats them weekly.

## Rules

- Probes are read-only. Never write to an enforcement point, a ticket queue or a repo while
  discovering.
- Keep customer data in `terrace-poc/`. Do not paste sample records into anything sent to
  Terrace unless the POC agreement says Terrace receives that data.
- With the operator's consent, you may tell Terrace only *which kind of tool* filled each slot
  (for example "SIEM: Splunk"). That helps Terrace shorten discovery for later customers.
