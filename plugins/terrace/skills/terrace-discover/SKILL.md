---
name: terrace-discover
description: Learn which of this organisation's own tools hold the data Terrace skills join against (edge logs, DNS and proxy logs, endpoint telemetry, asset inventory, the alert queue, the enforcement point, ticketing and the rest), prove each with a read-only probe, and record the bindings. Use after terrace-connect, when a Terrace skill says it cannot reach a data source, when a check on a binding fails, or when the user says a tool has changed.
---

# Discover the environment

Terrace skills never name a vendor. They name **jobs** ("the edge logs", "the alert source"),
and this skill binds each job to whatever this organisation actually has, then records the
binding so every later session can use it without rediscovering anything.

## Jobs

Bind the ones the work at hand needs. Nobody needs all of them.

| job | used for | learn | example bindings |
|---|---|---|---|
| `edge_logs` | Joining Terrace sources against what reached you | How to search by source IP and by request pattern over a time window | Firewall, WAF, VPN or proxy logs in a SIEM; a log bucket |
| `dns_proxy_logs` | "Did it land?": fetches and callbacks | How to search by destination host or IP | DNS resolver logs, web proxy logs |
| `endpoint_telemetry` | Confirming what a host did | How to get network events and the owning process for a host | EDR API, endpoint logs |
| `asset_inventory` | "Do we run it, and is it exposed?" | How to look up a product, version and internet exposure | CMDB, cloud inventory, attack-surface tool |
| `vuln_scanner` | Patch order | How to look up a CVE's findings and backlog position | Scanner API, tracker |
| `alert_source` | Alert triage | How to list alerts; fields for alert id, type, time, source IP | SIEM search, AI SOC platform API, queue export |
| `decision_log` | What analysts decided | Where a proposal and the decision on it are recorded | Platform audit log, case history, CSV export |
| `enforcement_point` | What was blocked and when. **Read only**: you never write here | How to read block and flag logs | WAF, firewall or IPS logs or API |
| `sample_store` | Reviewing blocked and flagged traffic | Where samples are kept, and how to fetch one | Log bucket, SIEM index, PCAP store |
| `alert_destination` | Where Terrace alerts land | How to list them | SIEM, webhook receiver, mailbox |
| `comparison_detections` | What other tools and lists said | How to search other detections and public lists | EDR alerts, SIEM detections, public feeds |
| `vuln_workflow` | Routing findings to engineers | How to create and read an item | Issue tracker |
| `source_code` | Locating what a payload targets | Which repos, and read access | A local checkout, a code-host MCP |
| `ticketing` | Where findings are filed | How to create and update an item | Ticket queue, SOAR case queue |

## Three sources, in this order

1. **What is already written down.** A bindings file from an earlier session, and in a Terrace
   POC the profile's `scope`. Never ask for something already recorded.
2. **Introspection.** List the tools and MCP servers this agent can reach, and the CLIs on the
   machine when you have a shell. Match them to jobs. For each candidate, make **one read-only
   probe**: fetch one alert, one log line, one inventory record. From the sample, propose a
   **field map**, such as `{"source_ip": "src_ip", "alert_id": "event.id"}`, and show it to the
   operator with the sample record. **Save it only after they confirm.**
3. **Interview the operator for the gaps.** One short question per empty job, for example:
   "Where can I search 30 days of WAF logs by source IP? Name the system or paste one record."
   Never guess a binding.

## Fallback ladder

Bind each job on the highest rung that works:

- `native`: a tool or command this agent can call directly.
- `file`: someone drops an export (CSV or JSON) at an agreed path, on an agreed cadence.
- `manual`: a person does it from a ready prompt, which you write into `how`.
- `unbound`: not needed, or declined. Say what that costs: which questions can no longer be
  answered from this organisation's own data.

A missing integration costs effort, but it never blocks the work. A hunt with `edge_logs` on the
`manual` rung still ends with a query for a person to run.

## Record the binding

Outside a POC, keep the bindings in `./terrace/environment.json`, one object per job:

```json
"edge_logs": {
  "binding": "WAF logs in the SIEM, index 'waf', via the siem MCP server",
  "rung": "native",
  "how": "call siem.search with query=… ; one row per request; 90 days retained",
  "field_map": {"source_ip": "src", "ts": "_time", "path": "uri_path", "action": "waf_action"},
  "confirmed_by": "Jane Doe",
  "confirmed_ts": "2026-11-10T15:00:00Z"
}
```

`how` must let a later session repeat the probe without rediscovering anything. Record how far
back the data goes: it bounds every hunt window.

**In a Terrace POC** the bindings are called slots and live in `terrace-poc/profile.json` under
`slots`, in the same shape. `poc-connect` says which slots the POC needs and how each is proved.

## Prove each binding

Run each bound job's probe on a known case: a past alert with a known-bad source, a block from
last week, a host you know the inventory holds. A binding that has not returned one real record
is not bound.

## Rules

- Probes are read-only. Never write to an enforcement point, a ticket queue or a repo while
  discovering.
- Keep this organisation's data on its side. Do not paste sample records into anything sent to
  Terrace, including the `feedback` tool.
- With the operator's consent, you may tell Terrace only *which kind of tool* filled each job
  (for example "SIEM: Splunk"). That helps Terrace shorten discovery for others.
