---
name: terrace-connect
description: Connect this agent to Terrace and prove the connection works. Use right after the Terrace setup instructions finish, when the user says "connect Terrace" or "set up Terrace", when starting a Terrace POC, and again if Terrace tools start failing.
---

# Connect Terrace

Work through the steps in order and stop at the first one that fails.

## 1. Check the Terrace MCP server

Call the Terrace `capabilities` tool. If it is missing, the MCP server is not registered or this
session started before it was. In Claude Code the server comes from the `terrace` plugin. Tell
the user to restart the agent and stop.

From the result, note the plan, the scopes granted and which tools are locked:

| scope | used for |
|---|---|
| `mcp:read` | IP lookups, campaigns, tags, sources. Every skill needs it |
| `mcp:feeds` | The account's own feeds and alerts; in a POC, also the POC profile and Terrace's KPIs |
| `mcp:pcap` (optional) | Raw traffic. Each query spends the account's capture-query allowance |

A missing scope means the user approved too little at sign-in. Ask them to reconnect the Terrace
server and approve it. Do not continue without `mcp:read`.

## 2. In a Terrace POC, hand over

If the user is running a proof of concept with Terrace, run the `poc-connect` skill now. It does
the rest, including the steps below, with the checks Terrace prepared for that POC. Stop here.

## 3. Prove the data path

1. Call `daily_summary`. It should return today's counts of sources and the top tags. An error or
   an empty result means the connection works but the account's data does not: stop and tell the
   user.
2. If the user has an address from a recent alert of their own, call `batch_lookup_ips` with it.
   Either answer proves the path: `seen=true` with tags, or `seen=false`. Do not invent an address
   to test with: even documentation ranges such as `192.0.2.1` show up in Terrace's data.
3. With `mcp:feeds`, call `list_feeds` and `list_alerts` with a small `limit`, and report how many
   feeds are configured and whether the account has alerts.

## 4. Discover, then report

Run the `terrace-discover` skill so later hunts know where this organisation's own data is. Then
print this, filled in:

```
┌─ Terrace connected ──────────────────────────────────┐
│  MCP        ✓ scopes: <scopes>                        │
│  Plan       <plan>; locked: <tools, or none>          │
│  Data       ✓ daily summary · feeds <n> · alerts <y/n>│
│  Your tools <n> bound · <n> manual · <n> not found    │
└───────────────────────────────────────────────────────┘
```

From here: `terrace-threat-hunting` for an indicator, a CVE, an exposure hunt or a daily brief;
`terrace-alert-triage` for an alert queue; `terrace-block-review` if Terrace feeds a WAF,
firewall or IPS.
