---
name: terrace-connect
description: Connect this agent to Terrace for a proof of concept and prove the connection works. Use right after the Terrace POC setup instructions finish, when the user says "connect Terrace", "set up the POC", or when terrace-poc/profile.json is missing, and again if Terrace tools start failing mid-POC.
---

# Connect Terrace for the POC

This is Phase 3 of the POC ("Connect"). Its checkpoint is: **data is flowing, and the team is
trained.** You produce the evidence for the first half. Work through the steps in order and stop
at the first one that fails.

All POC state lives in `./terrace-poc/`. The tool for it is the `poc.py` script in the
`poc-ledger` skill. Find it next to this skill (`../poc-ledger/scripts/poc.py`) and call it as
`python3 <path>/poc.py …`. Below it is written as `poc.py`.

## 1. Check the Terrace MCP server

Call the Terrace `capabilities` tool. If it is missing, the MCP server is not registered or this
session started before it was. Tell the user to restart the agent and stop.

From the result, confirm the scopes this POC needs:

| playbook | scope | used for |
|---|---|---|
| all | `mcp:read` | IP lookups, campaigns, tags |
| all | `mcp:feeds` | the POC profile and Terrace's KPIs; for B2, B4A and B4B also the POC's feed and the alerts on the customer's ranges |
| B2, B3 (optional) | `mcp:pcap` | raw traffic for reviews; each query spends the account's allowance |

A missing scope means the user approved too little at sign-in. Ask them to reconnect the Terrace
server and approve it. Do not continue without `mcp:read` and `mcp:feeds`.

## 2. Get the profile

The profile describes the POC: playbooks, scope, dates, people, chosen KPIs and the B2 stage.
Terrace wrote it from the signed POC agreement.

Call the `poc_profile` tool. Its `profile` object is Terrace's half of the profile. Write it to
`terrace-poc/profile.json`: if the file already exists, replace every top-level key the tool
returned and keep `slots`, which only this agent fills in (through `terrace-discover`). If the tool
says the account has no POC profile, stop and tell the user to ask their Terrace contact: the
profile is set up before the setup prompt goes out.

Never invent profile values. If something is missing, ask Terrace through the user. Do not edit
`poc`, `playbooks`, `scope`, `kpis`, `settings` or `stage` yourself: they come from Terrace, and
the next `poc_profile` call overwrites them.

Then run `poc.py validate`. Missing slots are expected at this point. Any other error goes back to
Terrace.

## 3. Prove the data path on known cases

1. Call `batch_lookup_ips` with `profile.connect_checks.known_ip` and
   `profile.connect_checks.unknown_ip`, both chosen by Terrace when it wrote the profile. The
   first must come back `seen=true` and the second `seen=false`. Never substitute an address of
   your own: even documentation ranges such as `192.0.2.1` show up in Terrace's data (measured
   2026-11-09). If `connect_checks` is absent, skip this step and say so.
2. For B2, B4A and B4B, call `list_feeds` and confirm a feed whose `id` equals
   `profile.scope.feed` is there. Report its `description`. Do not call `pull_feed` here: a full
   feed can be too large for one MCP response (see `b2-blocked-review`).
3. Record each result:

   ```bash
   poc.py append --playbook <primary> --kind note --body '{"text":"connect: <what was checked and the result>"}'
   ```

Every Terrace tool result carries a short `query_id` (such as `q_7k3m9x2p`). Pass each one behind
an entry with `--query-id`.

## 4. Record the pack version

Read the `VERSION` file at the root of the plugin or repository these skills came from (one level
above the skills directory; for a clone, `~/.terrace-poc/VERSION`) and add it to the connect note.
`poc-today` checks for updates from then on.

## 5. Discover, then report

Run the `terrace-discover` skill. When it finishes, print this and fill in the values:

```
┌─ Terrace POC connected ─────────────────────────────┐
│  POC        <poc.id> · <playbooks>                   │
│  MCP        ✓ scopes: <scopes>                       │
│  Profile    ✓ terrace-poc/profile.json               │
│  Known IP   ✓ seen / ✗ <why>                         │
│  Slots      <n pass> pass · <n fail> fail · <n> manual│
│  Run starts <poc.run_start>                           │
└──────────────────────────────────────────────────────┘
```

Tell the user to paste it into the kickoff thread with Terrace, because it is the Phase 3
evidence. From now on, the `poc-today` skill says what to do each day.
