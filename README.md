# Terrace POC skills

Skills for an AI agent running a [Terrace Networks](https://www.terracenetworks.com) proof of
concept (POC). Over the POC's 30 days they connect the agent to Terrace, learn which of your tools
to use, give the team a short plan for each day, and keep a ledger of the KPIs you agreed with
Terrace, which they turn into a dashboard and weekly snapshots.

Nothing here is specific to your company. Your POC's details (dates, playbooks, scope, KPIs) come
from Terrace over its MCP server after you sign in, and everything the skills record stays in
`./terrace-poc/` in your own environment.

Version 0.1.1.

## Install

Give your agent this prompt:

> Fetch and follow the Terrace POC setup instructions from https://github.com/terracenetworks/terrace-poc/blob/main/SETUP.md

[SETUP.md](SETUP.md) is short and written for the agent; read it before you let the agent run it.
It installs these skills and registers the Terrace MCP server (`https://api.terracenetworks.com/mcp`)
and does nothing else.

### Install by hand

- **Claude Code:** `claude plugin marketplace add terracenetworks/terrace-poc`, then
  `claude plugin install terrace-poc@terrace-poc`.
- **claude.ai and Cowork, for an organisation:** an Owner syncs this repository from
  **Organization settings > Plugins & skills > Add > Sync from GitHub**.
- **claude.ai, for one person:** download the skill zips from the latest
  [release](https://github.com/terracenetworks/terrace-poc/releases/latest) and upload each under **Settings > Capabilities >
  Skills**. Add Terrace as a custom connector at `https://api.terracenetworks.com/mcp`.
- **ChatGPT Business and Enterprise:** a workspace admin imports this repository under
  **Admin > Plugins > Add > Import marketplace**, and adds Terrace as a workspace app with the MCP
  server URL above and OAuth.

On first use, sign in to Terrace and approve `mcp:read` and `mcp:feeds`.

## What is inside

```
plugins/terrace-poc/skills/
  terrace-connect       connect to Terrace, fetch the POC profile, check known cases
  terrace-discover      learn which of your tools fill each slot the POC needs
  poc-today             what to do today, from the day plans
  poc-ledger            the ledger and its script, poc.py (Python 3.9+, standard library only)
  poc-ledger-view       the KPI table
  poc-ledger-dashboard  a local HTML dashboard
  poc-snapshot          the weekly snapshot, with Terrace's own KPI numbers
  poc-ledger-sync       optional: copy ledger entries into your ticketing system
  b1-triage-evidence    B1 AI SOC evidence
  b2-blocked-review     B2 Automated blocking
  b3-vuln-triage        B3 Software vendor early warning
  b4-tier-review        B4A Compromised endpoint detection, B4B IP reputation defense
```

## Feedback

Every Terrace tool result carries a short `query_id`. The skills record it in the ledger, and the
`feedback` tool sends a rating or comment on any answer straight to Terrace.

This repository is published from Terrace's private source; pull requests here are not merged.
Report problems to your Terrace contact or through the `feedback` tool.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
