# Terrace POC

Skills for an AI agent running a [Terrace Networks](https://www.terracenetworks.com) proof of
concept. They connect the agent to the Terrace MCP server (`https://api.terracenetworks.com/mcp`,
registered by this plugin), learn which of your tools to use, give your team a short plan for each
day, and keep a local ledger of the KPIs you agreed with Terrace, with a dashboard and weekly
snapshots built from it. Nothing is specific to your company: your POC's details come from Terrace
after you sign in, and everything the skills record stays in `./terrace-poc/` on your side.

Install in Claude Code with `claude plugin marketplace add terracenetworks/terrace-poc`, then
`claude plugin install terrace-poc@terrace-poc`, and start with the `terrace-connect` skill. Install instructions and the full skill list are in the
[repository README](https://github.com/terracenetworks/terrace-poc#readme). Version 0.1.1, licensed under Apache-2.0.
