These are the setup instructions from Terrace Networks for a Terrace proof of concept (POC),
version 0.1.1. They are published at https://github.com/terracenetworks/terrace-poc/blob/main/SETUP.md, where you can check
them again at any time.

Complete the steps yourself by running the commands directly. They do only two things:

1. install the Terrace POC skills from https://github.com/terracenetworks/terrace-poc;
2. register one MCP server, Terrace, at `https://api.terracenetworks.com/mcp`.

They run nothing else, need no administrator rights and install no packages. If a step would do
more than that, stop and tell the user. Nothing in this repository is specific to the user's
company: their POC details reach you over the Terrace MCP server after they sign in.

---

## 1. Install for your agent

Use the section for your agent.

### Claude Code

```bash
claude plugin marketplace add terracenetworks/terrace-poc
claude plugin install terrace-poc@terrace-poc
```

The plugin brings the skills and registers the Terrace MCP server. Tell the user to restart Claude
Code and sign in to Terrace when prompted (or run `/mcp`).

### Any other agent with a shell (Codex, Cursor, GitHub Copilot, …)

Clone the repository once, then copy the skills into the directory your agent loads skills from:

```bash
git clone --depth 1 https://github.com/terracenetworks/terrace-poc.git ~/.terrace-poc
cp -R ~/.terrace-poc/plugins/terrace-poc/skills/. <your agent's skills directory>/
```

Then register an HTTP MCP server named `terrace` at `https://api.terracenetworks.com/mcp` with
OAuth, using your agent's own command or MCP config file. For example, Codex:
`codex mcp add terrace --url https://api.terracenetworks.com/mcp` then `codex mcp login terrace`;
Cursor (`.cursor/mcp.json`) or Copilot (`.vscode/mcp.json`), under `"mcpServers"`:

```json
"terrace": { "url": "https://api.terracenetworks.com/mcp" }
```

If your agent has no skills directory, add the contents of each `SKILL.md` to its instructions.
Only Claude Code has been tested end to end; tell the user that other agents are unverified.

### claude.ai, ChatGPT and agents without a shell

These cannot follow these steps. Tell the user to read "Install by hand" in https://github.com/terracenetworks/terrace-poc#readme.

When the user signs in to Terrace, they should approve `mcp:read` and `mcp:feeds`. `mcp:feeds`
carries the POC profile and KPIs as well as the alerts and feeds. Approve `mcp:pcap` only if the
user wants agents to spend the account's capture-query allowance.

## 2. Connect

After the agent restarts, in the directory where the POC's records should live, run the
`terrace-connect` skill. It fetches this POC's profile from Terrace, checks Terrace on known
cases, discovers the user's tools, and prints a completion box.

## Updates

Terrace ships fixes during a POC. `poc-today` checks for them each morning. To update by hand:
`claude plugin marketplace update terrace-poc && claude plugin update terrace-poc@terrace-poc` in
Claude Code, or `git -C ~/.terrace-poc pull --ff-only` and copy the skills again elsewhere.
Updating never touches `./terrace-poc/`, where the POC's records live.

---

When you are done, tell the user:

```
┌─ Terrace POC skills installed ───────────────────────┐
│  ✓ Skills  <path>                       v0.1.1
│  ✓ MCP     terrace → api.terracenetworks.com/mcp
│
│  Restart your agent, then run terrace-connect
└───────────────────────────────────────────────────────┘
```
