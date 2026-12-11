---
name: poc-ledger
description: Record Terrace POC KPI data (agent proposals and analyst decisions, ratings, blocks, sample reviews, tier verdicts, behaviours routed, lead times, stage approvals, pivots) in the append-only ledger at terrace-poc/ledger.jsonl. Use whenever a POC task produces a result, when a person reports a verdict, or to correct an earlier entry.
---

# The POC ledger

The ledger is the customer's record of the KPIs they own. It is one JSON object per line in
`terrace-poc/ledger.jsonl`, and it stays in the customer's environment. Every number in the view,
the dashboard and the weekly snapshot is computed from it, so an entry that never gets written is
a number that never gets counted.

**Always write through the script. Never edit the file by hand.**

```bash
python3 scripts/poc.py kinds --playbook b1      # which kinds exist and what their bodies need
python3 scripts/poc.py append --playbook b1 --kind decision \
  --case INC-4411 --query-id q_123 --by "J. Analyst" \
  --body '{"alert_id":"INC-4411","alert_type":"vpn-bruteforce","arm":"terrace","outcome":"accepted",
           "alert_ts":"2026-11-12T09:14:00Z","decided_ts":"2026-11-12T09:31:00Z","action":"block"}'
```

`append` validates the entry, stamps `id` and `ts`, and prints the new id. A rejected entry prints
the reasons and nothing is written. Fix the input and append again.

## Rules

- **Record facts, not estimates.** A verdict a person gave is recorded with `--by "<their name>"`.
  A verdict you reached yourself is recorded with `--by agent` and says so. If you do not know a
  value, do not append.
- **Use the customer's case reference** (`--case`), so the readout can point at their own record.
- **Pass every Terrace `query_id`** behind the entry (`--query-id`, repeatable). Every Terrace tool
  result carries one. That is how feedback is tied to the exact query and answer.
- **Never change history.** To correct an entry, append a new one with `--supersedes <old id>`.
  The old one drops out of every metric but stays in the file.
- **`stage_approval` records a person's decision.** Append it only after the approver named in the
  profile has signed off the step in writing; put the link or reference to that sign-off in
  `approval_ref`. The script refuses it without `--human-approved`, and you must not pass that
  flag on your own judgement.
- `terrace_kpi` entries copy numbers Terrace reports through the `poc_kpis` tool (see
  `poc-snapshot`). Use `--by terrace`.

## Checking

`python3 scripts/poc.py validate` checks the profile and every line. Run it after any manual change
the user made, and before each weekly snapshot. `poc.py kpis` lists the KPI ids the profile can
select.
