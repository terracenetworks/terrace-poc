---
name: poc-ledger-view
description: Show the Terrace POC's KPI results as plain text (each KPI against its baseline and target, with the week-by-week figures and slot status) from terrace-poc/ledger.jsonl. Use when someone asks how the POC is going, for a KPI number, or before a check-in, on any runtime, with no ticketing system or browser needed.
---

# Read the ledger

Run `python3 <poc-ledger>/scripts/poc.py view` and show the output as is. Use `poc.py metrics` for
the same results as JSON when you need to reason over them.

- **Do not recompute numbers by hand** or round them differently. The script is the single
  definition of every metric, and the readout uses the same one.
- Rates always show their denominator ("41 of 52 (79%)"), and sample-based rates show a 95%
  interval. Keep both when you quote a number. A rate quoted without its denominator is
  misleading for a small sample.
- `pending` means there is no data yet. `n/a` means the KPI has no numeric target. `too few`
  means fewer than `settings.min_n` cases (default 10), or a 95% interval that still spans the
  target: say the result is not settled yet, never that it is on track.
- A footnote about excluded entries means `poc.py validate` has something to fix.
- To see every entry behind one KPI (the dashboard shows the latest 50), run
  `poc.py view --cases <kpi id>`; add `--json` to reason over them.

For charts, use `poc-ledger-dashboard`.
