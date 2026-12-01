---
name: poc-snapshot
description: Build the customer's half of the weekly Terrace POC check-in (re-check every slot, compute the week's KPIs, refresh the dashboard, pick the cases worth discussing) and the final readout numbers. Use on check-in day, when asked for the weekly snapshot, or after the run ends.
---

# Weekly snapshot

Terrace sends its own snapshot (the KPIs it measures). This skill builds the customer's half, so
the 30-minute check-in starts from the same numbers on both sides.

1. **Re-check the slots.** For every slot in `profile.slots` that is not `unbound`, repeat the probe
   in its `how` and append a `slot_check`. A slot that has stopped working (a rotated token, a
   moved index, a renamed export) must show up at the check-in, not as a quiet gap in the KPIs.
2. **Add Terrace's numbers.** Call `poc_kpis`. Append each item of its `kpis` list as a
   `terrace_kpi` entry with `--by terrace`, the tool's `query_id` and this body:
   `{"kpi": <kpi>, "value": <value>, "period_start": <period_start>, "period_end": <period_end>, "source": "poc_kpis"}`.
   The KPIs under `unavailable` come from the ledger; mention their reasons only if one surprises
   you.
3. **Validate.** Run `poc.py validate` and fix what it reports, using `--supersedes` for any
   correction.
4. **Build.** Run `poc.py snapshot` (current week, or `--week N`) and `poc.py dashboard`.
5. **Pick 1–3 cases** and write them under "Cases worth reviewing" in
   `terrace-poc/snapshots/week-N.md`. Good picks are a decision Terrace changed, a block or flag
   that looks wrong, or a lead time worth showing. Give the case reference, what happened, and the
   query IDs.
6. **Tell the user** where the snapshot and dashboard are, any required KPI that is off track, and
   any slot that failed.

For the readout (`poc-today` lists it after the last run day), build week 5, which covers
everything to the end, and list each required KPI with its result against its target.
