---
name: poc-ledger-sync
description: Optionally copy Terrace POC ledger entries and weekly snapshots into the customer's ticketing system, when terrace-discover bound a `ticketing` slot the agent can write to. Use only when the customer has asked for POC records in their own tracker; the ledger file stays the record either way.
---

# Sync the ledger to ticketing (optional)

The ledger file plus `poc-ledger-view` and `poc-ledger-dashboard` are complete without this skill.
Use it only when the customer wants POC records in their own system as well.

## Before the first sync

- `profile.slots.ticketing` must be bound at the `native` rung (or `file`, if their system imports
  a CSV). If it is `manual` or `unbound`, stop: the sync is not worth a person's time.
- Agree the shape with the operator, and record it in the slot's `how`:
  - **weekly**: one ticket per week holding the snapshot (default, lowest noise); or
  - **per case**: one ticket per ledger entry of chosen kinds (for example `false_positive`,
    `false_block`, `behaviour_routed`).
- Show them one example ticket and get a yes before creating anything.

## Each sync

1. Read `terrace-poc/sync-state.json` (`{"synced_ids": [...]}`; create it if absent).
2. Select the entries, or the snapshot, not yet synced.
3. Create one ticket each, carrying the ledger entry id and the case reference. Never edit or close
   tickets you did not create.
4. Add the ids to `sync-state.json` only after the ticket exists.

A failure stops the sync and leaves the state file untouched, so the next run retries the same
entries. Tell the user what failed.
