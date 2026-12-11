---
name: poc-today
description: The day-by-day guide for a Terrace POC. Use at the start of each working day of the POC, when the user asks "what's next for the Terrace POC", or after the agent restarts mid-POC. Reads the run dates from terrace-poc/profile.json and lists today's tasks from each playbook's day plan.
---

# Today in the POC

1. **Refresh the profile.** Call `poc_profile` and merge it into `terrace-poc/profile.json` as
   `poc-connect` does (Terrace's keys replaced, `slots` kept). This is how a B2 stage change or
   a corrected target reaches you. Say what changed, if anything.
2. **Say if a newer pack is out.** Compare `pack.latest` in the profile, when Terrace has set it,
   with the `VERSION` file beside the `skills` folder. If `pack.latest` is newer, tell the user the
   two versions and that "Updates" in the setup instructions says how to update. Do not update the
   pack yourself: installing it is the user's decision. Then carry on with the installed version.
3. Run `python3 <poc-ledger>/scripts/poc.py today`. It prints the phase, the B2 stage if there is
   one, and today's tasks, each with the skill that owns it and the ledger kinds it records.
4. Do each task with the skill named in brackets. A task with `owner: human` is for a person: write
   them the ready prompt or the short checklist, and record what they report.
5. Record every result with `poc-ledger` as it happens, not in a batch at the end of the day.
6. Finish with a two-line summary for the user: what was recorded today, and anything blocked (a
   slot that failed, a reviewer who has not answered).

The day plans live in `dayplan.json` in this skill and in each playbook skill. Day 0 means any day
before the run starts. `weekly` tasks fall on day 7, 14, 21 and 28, or on
`settings.checkin_weekday` if the profile sets one. `readout` tasks fall after the last run day.

Never move the POC forward on your own. In particular, never step up Terrace's blocking weight
(see `b2-blocked-review`).
