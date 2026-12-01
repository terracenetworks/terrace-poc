---
name: poc-ledger-dashboard
description: Build the Terrace POC dashboard, a self-contained HTML page with a fixed set of charts (KPI tiles against target, weekly trends, B1 with vs without Terrace, precision with confidence intervals, lead-time distributions, the B2 stage and approval timeline, and the cases behind each number) from terrace-poc/ledger.jsonl. Use for check-ins, the readout, or when asked to visualize POC results.
---

# Build the dashboard

```bash
python3 <poc-ledger>/scripts/poc.py dashboard            # writes terrace-poc/dashboard.html
python3 <poc-ledger>/scripts/poc.py dashboard --out week-2.html
```

Open it in a browser or attach it. The page has no external scripts, fonts or network calls,
follows light and dark mode, and works offline. Nothing leaves the customer's environment.

**The charts are fixed on purpose.** Every customer's dashboard matches what Terrace presents at
the readout. Do not redesign it, add charts or restyle it. If something is missing, record it as a
`note` in the ledger and raise it at the check-in.

| chart | shows |
|---|---|
| KPI tiles | value, measured by, baseline, target, on/off track, weekly trend |
| B1 · with and without | acceptance rate for each arm |
| B2 · precision at each confidence point, B4 · precision by tier | point estimate with 95% interval and n |
| Lead-time strips (B2, B3, B4A, B4B) | every lead time with the median marked |
| B2 · stages and approvals | each step up, with its date, approver and weight |
| Cases behind each number | every ledger entry counted, with its case reference and query IDs |

## Optional: publish on Claude

On Claude, if the user asks, the same HTML can be published as a private artifact for sharing
inside their organisation. Publish the generated file unchanged.

## Planned: the Terrace POC page

Later, the customer will be able to upload the ledger to a POC page in the Terrace dashboard,
which shows their KPIs next to Terrace's and joins entries by `query_id` (Terrace already keeps
the query behind each id). That sends ledger
contents to Terrace, so it happens only with the consent the POC agreement records. Do not upload
anywhere until the user confirms that page exists and that they want to use it.
