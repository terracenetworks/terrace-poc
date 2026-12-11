#!/usr/bin/env python3
"""Terrace POC state tool: profile, ledger, metrics, views, dashboard, day plan.

Single source for ledger kinds, KPI ids and metric definitions. Stdlib only, Python 3.9+.
State lives in one directory (default ./terrace-poc): profile.json, ledger.jsonl.
"""

import argparse
import csv
import datetime as dt
import html
import json
import math
import os
import re
import statistics
import sys
import uuid

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

PLAYBOOKS = {
    "b1": "AI SOC evidence",
    "b2": "Automated blocking",
    "b3": "Software vendor early warning",
    "b4a": "Compromised endpoint detection",
    "b4b": "IP reputation defense",
}
PLAYBOOK_SKILL = {
    "b1": "b1-triage-evidence",
    "b2": "b2-blocked-review",
    "b3": "b3-vuln-triage",
    "b4a": "b4-tier-review",
    "b4b": "b4-tier-review",
}
SLOTS = {
    "alert_source": ["b1"],
    "decision_log": ["b1"],
    "enforcement_point": ["b1", "b2"],
    "sample_store": ["b2"],
    "alert_destination": ["b4a", "b4b"],
    "vuln_workflow": ["b3"],
    "source_code": ["b3"],
    "comparison_detections": ["b4a", "b4b"],
    "ticketing": [],
}
RUNGS = ("native", "file", "manual", "unbound")
B2_STAGES = ["advisory", "low_weight", "raised_weight"]
B4_TIERS = ["high", "medium", "low"]  # most severe first
B4_FREQ = ("sightings", "days", "sensors")

# --- ledger kinds -----------------------------------------------------------------------------
# Field spec: "name" str, "name:bool", "name:int", "name:num", "name:ts", "name:a|b|c".
# A trailing "?" makes the field optional (may be absent or null).

KINDS = {
    # core
    "slot_check": (["core"], ["slot", "result:pass|fail", "detail?"],
                   "End-to-end check of one bound slot (connect gate, weekly revalidation)."),
    "note": (["core", "b1", "b2", "b3", "b4a", "b4b"], ["text"], "Free-text note for the check-in."),
    "terrace_kpi": (["b1", "b2", "b3", "b4a", "b4b"],
                    ["kpi", "value:num", "period_start:ts?", "period_end:ts?", "source?"],
                    "A Terrace-measured KPI value, from the poc_kpis tool."),
    "pivot": (["core", "b1", "b2", "b3", "b4a", "b4b"],
              ["seed_kind:ip|alert|cve|behaviour|port|domain|host|other", "seed", "hops:int", "axes",
               "kept:int", "joined:bool", "verdict:targeted|opportunistic_relevant|background_noise|undetermined",
               "join_window_days:int?", "join_hits:int?", "novel_hits:int?", "alerts_closed:int?",
               "terrace_first_ts:ts?", "our_first_ts:ts?", "actions?", "chain?"],
              "One investigation run with terrace-threat-hunting. hops is how many pivots were made and axes names "
              "them; kept is the related entities left after pruning; joined says whether they were searched "
              "for in the customer's telemetry; novel_hits is the join hits that never raised an alert; "
              "alerts_closed is the alerts a person closed on this evidence."),
    # b1
    "evidence": (["b1"], ["alert_id", "alert_type", "source_ip", "seen:bool"],
                 "Terrace evidence pulled for one alert; seen=false when Terrace has no record."),
    "rating": (["b1"], ["useful:bool", "alert_id?"],
               "Analyst's one-click usefulness rating of one piece of Terrace evidence."),
    "decision": (["b1"], ["alert_id", "alert_type", "arm:terrace|control",
                          "outcome:accepted|modified|rejected", "alert_ts:ts", "decided_ts:ts", "action?"],
                 "Analyst decision on one agent proposal; arm=control means no Terrace evidence."),
    "block": (["b1"], ["alert_id", "source_ip", "alert_ts:ts", "blocked_ts:ts"],
              "An approved block applied at the enforcement point."),
    "block_outcome": (["b1"], ["source_ip", "stopped:bool", "window_days:int"],
                      "Whether activity from a blocked source stopped within the agreed window."),
    "false_positive": (["b1"], ["source_ip", "reason"], "A block shown to be wrong (complaint or analysis)."),
    # b2
    "advisory_flag": (["b2"], ["source_ip", "requests:int", "existing_controls_flagged:bool",
                               "confidence_point"],
                      "Advisory analysis: a source Terrace would block, and whether existing controls did."),
    "traffic_day": (["b2"], ["day:ts", "sources:int", "requests:int", "unknown_sources:int",
                             "unknown_requests:int", "new_unknown_sources:int"],
                    "One day of the customer's traffic sources checked against the POC feed (poc.py traffic)."),
    "newly_blockable": (["b2"], ["source_ip", "unknown_since:ts", "blockable_ts:ts", "requests_while_unknown:int"],
                        "A source seen in the customer's traffic while the POC feed did not list it, now "
                        "listed at the agreed confidence point (poc.py traffic)."),
    "block_volume": (["b2"], ["week_start:ts", "blocked_requests:int"],
                     "Total requests blocked at the enforcement point in one week."),
    "false_block": (["b2"], ["source:complaint|sample", "detail", "source_ip?"],
                    "Legitimate traffic found blocked."),
    "sample_review": (["b2"], ["item_ref", "source_ip", "traffic_ts:ts",
                               "verdict:malicious|legitimate|unclear", "confidence_point"],
                      "Review of one sampled flagged/blocked item, ideally a week after the traffic."),
    "lead_time": (["b2"], ["source_ip", "terrace_ts:ts", "other_ts:ts", "other_source"],
                  "Terrace flagged a source before another source did."),
    "stage_approval": (["b2"], ["from_stage:advisory|low_weight|raised_weight",
                                "to_stage:advisory|low_weight|raised_weight", "weight:num", "approver",
                                "approved_ts:ts", "kpis_reviewed:bool", "approval_ref"],
                       "A human approval of a step up in Terrace's weight. Never written by an agent "
                       "on its own authority."),
    # b3
    "attack_observation": (["b3"], ["source_ip", "product", "asn?", "version?", "campaign_id?"],
                           "One attacker seen targeting an in-scope product."),
    "behaviour_routed": (["b3"], ["behaviour_id", "description", "product", "previously_known:bool",
                                  "first_seen_ts:ts", "routed_to"],
                         "An attack behaviour routed into the vulnerability workflow."),
    "action": (["b3"], ["behaviour_id", "type:fix|detection|priority", "action_ts:ts"],
               "A fix, detection or priority change made from a Terrace finding."),
    "vuln": (["b3"], ["behaviour_id", "description", "fixed:bool"],
             "A vulnerability found using Terrace data (stretch KPI)."),
    "public_report": (["b3"], ["behaviour_id", "public_ts:ts", "ref"],
                      "First public report or CVE covering a routed behaviour."),
    # b4a / b4b
    "flag": (["b4a", "b4b"], ["ip", "tier:high|medium|low", "alert_ts:ts", "from_history:bool",
                              "sightings:int?", "days:int?", "sensors:int?", "tier_sighting?", "network?",
                              "asn?", "campaign_id?"],
             "Terrace flagged an IP in the customer's ranges. sightings, days and sensors are how often "
             "Terrace has seen it; tier_sighting is the sighting that set the tier."),
    "tier_verdict": (["b4a", "b4b"], ["ip", "tier:high|medium|low", "verdict:confirmed|false_positive|unclear"],
                     "Customer review of one sampled flag."),
    "miss": (["b4a", "b4b"], ["ip", "found_by"],
             "A compromised/listed in-scope IP the customer knows of that Terrace never flagged."),
    "timeliness": (["b4a"], ["ip", "terrace_ts:ts", "other_ts:ts?", "other_tool?"],
                   "When another tool alerted on a flagged device; other_ts null means none did."),
    "scope": (["b4a"], ["alert_ip", "additional_devices:int"],
              "More devices found by scanning for the same malware after one Terrace alert."),
    "listing": (["b4b"], ["ip", "terrace_ts:ts", "listed_ts:ts?", "feed?"],
                "Whether a flagged IP later appeared on a public feed; listed_ts null means not yet."),
    "fix": (["b4b"], ["ip", "fixed_ts:ts", "action"],
            "Customer acted on a flagged IP (contacted customer, took down instance, ...)."),
}


def parse_ts(v):
    if isinstance(v, (int, float)):
        return dt.datetime.fromtimestamp(v, dt.timezone.utc)
    s = str(v).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if len(s) == 10:
        s += "T00:00:00+00:00"
    t = dt.datetime.fromisoformat(s)
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t


def now_utc():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_field(spec, body):
    """Return an error string, or None."""
    optional = spec.endswith("?")
    spec = spec.rstrip("?")
    name, _, typ = spec.partition(":")
    if name not in body or body[name] is None:
        return None if optional else f"missing body.{name}"
    v = body[name]
    if typ == "bool" and not isinstance(v, bool):
        return f"body.{name} must be true/false"
    if typ == "int" and (not isinstance(v, int) or isinstance(v, bool)):
        return f"body.{name} must be an integer"
    if typ == "num" and (not isinstance(v, (int, float)) or isinstance(v, bool)):
        return f"body.{name} must be a number"
    if typ == "ts":
        try:
            parse_ts(v)
        except (ValueError, TypeError):
            return f"body.{name} must be an ISO-8601 timestamp"
    if "|" in typ and v not in typ.split("|"):
        return f"body.{name} must be one of {typ.split('|')}"
    return None


def validate_entry(e):
    errs = []
    for k in ("id", "ts", "playbook", "kind", "body"):
        if k not in e:
            errs.append(f"missing {k}")
    if errs:
        return errs
    if e["kind"] not in KINDS:
        return [f"unknown kind {e['kind']!r} (see `poc.py kinds`)"]
    pbs, fields, _ = KINDS[e["kind"]]
    if e["playbook"] not in pbs:
        errs.append(f"kind {e['kind']} is not used by playbook {e['playbook']} (allowed: {pbs})")
    try:
        parse_ts(e["ts"])
    except (ValueError, TypeError):
        errs.append("ts must be an ISO-8601 timestamp")
    if not isinstance(e["body"], dict):
        return errs + ["body must be an object"]
    for f in fields:
        err = check_field(f, e["body"])
        if err:
            errs.append(err)
    if not isinstance(e.get("query_ids", []), list):
        errs.append("query_ids must be a list")
    return errs


# --- state ------------------------------------------------------------------------------------

class State:
    def __init__(self, d):
        self.dir = d
        self.profile_path = os.path.join(d, "profile.json")
        self.ledger_path = os.path.join(d, "ledger.jsonl")
        self.profile = {}
        if os.path.exists(self.profile_path):
            with open(self.profile_path, encoding="utf-8") as f:
                self.profile = json.load(f)
        self.raw = []
        self.bad_lines = []
        if os.path.exists(self.ledger_path):
            with open(self.ledger_path, encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        self.raw.append(json.loads(line))
                    except json.JSONDecodeError as ex:
                        self.bad_lines.append((n, str(ex)))
        superseded = {e.get("supersedes") for e in self.raw if e.get("supersedes")}
        self.entries = [e for e in self.raw if e.get("id") not in superseded and not validate_entry(e)]

    @property
    def poc(self):
        return self.profile.get("poc", {})

    def playbooks(self):
        return [p["id"] for p in self.profile.get("playbooks", [])]

    def setting(self, key, default):
        return self.profile.get("settings", {}).get(key, default)

    def run_start(self):
        return parse_ts(self.poc["run_start"]) if self.poc.get("run_start") else None

    def week_of(self, ts):
        start = self.run_start()
        if not start:
            return 1
        return max(0, (parse_ts(ts) - start).days // 7 + 1)

    def day_of(self, today):
        start = self.run_start()
        if not start:
            return None
        return (today.date() - start.date()).days + 1


# --- metrics ----------------------------------------------------------------------------------

def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (round(100 * max(0.0, centre - half), 1), round(100 * min(1.0, centre + half), 1))


def pct(k, n):
    return round(100 * k / n, 1) if n else None


def rate_display(k, n, ci=True):
    if not n:
        return "no data yet"
    s = f"{k} of {n} ({pct(k, n)}%)"
    if ci:
        lo, hi = wilson(k, n)
        s += f", 95% CI {lo}–{hi}%"
    return s


def med(xs):
    xs = [x for x in xs if x is not None]
    return round(statistics.median(xs), 1) if xs else None


def hours(a, b):
    return (parse_ts(b) - parse_ts(a)).total_seconds() / 3600


def result(value, display, n=None, ci=None, breakdown=None, cases=None, unit="", points=None, note=None):
    return {"value": value, "display": display, "n": n, "ci": ci, "breakdown": breakdown or {},
            "cases": cases or [], "unit": unit, "points": points, "note": note}


def of(entries, kind, playbooks=None):
    return [e for e in entries if e["kind"] == kind and (playbooks is None or e["playbook"] in playbooks)]


def terrace_value(entries, kpi_id):
    vals = [e for e in of(entries, "terrace_kpi") if e["body"]["kpi"] == kpi_id]
    if not vals:
        return None
    last = max(vals, key=lambda e: parse_ts(e["ts"]))
    return result(last["body"]["value"], f"{last['body']['value']:g} (reported by Terrace)",
                  cases=[last["id"]])


def beside_terrace(r, E, kpi_id):
    """Add Terrace's latest reported value to a ledger-computed result, as a cross-check."""
    t = terrace_value(E, kpi_id)
    if t:
        r["breakdown"]["reported by Terrace"] = f"{t['value']:g}"
        r["cases"] = r["cases"] + t["cases"]
    return r


def m_useful_rate(E, S):
    r = of(E, "rating")
    k = sum(1 for e in r if e["body"]["useful"])
    ev = len(of(E, "evidence"))
    return beside_terrace(result(pct(k, len(r)), rate_display(k, len(r)), len(r), wilson(k, len(r)), unit="%",
                                 breakdown={"rating coverage": rate_display(len(r), ev, ci=False)},
                                 cases=[e["id"] for e in r]), E, "b1.useful_rate")


def m_evidence_coverage(E, S):
    ev = of(E, "evidence")
    k = sum(1 for e in ev if e["body"]["seen"])
    return result(pct(k, len(ev)), rate_display(k, len(ev), ci=False), len(ev), unit="%",
                  cases=[e["id"] for e in ev])


def m_acceptance_delta(E, S):
    d = of(E, "decision")
    arms = {}
    for arm in ("terrace", "control"):
        xs = [e for e in d if e["body"]["arm"] == arm]
        acc = sum(1 for e in xs if e["body"]["outcome"] == "accepted")
        mod = sum(1 for e in xs if e["body"]["outcome"] == "modified")
        arms[arm] = {"n": len(xs), "accepted": acc, "rate": pct(acc, len(xs)),
                     "override": pct(mod, len(xs)),
                     "median_h": med([hours(e["body"]["alert_ts"], e["body"]["decided_ts"]) for e in xs])}
    t, c = arms["terrace"], arms["control"]
    baseline = S.setting("b1_baseline_acceptance_pct", None)
    if c["n"] == 0 and baseline is not None:
        c["rate"] = baseline
    if t["rate"] is None or c["rate"] is None:
        val, disp = None, "needs decisions in both arms (or a baseline in settings)"
    else:
        val = round(t["rate"] - c["rate"], 1)
        ctl = f"{c['accepted']}/{c['n']} ({c['rate']}%)" if c["n"] else f"baseline {c['rate']}%"
        disp = f"with {t['accepted']}/{t['n']} ({t['rate']}%) vs without {ctl}: {val:+g} pp"
    return result(val, disp, t["n"] + c["n"], unit="pp", cases=[e["id"] for e in d],
                  breakdown={f"{a} arm": (f"accept {v['rate']}%, override {v['override']}%, "
                                          f"median decision {v['median_h']} h") for a, v in arms.items() if v["n"]},
                  points={"arms": arms})


def m_block_effect(E, S):
    o = of(E, "block_outcome")
    k = sum(1 for e in o if e["body"]["stopped"])
    b = of(E, "block")
    mh = med([hours(e["body"]["alert_ts"], e["body"]["blocked_ts"]) for e in b])
    return result(pct(k, len(o)), rate_display(k, len(o)), len(o), wilson(k, len(o)), unit="%",
                  breakdown={"median alert → block": f"{mh} h" if mh is not None else "no blocks yet"},
                  cases=[e["id"] for e in o + b])


def m_b1_false_positives(E, S):
    fp, b = of(E, "false_positive"), of(E, "block")
    per100 = round(100 * len(fp) / len(b), 1) if b else None
    disp = f"{len(fp)} false positives in {len(b)} approved blocks" + (f" ({per100} per 100)" if b else "")
    return result(per100, disp, len(b), unit="per 100 blocks", cases=[e["id"] for e in fp])


def m_newly_detected(E, S):
    t = terrace_value(E, "b2.newly_detected")
    if t:
        return t
    fl = of(E, "advisory_flag")
    ips = {e["body"]["source_ip"] for e in fl}
    new = {e["body"]["source_ip"] for e in fl if not e["body"]["existing_controls_flagged"]}
    reqs = sum(e["body"]["requests"] for e in fl if not e["body"]["existing_controls_flagged"])
    return result(len(new), f"{len(new)} sources ({reqs} requests) not flagged by existing controls",
                  len(ips), unit="sources",
                  breakdown={"share of flagged sources": rate_display(len(new), len(ips), ci=False)},
                  cases=[e["id"] for e in fl if not e["body"]["existing_controls_flagged"]])


def m_newly_blockable(E, S):
    nb, td = of(E, "newly_blockable"), of(E, "traffic_day")
    if not td:
        return terrace_value(E, "b2.newly_blockable") or result(
            None, "no traffic checked yet: run poc.py traffic each day")
    first = {}
    for e in sorted(nb, key=lambda e: parse_ts(e["body"]["blockable_ts"])):
        first.setdefault(e["body"]["source_ip"], e["body"])
    unknown = sum(e["body"]["new_unknown_sources"] for e in td)
    unknown_req = sum(e["body"]["unknown_requests"] for e in td)
    req = sum(b["requests_while_unknown"] for b in first.values())
    days = med([hours(b["unknown_since"], b["blockable_ts"]) / 24 for b in first.values()])
    return result(len(first), f"{len(first)} of {unknown} previously unknown sources now listed at the agreed point",
                  unknown, unit="sources",
                  breakdown={"share of previously unknown sources": rate_display(len(first), unknown, ci=False),
                             "share of previously unknown requests": rate_display(req, unknown_req, ci=False),
                             "median days from unknown to listed": days},
                  cases=[e["id"] for e in nb])


def m_false_blocks(E, S):
    fb, vol = of(E, "false_block"), of(E, "block_volume")
    total = sum(e["body"]["blocked_requests"] for e in vol)
    per10k = round(10000 * len(fb) / total, 2) if total else None
    weeks = max(1, len({S.week_of(e["ts"]) for e in fb})) if fb else 1
    complaints = sum(1 for e in fb if e["body"]["source"] == "complaint")
    return result(per10k if per10k is not None else len(fb),
                  f"{len(fb)} false blocks" + (f", {per10k} per 10,000 blocked requests" if total else ""),
                  total or None, unit="per 10k" if total else "count",
                  breakdown={"complaints per week": round(complaints / weeks, 1)},
                  cases=[e["id"] for e in fb])


def m_b2_precision(E, S):
    rv = [e for e in of(E, "sample_review") if e["body"]["verdict"] != "unclear"]
    k = sum(1 for e in rv if e["body"]["verdict"] == "malicious")
    lag = S.setting("review_lag_days", 7)
    early = sum(1 for e in rv if hours(e["body"]["traffic_ts"], e["ts"]) < lag * 24)
    by_point = {}
    for e in rv:
        p = e["body"]["confidence_point"]
        a = by_point.setdefault(p, [0, 0])
        a[1] += 1
        a[0] += e["body"]["verdict"] == "malicious"
    return result(pct(k, len(rv)), rate_display(k, len(rv)), len(rv), wilson(k, len(rv)), unit="%",
                  breakdown={f"at {p}": rate_display(a[0], a[1]) for p, a in by_point.items()},
                  points={"intervals": {p: (pct(a[0], a[1]), wilson(a[0], a[1]), a[1]) for p, a in by_point.items()}},
                  note=(f"{early} reviewed sooner than {lag} days after the traffic" if early else None),
                  cases=[e["id"] for e in rv])


def m_b2_lead(E, S):
    lt = of(E, "lead_time")
    xs = [hours(e["body"]["terrace_ts"], e["body"]["other_ts"]) / 24 for e in lt]
    m = med(xs)
    return result(m, f"median {m} days ahead over {len(xs)} sources" if xs else "no data yet", len(xs),
                  unit="days", points={"strip": [round(x, 2) for x in xs]}, cases=[e["id"] for e in lt])


def m_b2_stage(E, S):
    ap = sorted(of(E, "stage_approval"), key=lambda e: parse_ts(e["body"]["approved_ts"]))
    cur = S.profile.get("stage", {}).get("b2", {})
    top = ap[-1]["body"]["to_stage"] if ap else cur.get("current", "advisory")
    w = ap[-1]["body"]["weight"] if ap else cur.get("weight", 0)
    return result(B2_STAGES.index(top) + 1 if top in B2_STAGES else None,
                  f"{top} (weight {w:g}), {len(ap)} approved step(s)", len(ap), unit="stage",
                  points={"timeline": [(e["body"]["approved_ts"], e["body"]["to_stage"], e["body"]["approver"],
                                        e["body"]["weight"]) for e in ap]},
                  cases=[e["id"] for e in ap])


def m_b3_attackers(E, S):
    t = terrace_value(E, "b3.attackers")
    if t:
        return t
    ob = of(E, "attack_observation")
    ips = {e["body"]["source_ip"] for e in ob}
    asns = {e["body"].get("asn") for e in ob if e["body"].get("asn")}
    return result(len(ips), f"{len(ips)} distinct sources from {len(asns)} networks", len(ob), unit="sources",
                  cases=[e["id"] for e in ob])


def m_b3_campaigns(E, S):
    t = terrace_value(E, "b3.campaigns")
    if t:
        return t
    c = {e["body"].get("campaign_id") for e in of(E, "attack_observation") if e["body"].get("campaign_id")}
    return result(len(c), f"{len(c)} distinct campaigns", unit="campaigns")


def m_b3_new_behaviours(E, S):
    br = of(E, "behaviour_routed")
    k = [e for e in br if not e["body"]["previously_known"]]
    return result(len(k), f"{len(k)} new of {len(br)} routed", len(br), unit="behaviours",
                  breakdown={"share previously unknown": rate_display(len(k), len(br), ci=False)},
                  cases=[e["id"] for e in br])


def m_b3_actions(E, S):
    acts, br = of(E, "action"), of(E, "behaviour_routed")
    first = {e["body"]["behaviour_id"]: e["body"]["first_seen_ts"] for e in br}
    by = {}
    for e in acts:
        by[e["body"]["type"]] = by.get(e["body"]["type"], 0) + 1
    m = med([hours(first[e["body"]["behaviour_id"]], e["body"]["action_ts"]) / 24
             for e in acts if e["body"]["behaviour_id"] in first])
    return result(len(acts), f"{len(acts)} actions on {len(br)} routed behaviours", len(br), unit="actions",
                  breakdown={**{f"{k}": v for k, v in by.items()},
                             "median days seen → action": m},
                  cases=[e["id"] for e in acts])


def m_b3_vulns(E, S):
    v = of(E, "vuln")
    f = sum(1 for e in v if e["body"]["fixed"])
    return result(f, f"{len(v)} found, {f} fixed (stretch)", len(v), unit="fixed", cases=[e["id"] for e in v])


def m_b3_lead_public(E, S):
    first = {e["body"]["behaviour_id"]: e["body"]["first_seen_ts"] for e in of(E, "behaviour_routed")}
    pr = [e for e in of(E, "public_report") if e["body"]["behaviour_id"] in first]
    xs = [hours(first[e["body"]["behaviour_id"]], e["body"]["public_ts"]) / 24 for e in pr]
    m = med(xs)
    return result(m, f"median {m} days before public report ({len(xs)} behaviours)" if xs else "no data yet",
                  len(xs), unit="days", points={"strip": [round(x, 1) for x in xs]}, cases=[e["id"] for e in pr])


def b4_ips(E, playbooks=None):
    """Per flagged IP: the highest tier it reached and the largest frequency counts reported."""
    out = {}
    for e in of(E, "flag", playbooks):
        b = e["body"]
        s = out.setdefault(b["ip"], {"tier": "low", "flags": [], **{k: None for k in B4_FREQ}})
        s["flags"].append(e["id"])
        if B4_TIERS.index(b["tier"]) < B4_TIERS.index(s["tier"]):
            s["tier"] = b["tier"]
        for k in B4_FREQ:
            if b.get(k) is not None:
                s[k] = max(s[k] or 0, b[k])
    return out


def b4_filters(S):
    return S.setting("b4_filters", [])


def b4_filter_problems(filters):
    if not isinstance(filters, list):
        return ["settings.b4_filters must be a list"]
    problems = []
    for i, f in enumerate(filters):
        where = f"settings.b4_filters[{i}]"
        if not isinstance(f, dict) or not f.get("name"):
            problems.append(f"{where} needs a name")
            continue
        if not f.get("tiers") or not set(f["tiers"]) <= set(B4_TIERS):
            problems.append(f"{where} tiers must be a non-empty list of {B4_TIERS}")
        for k in B4_FREQ:
            v = f.get("min_" + k)
            if v is not None and (not isinstance(v, int) or isinstance(v, bool) or v < 1):
                problems.append(f"{where} min_{k} must be a positive integer")
    return problems


def b4_matches(state, f):
    """An IP matches when its highest tier is listed and each frequency minimum is met.
    An IP with no reported count for a frequency the filter constrains does not match."""
    if state["tier"] not in f["tiers"]:
        return False
    return all(f.get("min_" + k) is None or (state[k] or 0) >= f["min_" + k] for k in B4_FREQ)


def m_b4_flagged(E, S):
    fl = of(E, "flag")
    if not fl:
        return terrace_value(E, "b4.flagged") or result(0, "no flags yet", unit="IPs")
    ips = b4_ips(E)
    hist = {e["body"]["ip"] for e in fl if e["body"]["from_history"]}
    breakdown = {f"{t}": sum(1 for s in ips.values() if s["tier"] == t) for t in B4_TIERS}
    for f in b4_filters(S):
        breakdown[f"filter: {f['name']}"] = sum(1 for s in ips.values() if b4_matches(s, f))
    no_freq = sum(1 for s in ips.values() if any(s[k] is None for k in B4_FREQ))
    return beside_terrace(result(
        len(ips), f"{len(ips)} IPs ({len(hist)} from the history check), each at its highest tier",
        unit="IPs", breakdown=breakdown, cases=[e["id"] for e in fl],
        note=(f"{no_freq} IPs are missing a sightings, days or sensors count, so frequency "
              f"filters cannot match them" if no_freq else None)), E, "b4.flagged")


def m_b4_campaigns(E, S):
    fl = of(E, "flag")
    if not fl:
        return terrace_value(E, "b4.campaigns") or result(0, "no flags yet", unit="campaigns")
    c = {e["body"].get("campaign_id") for e in fl if e["body"].get("campaign_id")}
    return beside_terrace(result(len(c), f"{len(c)} distinct campaigns", unit="campaigns"), E, "b4.campaigns")


def m_b4_precision(E, S):
    tv = [e for e in of(E, "tier_verdict") if e["body"]["verdict"] != "unclear"]
    k = sum(1 for e in tv if e["body"]["verdict"] == "confirmed")
    groups = {}
    for t in B4_TIERS:
        xs = [e for e in tv if e["body"]["tier"] == t]
        groups[t] = [sum(e["body"]["verdict"] == "confirmed" for e in xs), len(xs)]
    ips = b4_ips(E)
    for f in b4_filters(S):
        xs = [e for e in tv if e["body"]["ip"] in ips and b4_matches(ips[e["body"]["ip"]], f)]
        groups[f"filter: {f['name']}"] = [sum(e["body"]["verdict"] == "confirmed" for e in xs), len(xs)]
    return result(pct(k, len(tv)), rate_display(k, len(tv)), len(tv), wilson(k, len(tv)), unit="%",
                  breakdown={g: rate_display(a[0], a[1]) for g, a in groups.items() if a[1]},
                  points={"intervals": {g: (pct(a[0], a[1]), wilson(a[0], a[1]), a[1])
                                        for g, a in groups.items() if a[1]}},
                  cases=[e["id"] for e in tv])


def m_b4_miss(E, S):
    ms = of(E, "miss")
    conf = {e["body"]["ip"] for e in of(E, "tier_verdict") if e["body"]["verdict"] == "confirmed"}
    n = len(ms) + len(conf)
    return result(pct(len(ms), n), rate_display(len(ms), n, ci=False) + " (visible misses only)", n, unit="%",
                  cases=[e["id"] for e in ms])


def m_b4a_timeliness(E, S):
    tl = of(E, "timeliness")
    first = [e for e in tl if not e["body"].get("other_ts")
             or parse_ts(e["body"]["other_ts"]) > parse_ts(e["body"]["terrace_ts"])]
    leads = [hours(e["body"]["terrace_ts"], e["body"]["other_ts"]) for e in tl if e["body"].get("other_ts")]
    return result(pct(len(first), len(tl)), rate_display(len(first), len(tl)) + " Terrace first", len(tl),
                  wilson(len(first), len(tl)), unit="%",
                  breakdown={"median lead over next tool": f"{med(leads)} h" if leads else "no overlaps yet"},
                  points={"strip": [round(x, 1) for x in leads]}, cases=[e["id"] for e in tl])


def m_b4a_scope(E, S):
    sc = of(E, "scope")
    extra = sum(e["body"]["additional_devices"] for e in sc)
    return result(extra, f"{extra} more devices found from {len(sc)} alerts", len(sc), unit="devices",
                  cases=[e["id"] for e in sc])


def m_b4b_lead(E, S):
    ls = of(E, "listing")
    listed = [e for e in ls if e["body"].get("listed_ts")]
    xs = [hours(e["body"]["terrace_ts"], e["body"]["listed_ts"]) for e in listed]
    m = med(xs)
    return result(m, (f"median {m} h ahead of public feeds" if xs else "no listings yet")
                  + f"; {rate_display(len(listed), len(ls), ci=False)} later listed", len(ls), unit="h",
                  points={"strip": [round(x, 1) for x in xs]}, cases=[e["id"] for e in ls])


def m_b4b_avoided(E, S):
    flagged = {e["body"]["ip"] for e in of(E, "flag", ["b4b"])}
    listed = {e["body"]["ip"]: e["body"].get("listed_ts") for e in of(E, "listing")}
    fixes = of(E, "fix")
    avoided = {e["body"]["ip"] for e in fixes
               if not listed.get(e["body"]["ip"]) or parse_ts(listed[e["body"]["ip"]]) > parse_ts(e["body"]["fixed_ts"])}
    return result(pct(len(avoided), len(flagged)), rate_display(len(avoided), len(flagged), ci=False)
                  + " fixed before any listing", len(flagged), unit="%", cases=[e["id"] for e in fixes])


def m_b4b_action(E, S):
    first = {}
    for e in of(E, "flag", ["b4b"]):
        ip = e["body"]["ip"]
        if ip not in first or parse_ts(e["body"]["alert_ts"]) < parse_ts(first[ip]):
            first[ip] = e["body"]["alert_ts"]
    xs = [hours(first[e["body"]["ip"]], e["body"]["fixed_ts"]) for e in of(E, "fix") if e["body"]["ip"] in first]
    m = med(xs)
    return result(m, f"median {m} h from alert to action ({len(xs)} IPs)" if xs else "no data yet", len(xs),
                  unit="h", cases=[e["id"] for e in of(E, "fix")])


def m_pivot_depth(E, S):
    """Median pivots made before a verdict."""
    p = of(E, "pivot")
    v = med([e["body"]["hops"] for e in p])
    return result(v, f"median {v:g} hops over {len(p)} investigations" if p else "no data yet", len(p),
                  unit="hops", cases=[e["id"] for e in p])


def m_pivot_expansion(E, S):
    """Median related entities kept per seed, after pruning."""
    p = of(E, "pivot")
    v = med([e["body"]["kept"] for e in p])
    return result(v, f"median {v:g} entities per seed over {len(p)} investigations" if p else "no data yet",
                  len(p), unit="entities", cases=[e["id"] for e in p])


def m_pivot_join_hits(E, S):
    """Share of investigations joined into the customer's telemetry that found the operation there."""
    j = [e for e in of(E, "pivot") if e["body"]["joined"]]
    k = sum(1 for e in j if (e["body"].get("join_hits") or 0) > 0)
    n_all = len(of(E, "pivot"))
    return result(pct(k, len(j)), rate_display(k, len(j)), len(j), wilson(k, len(j)), unit="%",
                  breakdown={"joined": rate_display(len(j), n_all, ci=False)}, cases=[e["id"] for e in j])


def m_pivot_novel_hits(E, S):
    """Entities found in the customer's telemetry that had never raised an alert."""
    p = [e for e in of(E, "pivot") if e["body"].get("novel_hits") is not None]
    v = sum(e["body"]["novel_hits"] for e in p)
    return result(v if p else None, f"{v} across {len(p)} investigations" if p else "no data yet", len(p),
                  unit="entities", cases=[e["id"] for e in p if e["body"]["novel_hits"]])


def m_pivot_noise_closed(E, S):
    """Alerts closed as background noise on a pivot's evidence chain."""
    p = [e for e in of(E, "pivot") if e["body"]["verdict"] == "background_noise"
         and e["body"].get("alerts_closed") is not None]
    v = sum(e["body"]["alerts_closed"] for e in p)
    return result(v if p else None, f"{v} alerts across {len(p)} operations" if p else "no data yet", len(p),
                  unit="alerts", cases=[e["id"] for e in p])


def m_pivot_lead(E, S):
    """Median hours from Terrace first seeing an operation to it first reaching the customer."""
    p = [e for e in of(E, "pivot") if e["body"].get("terrace_first_ts") and e["body"].get("our_first_ts")]
    xs = [hours(e["body"]["terrace_first_ts"], e["body"]["our_first_ts"]) for e in p]
    v = med(xs)
    return result(v, f"median {v:g} h over {len(p)} operations" if p else "no data yet", len(p), unit="h",
                  points={"strip": [round(x, 1) for x in xs]}, cases=[e["id"] for e in p])


ALL = list(PLAYBOOKS)

# (id, playbooks, name, measured_by, effort, fn)
KPIS = [
    ("b1.useful_rate", ["b1"], "Usefulness rating", "terrace", "none", m_useful_rate),
    ("b1.evidence_coverage", ["b1"], "Evidence coverage", "terrace", "none", m_evidence_coverage),
    ("b1.acceptance_delta", ["b1"], "Proposal acceptance, with vs without", "customer", "low", m_acceptance_delta),
    ("b1.block_effect", ["b1"], "Block effect", "shared", "low", m_block_effect),
    ("b1.false_positives", ["b1"], "False positives", "customer", "low", m_b1_false_positives),
    ("b2.newly_detected", ["b2"], "Newly detected", "terrace", "none", m_newly_detected),
    ("b2.newly_blockable", ["b2"], "Newly blockable", "terrace", "none", m_newly_blockable),
    ("b2.false_blocks", ["b2"], "False blocks", "customer", "low", m_false_blocks),
    ("b2.precision", ["b2"], "Confirmed true positives", "customer", "medium", m_b2_precision),
    ("b2.lead_time", ["b2"], "Lead time over other sources", "customer", "low", m_b2_lead),
    ("b2.stage", ["b2"], "Stage progress", "shared", "low", m_b2_stage),
    ("b3.attackers", ["b3"], "Attackers observed", "terrace", "none", m_b3_attackers),
    ("b3.campaigns", ["b3"], "Campaigns observed", "terrace", "none", m_b3_campaigns),
    ("b3.new_behaviours", ["b3"], "New behaviours", "shared", "low", m_b3_new_behaviours),
    ("b3.actions", ["b3"], "Actions taken", "customer", "low", m_b3_actions),
    ("b3.vulns", ["b3"], "Vulnerabilities found and fixed (stretch)", "customer", "high", m_b3_vulns),
    ("b3.lead_public", ["b3"], "Lead over public reports", "shared", "low", m_b3_lead_public),
    ("b4.flagged", ["b4a", "b4b"], "Devices / IPs flagged", "terrace", "none", m_b4_flagged),
    ("b4.campaigns", ["b4a", "b4b"], "Campaigns identified", "terrace", "none", m_b4_campaigns),
    ("b4.tier_precision", ["b4a", "b4b"], "Accuracy by tier", "customer", "medium", m_b4_precision),
    ("b4.miss_rate", ["b4a", "b4b"], "Miss rate (visible)", "customer", "medium", m_b4_miss),
    ("b4a.timeliness", ["b4a"], "Timeliness", "customer", "low", m_b4a_timeliness),
    ("b4a.scope", ["b4a"], "Devices found from one alert", "customer", "low", m_b4a_scope),
    ("b4b.lead_public", ["b4b"], "Lead time over public feeds", "customer", "low", m_b4b_lead),
    ("b4b.listings_avoided", ["b4b"], "Listings avoided", "shared", "low", m_b4b_avoided),
    ("b4b.time_to_action", ["b4b"], "Time to action", "customer", "low", m_b4b_action),
    ("pivot.depth", ALL, "Pivot depth", "customer", "none", m_pivot_depth),
    ("pivot.expansion", ALL, "Expansion per seed", "customer", "none", m_pivot_expansion),
    ("pivot.join_hit_rate", ALL, "Join-back hit rate", "customer", "none", m_pivot_join_hits),
    ("pivot.novel_hits", ALL, "Hits that never alerted", "customer", "none", m_pivot_novel_hits),
    ("pivot.noise_closed", ALL, "Noise closed with evidence", "customer", "low", m_pivot_noise_closed),
    ("pivot.lead_time", ALL, "Lead time to the customer's edge", "customer", "none", m_pivot_lead),
]
KPI_BY_ID = {k[0]: k for k in KPIS}

TARGET_RE = re.compile(r"(>=|<=|>|<)\s*([+-]?\d+(?:\.\d+)?)")


def parse_target(target):
    m = TARGET_RE.fullmatch(str(target).strip())
    return (m.group(1), float(m.group(2))) if m else None


def target_status(value, target, n=None, ci=None, min_n=10):
    """'too few' below min_n cases, or while the 95% CI still straddles the target."""
    if value is None or not target:
        return "pending" if target else "n/a"
    t = parse_target(target)
    if not t:
        return "n/a"
    op, num = t
    meets = {">=": lambda v: v >= num, "<=": lambda v: v <= num, ">": lambda v: v > num,
             "<": lambda v: v < num}[op]
    if n is not None and n < min_n:
        return "too few"
    if ci:
        lo, hi = meets(ci[0]), meets(ci[1])
        if lo != hi:
            return "too few"
        return "on track" if lo else "off track"
    return "on track" if meets(value) else "off track"


def selected_kpis(S):
    chosen = S.profile.get("kpis") or []
    if chosen:
        out = [(c, KPI_BY_ID[c["id"]]) for c in chosen if c.get("id") in KPI_BY_ID]
        if of(S.entries, "pivot"):  # recorded pivots are shown even when the agreement predates them
            ids = {c.get("id") for c in chosen}
            out += [({"id": k[0]}, k) for k in KPIS if k[0].startswith("pivot.") and k[0] not in ids]
        return out
    pbs = set(S.playbooks())
    return [({"id": k[0]}, k) for k in KPIS if pbs & set(k[1])]


def entries_upto(E, end):
    return [e for e in E if parse_ts(e["ts"]) < end]


def compute(S, until=None):
    E = S.entries if until is None else entries_upto(S.entries, until)
    start = S.run_start()
    weeks = list(range(1, 6))
    out = []
    buckets = []
    if start:
        ts = [parse_ts(e["ts"]) for e in E]  # parsed once, not per KPI per week
        for w in weeks:
            lo, hi = start + dt.timedelta(days=7 * (w - 1)), start + dt.timedelta(days=7 * w)
            if until and lo >= until:
                break
            buckets.append([e for e, t in zip(E, ts) if lo <= t < hi])
    for cfg, (kid, pbs, name, by, effort, fn) in selected_kpis(S):
        r = fn(E, S)
        weekly = []
        if start and r["unit"] != "stage":  # stage falls back to the profile's current stage, not a weekly value
            for sub in buckets:
                weekly.append(fn(sub, S)["value"] if sub else None)
        r.update(id=kid, name=name, measured_by=by, effort=effort, playbooks=pbs, weekly=weekly,
                 required=bool(cfg.get("required")), baseline=cfg.get("baseline", "not set"),
                 target=cfg.get("target", ""),
                 status=target_status(r["value"], cfg.get("target"), r["n"], r["ci"], S.setting("min_n", 10)))
        out.append(r)
    return out


# --- views ------------------------------------------------------------------------------------

def slot_status(S):
    latest = {}
    for e in of(S.entries, "slot_check"):
        s = e["body"]["slot"]
        if s not in latest or parse_ts(e["ts"]) > parse_ts(latest[s]["ts"]):
            latest[s] = e
    rows = []
    for name, b in S.profile.get("slots", {}).items():
        chk = latest.get(name)
        rows.append((name, b.get("rung", "unbound"), b.get("binding", ""),
                     (chk["body"]["result"] + " " + chk["ts"][:10]) if chk else "never checked"))
    return rows


def render_markdown(S, metrics, title):
    p = S.poc
    lines = [f"# {title}", ""]
    day = S.day_of(now_utc())
    lines.append(f"{p.get('customer', '?')} · POC `{p.get('id', '?')}` · "
                 f"{', '.join(PLAYBOOKS.get(x, x) for x in S.playbooks())} · "
                 f"run {p.get('run_start', '?')} → {p.get('run_end', '?')}"
                 + (f" · day {day}" if day and day > 0 else ""))
    lines += ["", "| KPI | measured by | result | baseline | target | status |", "|---|---|---|---|---|---|"]
    for m in metrics:
        req = " **(required)**" if m["required"] else ""
        lines.append(f"| {m['name']}{req} | {m['measured_by']} | {m['display']} | {m['baseline']} | "
                     f"{m['target'] or '—'} | {m['status']} |")
    for m in metrics:
        extra = [f"- {k}: {v}" for k, v in m["breakdown"].items()]
        if m["weekly"]:
            extra.append("- by week: " + ", ".join(f"W{i + 1} {'—' if v is None else v}"
                                                    for i, v in enumerate(m["weekly"])))
        if m["note"]:
            extra.append(f"- note: {m['note']}")
        if extra:
            lines += ["", f"**{m['name']}**", *extra]
    rows = slot_status(S)
    if rows:
        lines += ["", "## Slots", "", "| slot | rung | binding | last check |", "|---|---|---|---|"]
        lines += [f"| {a} | {b} | {c} | {d} |" for a, b, c, d in rows]
    excluded = len(S.raw) - len(S.entries) + len(S.bad_lines)
    if excluded:
        lines += ["", f"_{excluded} ledger entries excluded (superseded, invalid or unreadable); "
                      f"run `poc.py validate`._"]
    return "\n".join(lines) + "\n"


# --- dashboard --------------------------------------------------------------------------------

CASE_ROWS_MAX = 50  # dashboard rows per KPI; `view --cases` lists all
CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#14181f;--muted:#5b6472;--line:#dde1e7;--accent:#c46a10;
--accent2:#33507a;--good:#2f7d4f;--bad:#b23b3b;--warn:#8a6d1a}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#151b23;--ink:#e6e9ee;--muted:#9aa4b2;
--line:#2a313c;--accent:#f0a24a;--accent2:#8fb0de;--good:#5fbf86;--bad:#e07a7a;--warn:#d6b85a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}h1{font-size:22px;margin:0 0 4px}
h2{font-size:15px;margin:32px 0 12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.sub{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px}
.k{font-size:12px;color:var(--muted);display:flex;justify-content:space-between;gap:8px}
.v{font-size:22px;font-weight:600;margin:6px 0 2px;font-variant-numeric:tabular-nums}
.d{font-size:12.5px;color:var(--muted)}.pill{font-size:11px;padding:1px 7px;border-radius:9px;
border:1px solid var(--line);white-space:nowrap}.on{color:var(--good);border-color:var(--good)}
.off{color:var(--bad);border-color:var(--bad)}.req{color:var(--accent)}
svg{display:block;width:100%;height:auto}svg text{fill:var(--muted);font-size:11px}
.ax{stroke:var(--line)}.ln{stroke:var(--accent);fill:none;stroke-width:2}.dot{fill:var(--accent)}
.bar{fill:var(--accent)}.bar2{fill:var(--accent2)}.ci{stroke:var(--ink);stroke-width:1.5}
details{margin:6px 0}summary{cursor:pointer}table{border-collapse:collapse;width:100%;font-size:12.5px}
td,th{border-bottom:1px solid var(--line);padding:4px 6px;text-align:left;vertical-align:top}
code{font-size:12px}.wrap{overflow-x:auto}.chart svg{max-width:640px}
"""


def svg_line(values, w=240, h=70):
    pts = [(i, v) for i, v in enumerate(values) if v is not None]
    if not pts:
        return "<svg viewBox='0 0 240 70'><text x='4' y='38'>no weekly data yet</text></svg>"
    vmax = max(v for _, v in pts) or 1
    vmin = min(0, min(v for _, v in pts))
    n = max(len(values) - 1, 1)
    xy = [(12 + (w - 24) * i / n, h - 16 - (h - 28) * (v - vmin) / ((vmax - vmin) or 1)) for i, v in pts]
    path = " ".join(f"{'M' if j == 0 else 'L'}{x:.1f},{y:.1f}" for j, (x, y) in enumerate(xy))
    labels = "".join(f"<text x='{12 + (w - 24) * i / n:.1f}' y='{h - 2}' text-anchor='middle'>W{i + 1}</text>"
                     for i in range(len(values)))
    dots = "".join(f"<circle class='dot' cx='{x:.1f}' cy='{y:.1f}' r='2.5'/>" for x, y in xy)
    return (f"<svg viewBox='0 0 {w} {h}' role='img'><line class='ax' x1='12' x2='{w - 12}' y1='{h - 16}' "
            f"y2='{h - 16}'/><path class='ln' d='{path}'/>{dots}{labels}</svg>")


def svg_intervals(items, title):
    if not items:
        return ""
    rows = len(items)
    h = 26 * rows + 30
    out = [f"<svg viewBox='0 0 520 {h}' role='img' aria-label='{html.escape(title)}'>"]
    for x in (0, 25, 50, 75, 100):
        px = 130 + 3.6 * x
        out.append(f"<line class='ax' x1='{px}' x2='{px}' y1='6' y2='{h - 20}'/>"
                   f"<text x='{px}' y='{h - 6}' text-anchor='middle'>{x}%</text>")
    for i, (label, (p, ci, n)) in enumerate(items.items()):
        y = 18 + 26 * i
        out.append(f"<text x='0' y='{y + 4}'>{html.escape(label)} (n={n})</text>")
        if ci:
            out.append(f"<line class='ci' x1='{130 + 3.6 * ci[0]}' x2='{130 + 3.6 * ci[1]}' y1='{y}' y2='{y}'/>")
        if p is not None:
            out.append(f"<circle class='dot' cx='{130 + 3.6 * p}' cy='{y}' r='4'/>")
    return "".join(out) + "</svg>"


def svg_strip(xs, unit):
    if not xs:
        return "<svg viewBox='0 0 520 50'><text x='4' y='28'>no data yet</text></svg>"
    lo, hi = min(0, min(xs)), max(xs) or 1
    sx = lambda v: 20 + 480 * (v - lo) / ((hi - lo) or 1)
    out = ["<svg viewBox='0 0 520 60' role='img'>", "<line class='ax' x1='20' x2='500' y1='30' y2='30'/>"]
    for j, v in enumerate(sorted(xs)):
        out.append(f"<circle class='dot' cx='{sx(v):.1f}' cy='{30 + (j % 3 - 1) * 6}' r='3.5' opacity='.75'/>")
    m = statistics.median(xs)
    out.append(f"<line class='ci' x1='{sx(m):.1f}' x2='{sx(m):.1f}' y1='14' y2='46'/>")
    out.append(f"<text x='20' y='56'>{lo:g} {unit}</text><text x='500' y='56' text-anchor='end'>{hi:g} {unit}</text>")
    anchor = "end" if sx(m) > 440 else "start" if sx(m) < 80 else "middle"
    out.append(f"<text x='{sx(m):.1f}' y='10' text-anchor='{anchor}'>median {m:.1f}</text>")
    return "".join(out) + "</svg>"


def svg_arms(arms):
    out = ["<svg viewBox='0 0 520 90' role='img'>"]
    for i, (arm, cls) in enumerate((("terrace", "bar"), ("control", "bar2"))):
        a = arms.get(arm, {})
        r = a.get("rate")
        y = 12 + 34 * i
        label = "with Terrace" if arm == "terrace" else "without"
        out.append(f"<text x='0' y='{y + 14}'>{label} (n={a.get('n', 0)})</text>")
        if r is not None:
            out.append(f"<rect class='{cls}' x='120' y='{y}' width='{3.6 * r:.1f}' height='20' rx='2'/>"
                       f"<text x='{126 + 3.6 * r:.1f}' y='{y + 14}'>{r}%</text>")
    return "".join(out) + "</svg>"


def svg_timeline(tl, start):
    stages = ["advisory"] + [t[1] for t in tl]
    out = ["<svg viewBox='0 0 520 70' role='img'>",
           "<line class='ax' x1='10' x2='510' y1='30' y2='30'/>"]
    for i, s in enumerate(stages):
        x = 10 + 500 * i / max(len(stages) - 1, 1) if len(stages) > 1 else 10
        out.append(f"<circle class='dot' cx='{x:.1f}' cy='30' r='5'/>"
                   f"<text x='{x:.1f}' y='16' text-anchor='{'start' if i == 0 else 'middle' if i < len(stages) - 1 else 'end'}'>{html.escape(s)}</text>")
        if i:
            ts, _, who, w = tl[i - 1]
            out.append(f"<text x='{x:.1f}' y='52' text-anchor='{'middle' if i < len(stages) - 1 else 'end'}'>"
                       f"{html.escape(str(ts)[:10])} · {html.escape(who)} · w{w:g}</text>")
    return "".join(out) + "</svg>"


def render_dashboard(S, metrics):
    p = S.poc
    by_id = {e["id"]: e for e in S.entries}
    day = S.day_of(now_utc())
    h = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>",
         "<meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>POC ledger · {html.escape(str(p.get('customer', '')))}</title><style>{CSS}</style></head><body><main>",
         f"<h1>{html.escape(str(p.get('customer', 'POC')))}: Terrace POC</h1>",
         f"<div class='sub'>{html.escape(', '.join(PLAYBOOKS.get(x, x) for x in S.playbooks()))} · "
         f"run {html.escape(str(p.get('run_start', '?')))} → {html.escape(str(p.get('run_end', '?')))}"
         f"{f' · day {day} of 30' if day and day > 0 else ''} · built {iso(now_utc())} from "
         f"{len(S.entries)} ledger entries</div>",
         "<h2>KPIs</h2><div class='grid'>"]
    for m in metrics:
        cls = {"on track": "on", "off track": "off"}.get(m["status"], "")
        if m["unit"] == "stage":
            v = m["display"].split(" (")[0]
        else:
            v = "—" if m["value"] is None else f"{m['value']:g}{'' if m['unit'] in ('', 'count') else ' ' + m['unit']}"
        h.append(f"<div class='card'><div class='k'><span>{html.escape(m['name'])}"
                 f"{' <b class=req>required</b>' if m['required'] else ''}</span>"
                 f"<span class='pill {cls}'>{html.escape(m['status'])}</span></div>"
                 f"<div class='v'>{html.escape(v)}</div><div class='d'>{html.escape(m['display'])}</div>"
                 f"<div class='d'>baseline {html.escape(str(m['baseline']))} · target "
                 f"{html.escape(str(m['target'] or '—'))} · {html.escape(m['measured_by'])}</div>"
                 f"{svg_line(m['weekly']) if m['weekly'] else ''}</div>")
    h.append("</div>")
    mid = {m["id"]: m for m in metrics}
    if "b1.acceptance_delta" in mid and mid["b1.acceptance_delta"]["points"]:
        h += ["<h2>B1 · acceptance with and without Terrace</h2><div class='card chart'>",
              svg_arms(mid["b1.acceptance_delta"]["points"]["arms"]), "</div>"]
    for kid, title in (("b2.precision", "B2 · precision at each confidence point"),
                       ("b4.tier_precision", "B4 · precision by tier")):
        if kid in mid and mid[kid]["points"]:
            h += [f"<h2>{title} (95% CI)</h2><div class='card chart'>",
                  svg_intervals(mid[kid]["points"]["intervals"], title), "</div>"]
    for kid, title, unit in (("b2.lead_time", "B2 · lead time over other sources", "days"),
                             ("b4a.timeliness", "B4A · lead over the next tool", "h"),
                             ("b4b.lead_public", "B4B · lead over public feeds", "h"),
                             ("b3.lead_public", "B3 · lead over public reports", "days")):
        if kid in mid and mid[kid]["points"]:
            h += [f"<h2>{title}</h2><div class='card chart'>", svg_strip(mid[kid]["points"]["strip"], unit), "</div>"]
    if "b2.stage" in mid:
        h += ["<h2>B2 · stages and approvals</h2><div class='card chart'>",
              svg_timeline(mid["b2.stage"]["points"]["timeline"], S.run_start()), "</div>"]
    h.append("<h2>Cases behind each number</h2>")
    for m in metrics:
        cs = [by_id[c] for c in m["cases"] if c in by_id]
        if not cs:
            continue
        total = len(cs)
        cs = sorted(cs, key=lambda e: parse_ts(e["ts"]), reverse=True)[:CASE_ROWS_MAX]
        rows = "".join(
            f"<tr><td>{html.escape(e['ts'][:16])}</td><td>{html.escape(e['kind'])}</td>"
            f"<td>{html.escape(str(e.get('case') or ''))}</td>"
            f"<td><code>{html.escape(json.dumps(e['body'], separators=(', ', ': ')))}</code></td>"
            f"<td>{html.escape(', '.join(e.get('query_ids') or []))}</td></tr>" for e in cs)
        more = (f"<p class='d'>{total - len(cs)} more not shown; list all with "
                f"<code>poc.py view --cases {html.escape(m['id'])}</code></p>" if total > len(cs) else "")
        h.append(f"<details class='card'><summary>{html.escape(m['name'])} · {total} entries</summary>"
                 f"<div class='wrap'><table><tr><th>time</th><th>kind</th><th>case</th><th>body</th>"
                 f"<th>query ids</th></tr>{rows}</table></div>{more}</details>")
    h.append("</main></body></html>")
    return "".join(h)


# --- day plan ---------------------------------------------------------------------------------

def find_dayplan(skill):
    base = os.path.dirname(os.path.dirname(SCRIPT_DIR))  # installed: the skills dir; repo: skills/terrace-poc/core
    for cand in (os.path.join(base, skill, "dayplan.json"),
                 os.path.join(os.path.dirname(base), "playbooks", skill, "dayplan.json"),
                 os.path.join(os.path.dirname(base), "core", skill, "dayplan.json")):
        if os.path.exists(cand):
            return cand
    return None


def day_matches(spec, day, is_checkin, after_run):
    spec = str(spec)
    if spec == "readout":
        return after_run
    if after_run:
        return False
    if spec == "*":
        return day >= 1
    if spec == "weekly":
        return day >= 1 and is_checkin
    if "-" in spec:
        a, b = spec.split("-")
        return int(a) <= day <= int(b)
    return int(spec) == day if spec.lstrip("-").isdigit() else False


def today_tasks(S, today):
    day = S.day_of(today)
    if day is None:
        return None, []
    run_days = S.setting("run_days", 30)
    after = day > run_days
    weekday = S.setting("checkin_weekday", None)
    is_checkin = (today.strftime("%a").lower()[:3] == weekday.lower()[:3]) if weekday else (day >= 1 and day % 7 == 0)
    plan_day = 0 if day < 1 else day  # every pre-run day uses the "0" entries
    skills = ["poc-today"] + sorted({PLAYBOOK_SKILL[p] for p in S.playbooks() if p in PLAYBOOK_SKILL})
    tasks = []
    for sk in skills:
        path = find_dayplan(sk)
        if not path:
            continue
        with open(path, encoding="utf-8") as f:
            plan = json.load(f)
        for t in plan.get("tasks", []):
            if t.get("playbooks") and not set(t["playbooks"]) & set(S.playbooks()):
                continue
            if any(day_matches(s, plan_day, is_checkin, after) for s in str(t["days"]).split(",")):
                tasks.append({**t, "from": sk})
    return day, tasks


# --- commands ---------------------------------------------------------------------------------

def cmd_kinds(S, a):
    for k, (pbs, fields, doc) in KINDS.items():
        if a.playbook and a.playbook not in pbs:
            continue
        print(f"{k}  [{', '.join(pbs)}]\n    {doc}\n    body: {', '.join(fields)}")


def cmd_kpis(S, a):
    for kid, pbs, name, by, effort, fn in KPIS:
        if a.playbook and a.playbook not in pbs:
            continue
        doc = (fn.__doc__ or "").strip()
        print(f"{kid:24} {name}  [measured by {by}, effort {effort}]" + (f"  {doc}" if doc else ""))


def arg_text(s):
    """Undo the surrogate escapes a non-UTF-8 locale puts on UTF-8 command-line bytes."""
    if s is None:
        return s
    try:
        return s.encode("utf-8", "surrogateescape").decode("utf-8")
    except UnicodeError:
        return s


def cmd_append(S, a):
    try:
        body = json.loads(arg_text(a.body))
    except json.JSONDecodeError as ex:
        sys.exit(f"--body is not JSON: {ex}")
    e = {"id": str(uuid.uuid4()), "ts": a.ts or iso(now_utc()), "playbook": a.playbook, "kind": a.kind,
         "case": arg_text(a.case), "query_ids": a.query_id or [], "by": arg_text(a.by), "body": body}
    if a.supersedes:
        e["supersedes"] = a.supersedes
    if a.kind == "stage_approval" and not a.human_approved:
        sys.exit("stage_approval records a person's approval. Re-run with --human-approved only after the "
                 "named approver has signed off this step in writing, and put that sign-off in approval_ref.")
    errs = validate_entry(e)
    if a.supersedes and a.supersedes not in {x.get("id") for x in S.raw}:
        errs.append(f"--supersedes {a.supersedes}: no ledger entry has that id")
    if errs:
        sys.exit("not appended:\n  " + "\n  ".join(errs))
    os.makedirs(S.dir, exist_ok=True)
    with open(S.ledger_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(e, separators=(",", ":")) + "\n")
    print(e["id"])


TRUE = {"true", "1", "yes", "y"}


def cmd_traffic(S, a):
    """Check one day of the customer's traffic sources against the POC feed.

    The CSV has a header with ip, requests, in_feed and optionally
    existing_controls_flagged; one row per source (repeats are summed). Sources the
    feed did not list are remembered in unknown_sources.json, so a later day on
    which the feed lists one records it as newly_blockable.
    """
    try:
        day = parse_ts(a.day + "T00:00:00Z")
    except (ValueError, TypeError):
        sys.exit("--day must be YYYY-MM-DD")
    day_ts = iso(day)
    if any(e["body"]["day"] == day_ts for e in of(S.entries, "traffic_day")):
        sys.exit(f"{a.day} is already recorded; correct it with append --supersedes, not a second run")
    point = S.profile.get("stage", {}).get("b2", {}).get("confidence_point")
    if not point:
        sys.exit("profile.stage.b2.confidence_point is not set; run poc-connect to refresh the profile")
    rows = {}
    with open(a.file, newline="", encoding="utf-8") as f:
        for n, r in enumerate(csv.DictReader(f), 2):
            ip = (r.get("ip") or "").strip()
            if not ip or r.get("in_feed") is None:
                sys.exit(f"{a.file} line {n}: needs ip, requests and in_feed columns")
            try:
                req = int(r.get("requests") or 0)
            except ValueError:
                sys.exit(f"{a.file} line {n}: requests must be an integer")
            cur = rows.setdefault(ip, {"requests": 0, "in_feed": False, "flagged": False})
            cur["requests"] += req
            cur["in_feed"] |= r["in_feed"].strip().lower() in TRUE
            cur["flagged"] |= (r.get("existing_controls_flagged") or "").strip().lower() in TRUE
    upath = os.path.join(S.dir, "unknown_sources.json")
    unknown = {}
    if os.path.exists(upath):
        with open(upath, encoding="utf-8") as f:
            unknown = json.load(f)
    noon = iso(day + dt.timedelta(hours=12))  # buckets every entry into the traffic's own week
    base = {"ts": noon, "playbook": "b2", "case": None, "query_ids": a.query_id or [], "by": "agent"}
    new, nu, nb_count = [], 0, 0
    for ip in sorted(rows):
        r = rows[ip]
        if r["in_feed"]:
            new.append({**base, "kind": "advisory_flag", "body": {
                "source_ip": ip, "requests": r["requests"], "existing_controls_flagged": r["flagged"],
                "confidence_point": point}})
            if ip in unknown:
                u = unknown.pop(ip)
                new.append({**base, "kind": "newly_blockable", "body": {
                    "source_ip": ip, "unknown_since": u["first"], "blockable_ts": day_ts,
                    "requests_while_unknown": u["requests"]}})
                nb_count += 1
        elif ip in unknown:
            unknown[ip]["requests"] += r["requests"]
        else:
            unknown[ip] = {"first": day_ts, "requests": r["requests"]}
            nu += 1
    unk = [r for r in rows.values() if not r["in_feed"]]
    new.append({**base, "kind": "traffic_day", "body": {
        "day": day_ts, "sources": len(rows), "requests": sum(r["requests"] for r in rows.values()),
        "unknown_sources": len(unk), "unknown_requests": sum(r["requests"] for r in unk),
        "new_unknown_sources": nu}})
    for e in new:
        e["id"] = str(uuid.uuid4())
        errs = validate_entry(e)
        if errs:
            sys.exit("not appended:\n  " + "\n  ".join(errs))
    os.makedirs(S.dir, exist_ok=True)
    with open(S.ledger_path, "a", encoding="utf-8") as f:
        f.writelines(json.dumps(e, separators=(",", ":")) + "\n" for e in new)
    tmp = upath + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(unknown, f, separators=(",", ":"))
    os.replace(tmp, upath)
    print(f"{a.day}: {len(rows)} sources, {len(rows) - len(unk)} in the feed, {len(unk)} not "
          f"({nu} first seen today); {nb_count} newly blockable")


def cmd_validate(S, a):
    problems = []
    if not S.profile:
        problems.append(f"no profile at {S.profile_path}")
    else:
        for k in ("poc", "playbooks"):
            if k not in S.profile:
                problems.append(f"profile: missing {k}")
        for k in ("id", "customer", "run_start", "run_end"):
            if not S.poc.get(k):
                problems.append(f"profile: missing poc.{k}")
        for p in S.playbooks():
            if p not in PLAYBOOKS:
                problems.append(f"profile: unknown playbook {p}")
        for c in S.profile.get("kpis", []):
            if c.get("id") not in KPI_BY_ID:
                problems.append(f"profile: unknown KPI id {c.get('id')} (see `poc.py kpis`)")
            if c.get("target") and not parse_target(c["target"]):
                problems.append(f"profile: KPI {c.get('id')} target {c['target']!r} must be an operator and a "
                                f"number, such as '>=70' or '<=2'")
        for name, b in S.profile.get("slots", {}).items():
            if name not in SLOTS:
                problems.append(f"profile: unknown slot {name}")
            if b.get("rung", "unbound") not in RUNGS:
                problems.append(f"profile: slot {name} rung must be one of {RUNGS}")
        need = {s for s, pbs in SLOTS.items() if set(pbs) & set(S.playbooks())}
        for s in sorted(need - set(S.profile.get("slots", {}))):
            problems.append(f"profile: slot {s} is needed by this POC but not in profile.slots (run poc-connecr)")
        problems += [f"profile: {p}" for p in b4_filter_problems(b4_filters(S))]
    for n, err in S.bad_lines:
        problems.append(f"ledger line {n}: not JSON ({err})")
    ids = {e.get("id") for e in S.raw}
    for e in S.raw:
        for err in validate_entry(e):
            problems.append(f"ledger {e.get('id', '?')[:8]}: {err}")
        if e.get("supersedes") and e["supersedes"] not in ids:
            problems.append(f"ledger {e.get('id', '?')[:8]}: supersedes {e['supersedes']}, which is not in the ledger")
    if problems:
        print("\n".join(problems))
        sys.exit(1)
    print(f"ok: profile valid, {len(S.raw)} ledger entries valid")


def cmd_metrics(S, a):
    print(json.dumps(compute(S), indent=2, default=str))


def cmd_view(S, a):
    if a.cases:
        return view_cases(S, a)
    print(render_markdown(S, compute(S), "POC ledger"), end="")


def view_cases(S, a):
    m = next((m for m in compute(S) if m["id"] == a.cases), None)
    if m is None:
        sys.exit(f"unknown or unselected KPI: {a.cases}")
    by_id = {e["id"]: e for e in S.entries}
    cs = sorted((by_id[c] for c in m["cases"] if c in by_id), key=lambda e: parse_ts(e["ts"]), reverse=True)
    rows = [{"id": e["id"], "ts": e["ts"], "kind": e["kind"], "case": e.get("case"),
             "query_ids": e.get("query_ids") or []} for e in cs]
    if a.json:
        print(json.dumps(rows, indent=2))
    for r in ([] if a.json else rows):
        print("\t".join([r["id"], r["ts"], r["kind"], r["case"] or "", ",".join(r["query_ids"])]))


def cmd_dashboard(S, a):
    out = a.out or os.path.join(S.dir, "dashboard.html")
    with open(out, "w", encoding="utf-8") as f:
        f.write(render_dashboard(S, compute(S)))
    print(out)


def cmd_snapshot(S, a):
    start = S.run_start()
    if not start:
        sys.exit("profile has no poc.run_start")
    week = a.week or max(1, S.week_of(iso(now_utc())))
    end = start + dt.timedelta(days=7 * week)
    md = render_markdown(S, compute(S, until=end), f"Week {week} snapshot (customer half)")
    wk = [e for e in S.entries if start + dt.timedelta(days=7 * (week - 1)) <= parse_ts(e["ts"]) < end]
    md += f"\n## This week\n\n{len(wk)} ledger entries recorded in week {week}.\n"
    md += "\n## Cases worth reviewing\n\n<!-- poc-snapshot: the agent adds 1-3 cases here -->\n"
    d = os.path.join(S.dir, "snapshots")
    os.makedirs(d, exist_ok=True)
    out = os.path.join(d, f"week-{week}.md")
    with open(out, "w", encoding="utf-8") as f:
        f.write(md)
    print(out)


def cmd_today(S, a):
    today = parse_ts(a.date) if a.date else now_utc()
    day, tasks = today_tasks(S, today)
    if day is None:
        sys.exit("profile has no poc.run_start; run poc-connect first")
    run_days = S.setting("run_days", 30)
    phase = "connect (before the run)" if day < 1 else "readout" if day > run_days else f"run day {day} of {run_days}"
    print(f"{today.date()} · {phase}")
    st = S.profile.get("stage", {}).get("b2")
    if st:
        print(f"B2 stage: {st.get('current', 'advisory')} (weight {st.get('weight', 0)}). "
              "Any step up needs the named approver's written sign-off.")
    if not tasks:
        print("No scheduled tasks today. Record anything that happened with poc-ledger.")
    for t in tasks:
        print(f"\n- [{t['from']}] {t['title']}  (owner: {t.get('owner', 'agent')})")
        if t.get("do"):
            print(f"  {t['do']}")
        if t.get("records"):
            print(f"  records: {', '.join(t['records'])}")


def cmd_flags(S, a):
    if a.filter:
        named = {f["name"]: f for f in b4_filters(S)}
        if a.filter not in named:
            sys.exit(f"no filter named {a.filter!r} in settings.b4_filters (have: {sorted(named) or 'none'})")
        f = named[a.filter]
    else:
        f = {"name": "ad hoc", "tiers": a.tier or B4_TIERS,
             **{"min_" + k: getattr(a, "min_" + k) for k in B4_FREQ}}
    problems = b4_filter_problems([f])
    if problems:
        sys.exit("\n".join(problems))
    ips = b4_ips(S.entries)
    rows = sorted((ip, s) for ip, s in ips.items() if b4_matches(s, f))
    rows.sort(key=lambda r: B4_TIERS.index(r[1]["tier"]))
    if a.json:
        print(json.dumps([{"ip": ip, **s} for ip, s in rows], indent=2))
        return
    fmt = lambda v: "—" if v is None else str(v)
    print(f"{len(rows)} of {len(ips)} flagged IPs match {f['name']!r}")
    for ip, s in rows:
        print(f"{ip:40} {s['tier']:7} sightings {fmt(s['sightings']):>6}  days {fmt(s['days']):>4}  "
              f"sensors {fmt(s['sensors']):>4}")


def cmd_slots(S, a):
    for name, rung, binding, chk in slot_status(S):
        print(f"{name:22} {rung:8} {chk:18} {binding}")
    need = {s for s, pbs in SLOTS.items() if set(pbs) & set(S.playbooks())}
    missing = sorted(need - set(S.profile.get("slots", {})))
    if missing:
        print("unbound (needed): " + ", ".join(missing))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dir", default=os.environ.get("TERRACE_POC_DIR", "terrace-poc"),
                    help="state directory (default ./terrace-poc or $TERRACE_POC_DIR)")
    sp = ap.add_subparsers(dest="cmd", required=True)
    for name in ("kinds", "kpis"):
        p = sp.add_parser(name, help=f"list ledger {name}" if name == "kinds" else "list KPI ids")
        p.add_argument("--playbook")
    p = sp.add_parser("append", help="validate and append one ledger entry; prints its id")
    p.add_argument("--playbook", required=True)
    p.add_argument("--kind", required=True)
    p.add_argument("--body", required=True, help="JSON object")
    p.add_argument("--case", help="customer alert/case/ticket reference")
    p.add_argument("--query-id", action="append", help="Terrace query_id behind this entry (repeatable)")
    p.add_argument("--by", default="agent", help="who recorded it: agent, or a person's name")
    p.add_argument("--ts", help="entry time, default now (ISO-8601)")
    p.add_argument("--supersedes", help="id of an earlier entry this one corrects")
    p.add_argument("--human-approved", action="store_true", help=argparse.SUPPRESS)
    sp.add_parser("validate", help="check profile and every ledger line")
    sp.add_parser("metrics", help="KPI results as JSON")
    p = sp.add_parser("view", help="KPI results as markdown")
    p.add_argument("--cases", metavar="KPI_ID", help="list every entry behind one KPI, newest first")
    p.add_argument("--json", action="store_true", help="with --cases: JSON output")
    p = sp.add_parser("dashboard", help="write the self-contained HTML dashboard")
    p.add_argument("--out")
    p = sp.add_parser("snapshot", help="write snapshots/week-N.md")
    p.add_argument("--week", type=int)
    p = sp.add_parser("today", help="today's tasks from the day plans")
    p.add_argument("--date", help="pretend today is this date (YYYY-MM-DD)")
    sp.add_parser("slots", help="slot bindings, rungs and last checks")
    p = sp.add_parser("traffic", help="B2: record one day of traffic sources checked against the POC feed")
    p.add_argument("--day", required=True, help="the traffic's day (YYYY-MM-DD)")
    p.add_argument("--file", required=True, help="CSV: ip, requests, in_feed[, existing_controls_flagged]")
    p.add_argument("--query-id", action="append", help="pull_feed query_id(s) behind the in_feed column")
    p = sp.add_parser("flags", help="B4 flagged IPs matching a severity and frequency filter")
    p.add_argument("--filter", help="name of a filter in settings.b4_filters")
    p.add_argument("--tier", action="append", choices=B4_TIERS, help="tier to include (repeatable; default all)")
    for k in B4_FREQ:
        p.add_argument("--min-" + k, type=int, dest="min_" + k)
    p.add_argument("--json", action="store_true")
    a = ap.parse_args()
    S = State(a.dir)
    globals()["cmd_" + a.cmd](S, a)


if __name__ == "__main__":
    main()
