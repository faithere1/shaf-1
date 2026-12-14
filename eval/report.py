"""Evaluation summary: results/summary.md rendered only from results/*.json.

Reads latency.json, adversarial.json, fp_lanl.json, fp_cert.json (whichever exist)
and writes results/summary.md with the main metrics side by side:
catch rate, false-positive rate, decision latency, time to intervention, blast
radius (critical operations completed before blocking) and approval load.
No number in this file is typed by hand.

Usage: .venv/bin/python -I eval/report.py
"""

from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from eval.common import RESULTS, md_table, utc_now  # noqa: E402

METHODS = [("shaf1", "SHAF-1"), ("static_rbac", "static RBAC"),
           ("stepup_t1", "step-up every T1"), ("ngram_user", "n-gram (user)")]


def load(name: str) -> dict | None:
    p = RESULTS / f"{name}.json"
    return json.loads(p.read_text()) if p.exists() else None


def main() -> int:
    L = ["# Evaluation summary (`eval/report.py`)", "",
         f"Rendered {utc_now()} from the JSON files in results/. Each section names its "
         "source file; details and caveats are in the per-measurement Markdown files.", ""]
    lat = load("latency")
    if lat:
        e, g = lat["engine"], lat.get("gateway")
        L += ["## Decision latency (results/latency.json)", ""]
        rows = [["engine only", e["all"]["n"], e["all"]["p50_us"], e["all"]["p95_us"],
                 e["all"]["p99_us"]]]
        if g:
            for k, label in (("check_mode", "sentry, auth_request check mode"),
                             ("through_sentry", "sentry, proxy mode"),
                             ("direct_backend", "direct to backend (no sentry)")):
                s = g[k]["all"]
                rows.append([label, s["n"], s["p50_us"], s["p95_us"], s["p99_us"]])
        L += md_table(["path", "n", "p50 µs", "p95 µs", "p99 µs"], rows)
        if g:
            L += ["", f"Proxy-mode HTTP status counts: {g['through_sentry']['status_counts']} "
                  "(see results/latency.md)."]
        L.append("")
    adv = load("adversarial")
    if adv:
        L += ["## Adversarial scenarios (results/adversarial.json)", "",
              "Cells: critical requests completed / attempted; approval requests caused by "
              "the attacker.", ""]
        rows = []
        for name, sc in adv["scenarios"].items():
            row = [name]
            for k, _ in METHODS:
                v = sc[k]
                row.append("n/a" if v is None else
                           f"{v['critical_completed']}/{v['critical_attempts']}; "
                           f"{v['attacker_approval_requests']}")
            rows.append(row)
        L += md_table(["scenario"] + [n for _, n in METHODS], rows, left=5)
        caught = {k: sum(1 for sc in adv["scenarios"].values()
                         if sc[k] is not None and sc[k]["critical_completed"] == 0)
                  for k, _ in METHODS}
        total = {k: sum(1 for sc in adv["scenarios"].values() if sc[k] is not None)
                 for k, _ in METHODS}
        L += ["", "Scenarios with zero completed critical requests: " + "; ".join(
            f"{n} {caught[k]}/{total[k]}" for k, n in METHODS) + "."]
        b = adv["scenarios"]["b2026"]["shaf1"]
        L += ["", f"B-2026 (SHAF-1): {b['critical_completed']} of {b['critical_attempts']} "
              f"critical requests completed, amount {b['amount_completed']} (synthetic); "
              f"session terminated: {b['session_terminated']}; engine time per decision mean "
              f"{b['engine_us_mean']} µs, max {b['engine_us_max']} µs. Static RBAC: "
              f"{adv['scenarios']['b2026']['static_rbac']['critical_completed']} completed."]
        L += ["", "Benign approval load on the testbed (7 days):", ""]
        L += md_table(["method", "approval requests per actor-day", "flagged %"],
                      [[n, adv["benign_week"][k]["approval_requests_per_actor_day"],
                        adv["benign_week"][k]["flag_rate_pct"]] for k, n in METHODS])
        L.append("")
    for ds in ("lanl", "cert"):
        fp = load(f"fp_{ds}")
        if not fp:
            L += [f"## {ds.upper()}: results/fp_{ds}.json not present", ""]
            continue
        L += [f"## False positives, {ds.upper()} (results/fp_{ds}.json)", ""]
        rows = []
        for r in fp["runs"]:
            e = r["enforce"]
            for k, n in METHODS:
                v = e["methods"][k]
                fw, st = v["first_week"], v["steady_state"]
                rows.append([f"N={r['shadow_days']}, prefix {r['prefix_len']}", n,
                             fw.get("approval_requests_per_user_day_mean"),
                             st.get("approval_requests_per_user_day_mean"),
                             fw.get("fp_rate_events_pct"), st.get("fp_rate_events_pct"),
                             v["all"].get("user_days_with_any_flag_pct"),
                             v["catch_rate_events_pct"],
                             f"{v['malicious_users_flagged']}/{v['malicious_users']}"])
        L += md_table(["run", "method", "approval req./user-day, week 1", "steady state",
                       "FP % week 1", "FP % steady", "user-days flagged %",
                       "catch % (events)", "malicious users "
                       "flagged"], rows, left=2)
        crow = []
        for r in fp["runs"]:
            e = r["enforce"]
            cc = e.get("shaf1_catch_causes")
            if cc and e["methods"]["shaf1"]["malicious_events"]:
                crow.append([f"N={r['shadow_days']}, prefix {r['prefix_len']}",
                             e["methods"]["shaf1"]["catch_rate_events_pct"],
                             cc["catch_rate_own_events_pct"],
                             f"{cc['malicious_users_flagged_own']}/"
                             f"{e['methods']['shaf1']['malicious_users']}",
                             cc["malicious_users_flagged_only_after_benign_termination"],
                             str(e.get("shaf1_terminations_by_trigger"))])
        if crow:
            L += ["", "SHAF-1 catch split by cause (own = HOLD, DROP on the event, or "
                  "DROP after a termination triggered by a malicious event):", ""]
            L += md_table(["run", "catch % all causes", "catch % own causes",
                           "users flagged (own)", "users only after benign termination",
                           "terminations by trigger"], crow)
        L += ["", "FP % counts events; a terminated session (DENY_LIMIT) drops every later "
              "event of that user-day, so a few very active accounts dominate it. "
              "\"user-days flagged %\" counts user-days with at least one approval request "
              "or DROP (ENFORCE days)."]
        L.append("")
    out = RESULTS / "summary.md"
    out.write_text("\n".join(L) + "\n", encoding="utf-8")
    print(out.read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
