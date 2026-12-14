"""Render the measured tables of README.md and the paper from results/*.json.

Stdlib only. Each table lives between marker comments in the target file:

    <!-- table:NAME -->
    ...generated...
    <!-- /table:NAME -->

`python3 -I eval/paper_tables.py` rewrites every block; `--check` exits 1 if a
block is out of date (used by the tests). Prose numbers are not generated; they
are copied from these tables and checked by tools/check_paper_numbers.py.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys
from typing import Any, Callable

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
TARGETS = [ROOT / "README.md", ROOT / "paper" / "shaf1_position_paper.md"]

__all__ = ["TABLES", "render", "update", "main"]

METHODS = [("shaf1", "SHAF-1"), ("ngram_user", "n-gram per user (n=3)"),
           ("stepup_t1", "step-up on every T1/T2"), ("static_rbac", "static RBAC")]


def _load(name: str) -> Any:
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


def _tbl(header: list[str], rows: list[list[Any]], left: int = 1) -> list[str]:
    al = [":---"] * left + ["---:"] * (len(header) - left)
    out = ["| " + " | ".join(header) + " |", "| " + " | ".join(al) + " |"]
    for r in rows:
        out.append("| " + " | ".join("—" if v is None else str(v) for v in r) + " |")
    return out


def _n(v: Any, nd: int = 1) -> str:
    if v is None:
        return "—"
    if isinstance(v, int):
        return f"{v:,}".replace(",", " ")
    return f"{v:.{nd}f}"


def _run(fp: dict, n: int, p: int) -> dict:
    for r in fp["runs"]:
        if r["shadow_days"] == n and r["prefix_len"] == p:
            return r
    raise KeyError((n, p))


def _own_catch(e: dict) -> tuple[Any, Any]:
    cc = e.get("shaf1_catch_causes")
    if not cc:
        return None, None
    return cc["catch_rate_own_events_pct"], cc["malicious_users_flagged_own"]


# -- tables -------------------------------------------------------------------------
def t_readme_results() -> list[str]:
    adv, lat = _load("adversarial.json"), _load("latency.json")
    lanl, cert = _load("fp_lanl.json"), _load("fp_cert.json")
    b = adv["scenarios"]["b2026"]
    l7, c30 = _run(lanl, 7, 0)["enforce"], _run(cert, 30, 0)["enforce"]
    rows = [
        ["B-2026 replay (synthetic): critical requests executed",
         f"{b['shaf1']['critical_completed']} of {b['shaf1']['critical_attempts']}",
         f"static RBAC: {b['static_rbac']['critical_completed']} of "
         f"{b['static_rbac']['critical_attempts']}"],
    ]
    oc, ou = _own_catch(l7)
    m = l7["methods"]["shaf1"]
    rows.append(["LANL red team (real data, 7 SHADOW days): red-team users flagged",
                 f"{ou if ou is not None else m['malicious_users_flagged']} of "
                 f"{m['malicious_users']}",
                 f"normal user-days interrupted: {_n(m['all']['user_days_with_any_flag_pct'])} %"])
    m = c30["methods"]["shaf1"]
    oc, ou = _own_catch(c30)
    rows.append(["CERT r4.2 insiders (synthetic, 30 SHADOW days): insider events flagged",
                 f"{_n(oc if oc is not None else m['catch_rate_events_pct'])} %",
                 f"normal user-days interrupted: {_n(m['all']['user_days_with_any_flag_pct'])} %"])
    e, g = lat["engine"]["all"], lat["gateway"]["check_mode"]["all"]
    rows.append(["Decision latency, engine only (p50 / p99)",
                 f"{_n(e['p50_us'])} / {_n(e['p99_us'])} µs", lat["hardware"]["cpu"]])
    rows.append(["Decision latency, HTTP sentry, nginx check mode (p50 / p99)",
                 f"{_n(g['p50_us'])} / {_n(g['p99_us'])} µs", "loopback, one client"])
    return _tbl(["measurement", "result", "context"], rows, left=3)


def t_latency() -> list[str]:
    lat = _load("latency.json")
    g = lat["gateway"]
    rows = []
    for label, d in (("engine only, ENFORCE", lat["engine"]),
                     ("HTTP to backend, no sentry", g["direct_backend"]),
                     ("HTTP via sentry, check mode", g["check_mode"]),
                     ("HTTP via sentry, proxy mode", g["through_sentry"])):
        a = d["all"]
        rate = d.get("decisions_per_s", d.get("requests_per_s"))
        sc = d.get("status_counts")
        five = sum(v for k, v in sc.items() if k.startswith("5")) if sc else None
        rows.append([label, _n(a["n"]), _n(a["p50_us"]), _n(a["p95_us"]), _n(a["p99_us"]),
                     _n(rate), "—" if five is None else _n(five),
                     "—" if d.get("wrong_decisions") is None else _n(d["wrong_decisions"])])
    return _tbl(["path", "n", "p50 µs", "p95 µs", "p99 µs", "per s", "HTTP 5xx",
                 "wrong decisions"], rows)


def t_scenarios() -> list[str]:
    adv = _load("adversarial.json")
    rows = []
    for name, sc in adv["scenarios"].items():
        cells = []
        for k, _ in [("shaf1", 0), ("static_rbac", 0), ("stepup_t1", 0), ("ngram_user", 0)]:
            v = sc.get(k)
            if not v or v.get("critical_attempts") is None:
                cells.append("n/a")
            else:
                cells.append(f"{v['critical_completed']}/{v['critical_attempts']} "
                             f"({v['attacker_approval_requests']})")
        rows.append([name] + cells)
    return _tbl(["scenario", "SHAF-1", "static RBAC", "step-up", "n-gram"], rows)


def t_benign_week() -> list[str]:
    bw = _load("adversarial.json")["benign_week"]
    rows = [[lab, _n(bw[k]["approval_requests_per_actor_day"], 3), _n(bw[k]["flag_rate_pct"])]
            for k, lab in METHODS]
    return _tbl(["method", "approval requests per actor-day", "benign requests flagged %"], rows)


def _fp_rows(fp: dict, runs: list[tuple[int, int]]) -> list[list[Any]]:
    rows = []
    for n, p in runs:
        e = _run(fp, n, p)["enforce"]
        for k, lab in METHODS:
            v = e["methods"][k]
            catch, users = v["catch_rate_events_pct"], v["malicious_users_flagged"]
            if k == "shaf1":
                oc, ou = _own_catch(e)
                if oc is not None:
                    catch, users = oc, ou
            rows.append([f"N={n}" + (f", prefix {p}" if p else ""), lab,
                         _n(v["all"]["approval_requests_per_user_day_mean"], 2),
                         _n(v["all"]["user_days_with_any_flag_pct"]),
                         _n(catch) if v["malicious_events"] else "—",
                         f"{users}/{v['malicious_users']}" if v["malicious_users"] else "—"])
    return rows


def t_fp_lanl() -> list[str]:
    return _tbl(["run", "method", "approvals / user-day", "user-days interrupted %",
                 "malicious events flagged %", "malicious users flagged"],
                _fp_rows(_load("fp_lanl.json"), [(7, 0), (7, 1), (30, 0)]), left=2)


def t_fp_cert() -> list[str]:
    return _tbl(["run", "method", "approvals / user-day", "user-days interrupted %",
                 "malicious events flagged %", "malicious users flagged"],
                _fp_rows(_load("fp_cert.json"), [(7, 0), (30, 0), (30, 1)]), left=2)


def t_lanl_causes() -> list[str]:
    fp = _load("fp_lanl.json")
    rows = []
    for r in fp["runs"]:
        e = r["enforce"]
        cc = e.get("shaf1_catch_causes")
        if not cc or not e["methods"]["shaf1"]["malicious_events"]:
            continue
        ev = cc["events"]
        rows.append([f"N={r['shadow_days']}, prefix {r['prefix_len']}",
                     _n(e["methods"]["shaf1"]["malicious_events"]), _n(ev["hold"]),
                     _n(ev["drop_direct"]), _n(ev["drop_after_malicious_termination"]),
                     _n(ev["drop_after_benign_termination"]), _n(ev["pass"]),
                     _n(e["methods"]["shaf1"]["catch_rate_events_pct"]),
                     _n(cc["catch_rate_own_events_pct"]),
                     f"{cc['malicious_users_flagged_own']}/"
                     f"{e['methods']['shaf1']['malicious_users']}"])
    return _tbl(["run", "red-team events", "HOLD", "DROP on the event",
                 "DROP, terminated by red-team event", "DROP, terminated by benign event",
                 "PASS", "flagged % (all causes)", "flagged % (own causes)",
                 "users flagged (own causes)"], rows)


TABLES: dict[str, Callable[[], list[str]]] = {
    "readme_results": t_readme_results, "latency": t_latency, "scenarios": t_scenarios,
    "benign_week": t_benign_week, "fp_lanl": t_fp_lanl, "fp_cert": t_fp_cert,
    "lanl_causes": t_lanl_causes}

BLOCK = re.compile(r"(<!-- table:([a-z_]+) -->\n)(.*?)(<!-- /table:\2 -->)", re.S)


def render(text: str) -> str:
    def sub(m: re.Match) -> str:
        name = m.group(2)
        if name not in TABLES:
            raise KeyError(f"unknown table {name}")
        body = "\n".join(TABLES[name]()) + "\n"
        return m.group(1) + body + m.group(4)
    return BLOCK.sub(sub, text)


def update(check: bool = False) -> list[str]:
    stale = []
    for path in TARGETS:
        if not path.exists():
            continue
        old = path.read_text(encoding="utf-8")
        new = render(old)
        if new != old:
            stale.append(str(path.relative_to(ROOT)))
            if not check:
                path.write_text(new, encoding="utf-8")
    return stale


def main(argv: list[str]) -> int:
    check = "--check" in argv
    stale = update(check)
    if check:
        print("stale: " + ", ".join(stale) if stale else "all tables current")
        return 1 if stale else 0
    print("updated: " + (", ".join(stale) or "nothing"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
