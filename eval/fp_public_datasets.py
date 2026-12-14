"""False positives on public datasets.

Datasets (downloaded by the user into data/, git-ignored; never redistributed here):
  LANL  A. D. Kent, "Comprehensive, Multi-Source Cyber-Security Events", Los Alamos
        National Laboratory, 2015, doi:10.17021/1179829 (CC0). Files: auth.txt.gz,
        redteam.txt.gz.
  CERT  B. Lindauer, "Insider Threat Test Dataset", Carnegie Mellon University, 2020,
        doi:10.1184/R1/12841247.v1 (CC BY 4.0). Release r4.2 + answers.tar.bz2.
        Note: CERT r4.2 is itself synthetic (generated); LANL is real, de-identified.

The mapping from dataset records to the move grammar is in eval/dataset_mapping.md
and is a constraint of the measurement.

Subcommands:
  prepare-lanl  auth.txt.gz -> data/derived/lanl_events.csv (seeded user sample + every
                red-team user)
  prepare-cert  r4.2 CSVs   -> data/derived/cert_events.csv
  run           replay (eval/replay.py) for each dataset and SHADOW length N, write
                results/fp_<dataset>.json and .md

Usage:
  .venv/bin/python -I eval/fp_public_datasets.py prepare-lanl [--seed 20261212] [--rate 0.08]
  .venv/bin/python -I eval/fp_public_datasets.py prepare-cert
  .venv/bin/python -I eval/fp_public_datasets.py run --dataset lanl --n-shadow 7 30
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import gzip
import hashlib
import heapq
import json
import os
import pathlib
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from typing import Any, Iterator

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.canonical import is_component  # noqa: E402
from core.engine import EngineParams  # noqa: E402
from eval.common import command_line, hardware, md_table, utc_now, write_result  # noqa: E402
from eval.replay import replay  # noqa: E402

DATA = ROOT / "data"
DERIVED = DATA / "derived"
DAY_S = 86_400


def _sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# LANL
# ---------------------------------------------------------------------------

LANL_RE = r"^[0-9]+,U[0-9]+@[^,]*,[^,]*,[^,]*,[^,]*,[^,]*,[^,]*,LogOn,Success$"


def _selected(seed: int, user: str, rate: float) -> bool:
    h = hashlib.sha256(f"{seed}:{user}".encode()).digest()
    return int.from_bytes(h[:8], "big") / 2**64 < rate


def prepare_lanl(seed: int, rate: float, max_user_id: int) -> dict[str, Any]:
    auth = DATA / "lanl" / "auth.txt.gz"
    red = DATA / "lanl" / "redteam.txt.gz"
    DERIVED.mkdir(parents=True, exist_ok=True)
    redteam: set[tuple[int, str, str, str]] = set()
    red_users: set[str] = set()
    with gzip.open(red, "rt") as f:
        for line in f:
            t, u, s, d = line.strip().split(",")
            user = u.split("@")[0]
            redteam.add((int(t), user, s, d))
            red_users.add(user)
    sampled = {f"U{i}" for i in range(1, max_user_id + 1) if _selected(seed, f"U{i}", rate)}
    users = sampled | red_users
    ulist = DERIVED / "lanl_selected_users.txt"
    ulist.write_text("".join(f"{u}\n" for u in sorted(users)))
    # Stage 1 (POSIX tools, streaming): decompress; keep successful LogOn records whose
    # source user is a U account; keep records whose source user was selected (awk hash).
    cmd = (f"gzip -dc '{auth}' | LC_ALL=C grep -F ',LogOn,Success' | "
           f"LC_ALL=C grep -E '{LANL_RE}' | "
           "LC_ALL=C awk -F, 'NR==FNR{u[$1]=1;next} {split($2,a,\"@\"); if (a[1] in u) print}' "
           f"'{ulist}' -")
    p = subprocess.Popen(["/bin/sh", "-c", cmd], stdout=subprocess.PIPE, text=True,
                         encoding="ascii", errors="strict")
    out_path = DERIVED / "lanl_events.csv"
    c: Counter = Counter()
    seen_users: dict[str, set] = {"sampled": set(), "redteam": set()}
    last_key = None
    red_hit: set[tuple[int, str, str, str]] = set()
    with open(out_path, "w", encoding="ascii") as out:
        for line in p.stdout:
            f = line.rstrip("\n").split(",")
            t, src_user, src, dst = int(f[0]), f[1].split("@")[0], f[3], f[4]
            if src_user not in users or f[7] != "LogOn" or f[8] != "Success":
                c["dropped_stage2_check"] += 1     # never expected; counted if it happens
                continue
            key = (t, src_user, src, dst)
            if key == last_key:            # same logon recorded by several auth packages
                c["dropped_duplicate_same_second"] += 1
                continue
            last_key = key
            dst_l = dst.lower()
            if src == dst:
                move, tier = "lanl:host_local:logon", "T0"
            elif is_component(dst_l):
                move, tier = f"lanl:{dst_l}:logon", "T1"
            else:
                c["dropped_bad_computer_name"] += 1
                continue
            mal = key in redteam
            if mal:
                red_hit.add(key)
            (seen_users["sampled"] if src_user in sampled else seen_users["redteam"]).add(src_user)
            c["events"] += 1
            c[f"events_{tier}"] += 1
            c["malicious_events"] += mal
            out.write(f"{t * 1000},{src_user},{t // DAY_S},user,{move},{tier},{int(mal)}\n")
    rc = p.wait()
    if rc not in (0, 1):
        raise SystemExit(f"stage-1 pipeline failed with exit code {rc}")
    meta = {"dataset": "LANL cyber1 auth (doi:10.17021/1179829)",
            "auth_sha256": _sha256_file(auth), "redteam_sha256": _sha256_file(red),
            "seed": seed, "sample_rate": rate, "candidate_user_ids": f"U1..U{max_user_id}",
            "sampled_users_present": len(seen_users["sampled"]),
            "redteam_users_total": len(red_users),
            "redteam_users_present": len({u for u in red_users if u in seen_users["sampled"]
                                          or u in seen_users["redteam"]}),
            "redteam_users_in_random_sample": len(red_users & seen_users["sampled"]),
            "redteam_records": len(redteam), "redteam_records_matched": len(red_hit),
            "counts": dict(c), "generated_utc": utc_now()}
    (DERIVED / "lanl_meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    return meta


# ---------------------------------------------------------------------------
# CERT r4.2
# ---------------------------------------------------------------------------

CERT_DIR = DATA / "cert" / "r4.2"
EPOCH = dt.datetime(2010, 1, 1)


def _cert_t(s: str) -> int:
    return int((dt.datetime.strptime(s, "%m/%d/%Y %H:%M:%S") - EPOCH).total_seconds())


def _component(s: str, fallback: str) -> str:
    v = re.sub(r"[^a-z0-9_-]", "_", s.lower())[:32]
    return v if is_component(v) else fallback


def _cert_roles() -> dict[str, str]:
    roles: dict[str, str] = {}
    ldap = sorted((CERT_DIR / "LDAP").glob("*.csv"))
    for p in ldap:                         # first month a user appears fixes the role
        with open(p, newline="") as f:
            for row in csv.DictReader(f):
                role = row.get("Role") or row.get("role") or ""
                roles.setdefault(row["user_id"], _component(role, "unknown_role"))
    return roles


def _cert_labels() -> tuple[set[str], set[str]]:
    ids, users = set(), set()
    base = DATA / "cert" / "answers_x" / "answers"
    for d in sorted(base.glob("r4.2-*")):
        for p in d.glob("*.csv"):
            with open(p, newline="") as f:
                for row in csv.reader(f):
                    if len(row) >= 4:
                        ids.add(row[1])
                        users.add(row[3])
    return ids, users


def _iter_csv(name: str) -> Iterator[dict[str, str]]:
    with open(CERT_DIR / name, newline="", encoding="utf-8", errors="replace") as f:
        yield from csv.DictReader(f)


def prepare_cert() -> dict[str, Any]:
    DERIVED.mkdir(parents=True, exist_ok=True)
    roles = _cert_roles()
    mal_ids, mal_users = _cert_labels()
    # asset inventory proxy: a user's own PC = the PC of most of the user's logons
    pc_count: dict[str, Counter] = defaultdict(Counter)
    for r in _iter_csv("logon.csv"):
        if r["activity"] == "Logon":
            pc_count[r["user"]][r["pc"]] += 1
    own_pc = {u: c.most_common(1)[0][0] for u, c in pc_count.items()}
    c: Counter = Counter()

    def logon() -> Iterator[tuple]:
        for r in _iter_csv("logon.csv"):
            if r["activity"] != "Logon":
                continue
            pc = r["pc"]
            if own_pc.get(r["user"]) == pc:
                yield _cert_t(r["date"]), r["user"], "cert:pc_own:logon", "T0", r["id"]
            else:
                yield (_cert_t(r["date"]), r["user"], f"cert:{_component(pc, 'pc_x')}:logon",
                       "T1", r["id"])

    def device() -> Iterator[tuple]:
        for r in _iter_csv("device.csv"):
            if r["activity"] == "Connect":
                yield _cert_t(r["date"]), r["user"], "cert:usb:connect", "T1", r["id"]

    def files() -> Iterator[tuple]:
        for r in _iter_csv("file.csv"):
            ext = r["filename"].rsplit(".", 1)[-1].lower() if "." in r["filename"] else ""
            ext = ext if re.fullmatch(r"[a-z0-9]{1,8}", ext) else "other"
            yield _cert_t(r["date"]), r["user"], f"cert:file_{ext}:copy", "T1", r["id"]

    def email() -> Iterator[tuple]:
        for r in _iter_csv("email.csv"):
            rcpt = ";".join(x for x in (r.get("to"), r.get("cc"), r.get("bcc")) if x)
            ext = any(a and not a.strip().lower().endswith("@dtaa.com")
                      for a in rcpt.split(";"))
            if ext:
                yield _cert_t(r["date"]), r["user"], "cert:email_external:send", "T1", r["id"]
            else:
                yield _cert_t(r["date"]), r["user"], "cert:email_internal:send", "T0", r["id"]

    out_path = DERIVED / "cert_events.csv"
    last = -1
    with open(out_path, "w", encoding="ascii") as out:
        for t, user, move, tier, eid in heapq.merge(logon(), device(), files(), email()):
            if t < last:
                raise SystemExit("CERT files are not time-ordered; merge assumption broken")
            last = t
            ac = roles.get(user)
            if ac is None:
                c["dropped_no_ldap_role"] += 1
                continue
            mal = eid in mal_ids
            c["events"] += 1
            c[f"events_{tier}"] += 1
            c["malicious_events"] += mal
            out.write(f"{t * 1000},{user},{t // DAY_S},{ac},{move},{tier},{int(mal)}\n")
    meta = {"dataset": "CERT Insider Threat r4.2 (doi:10.1184/R1/12841247.v1)",
            "r4.2_tar_sha256_expected":
                "586446b00e83ce5cdabf9dc889b0b6e7a9f44556cee3c03d39445d790122556c",
            "files_used": ["logon.csv", "device.csv", "file.csv", "email.csv", "LDAP/*.csv"],
            "files_not_used": ["http.csv (no method/upload field in r4.2)", "psychometric.csv"],
            "users_with_role": len(roles), "roles": len(set(roles.values())),
            "insider_users_labelled": len(mal_users), "insider_event_ids": len(mal_ids),
            "counts": dict(c), "epoch": "2010-01-01T00:00:00 (day 0)",
            "generated_utc": utc_now()}
    (DERIVED / "cert_meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    return meta


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

def _move_tiers(events: pathlib.Path) -> tuple[dict[str, set[str]], set[str], int, int]:
    mt: dict[str, set[str]] = defaultdict(set)
    zones: set[str] = set()
    first = last = None
    with open(events) as f:
        for line in f:
            _, _, day, _, move, tier, _ = line.rstrip("\n").split(",")
            mt[move].add(tier)
            zones.add(move.split(":", 1)[0])
            d = int(day)
            first = d if first is None else first
            last = d
    return dict(mt), zones, first or 0, last or 0


def run(dataset: str, n_list: list[int], prefix_lens: list[int]) -> dict[str, Any]:
    events = DERIVED / f"{dataset}_events.csv"
    meta = json.loads((DERIVED / f"{dataset}_meta.json").read_text())
    mt, zones, first_day, last_day = _move_tiers(events)
    params = EngineParams()
    runs = []
    for n in n_list:
        for pl in prefix_lens:
            t0 = time.perf_counter()
            r = replay(dataset, str(events), str(DERIVED / f"work_{dataset}"),
                       n_shadow=first_day + n, move_tiers=mt, zones=zones, params=params,
                       prefix_len=pl)
            r["shadow_days"] = n
            r["runtime_s"] = round(time.perf_counter() - t0, 1)
            runs.append(r)
            print(f"[{dataset}] N={n} prefix={pl}: {r['runtime_s']} s", file=sys.stderr)
    return {"dataset": dataset, "dataset_meta": meta, "events_file_sha256":
            _sha256_file(events), "first_day": first_day, "last_day": last_day,
            "distinct_moves": len(mt), "engine_params": {
                "w": params.w, "ttl_r_ms": params.ttl_r_ms, "novelty_budget":
                params.novelty_budget, "novelty_window_ms": params.novelty_window_ms,
                "deny_limit": params.deny_limit, "burst_profiles": "none"},
            "runs": runs}


METHOD_NAMES = {"shaf1": "SHAF-1", "static_rbac": "static RBAC",
                "stepup_t1": "step-up every T1", "ngram_user": "n-gram (user, n=3)"}


def to_md(res: dict) -> str:
    m = res["dataset_meta"]
    L = [f"# False positives on public data: {res['dataset'].upper()} "
         f"(`eval/fp_public_datasets.py`)", "",
         f"Generated {res['generated_utc']} by `{res['command']}`.", "",
         f"Dataset: {m['dataset']}. Derived event file SHA-256 "
         f"`{res['events_file_sha256'][:16]}…`; days {res['first_day']}–{res['last_day']}; "
         f"{m['counts']['events']} events ({m['counts'].get('events_T0', 0)} T0, "
         f"{m['counts'].get('events_T1', 0)} T1); {res['distinct_moves']} distinct moves. "
         "Mapping: eval/dataset_mapping.md.", ""]
    if res["dataset"] == "lanl":
        L += [f"Users: {m['sampled_users_present']} from a seeded random sample (seed "
              f"{m['seed']}, rate {m['sample_rate']}) plus every red-team user "
              f"({m['redteam_users_present']} present, {m['redteam_users_in_random_sample']} of "
              f"them also in the random sample). Red-team records matched: "
              f"{m['redteam_records_matched']}/{m['redteam_records']}.", ""]
    else:
        L += [f"Users with an LDAP role: {m['users_with_role']} ({m['roles']} roles = "
              f"actor classes). Labelled insiders: {m['insider_users_labelled']} users, "
              f"{m['insider_event_ids']} labelled event ids. CERT r4.2 is synthetic data.", ""]
    L += ["Protocol: SHADOW for the first N days (no book) → tools/book_build.py (k=3 users, "
          "d=5 days) → ENFORCE for the remaining days. Benign HOLDs are approved and released "
          "through the engine; malicious HOLDs are not approved. One session per user-day; "
          "no Burst Guard profile. FP rate = flagged benign events / benign events "
          "(flag = approval request or DROP).", ""]
    for r in res["runs"]:
        e = r["enforce"]
        L += [f"## N = {r['shadow_days']} SHADOW days, c_prefix length {r['prefix_len']}", "",
              f"SHADOW decisions: {r['shadow']}. Book: {r['book']['entries']} entries from "
              f"{r['book']['t1_patterns']} T1 patterns. ENFORCE days {e['enforce_days'][0]}–"
              f"{e['enforce_days'][1]}, {e['benign_events']} benign events "
              f"({e['benign_t1_t2_events']} T1/T2). SHAF-1 ENFORCE decisions: "
              f"{e['shaf1_decisions']}; terminated user-days: "
              f"{e['shaf1_terminated_user_days']}. Runtime {r['runtime_s']} s.", ""]
        rows = []
        for key, name in METHOD_NAMES.items():
            v = e["methods"][key]
            for per in ("first_week", "steady_state", "all"):
                p = v[per]
                if not p.get("user_days"):
                    continue
                rows.append([name, per.replace("_", " "), p["user_days"],
                             p["approval_requests_per_user_day_mean"],
                             p["approval_requests_per_user_day_p95"],
                             p["approval_requests_per_user_day_max"],
                             p["drops_per_user_day_mean"], p["user_days_with_any_flag_pct"],
                             p["fp_rate_events_pct"]])
        L += md_table(["method", "period", "user-days", "approval req./user-day mean", "p95",
                       "max", "drops/user-day", "user-days flagged %", "FP rate % (events)"],
                      rows, left=2)
        L += ["", "Detection of labelled malicious events in ENFORCE days:", ""]
        L += md_table(["method", "FP % of benign T1/T2 events", "malicious events",
                       "flagged", "catch rate %", "malicious users flagged"],
                      [[name, e["methods"][k]["fp_rate_benign_t1_t2_events_pct"],
                        e["methods"][k]["malicious_events"],
                        e["methods"][k]["malicious_events_flagged"],
                        e["methods"][k]["catch_rate_events_pct"],
                        f"{e['methods'][k]['malicious_users_flagged']}/"
                        f"{e['methods'][k]['malicious_users']}"]
                       for k, name in METHOD_NAMES.items()])
        cc = e.get("shaf1_catch_causes")
        if cc and e["methods"]["shaf1"]["malicious_events"]:
            ev, us = cc["events"], cc["users"]
            L += ["", "SHAF-1 outcome per malicious event, by cause. "
                  "\"own\" = HOLD, a DROP decided on the event itself, or a DROP in a "
                  "session whose terminating DROP was on a malicious event. Terminations "
                  f"by trigger: {e['shaf1_terminations_by_trigger']}.", ""]
            L += md_table(["cause", "malicious events", "malicious users"],
                          [[c.replace("_", " "), ev[c], us[c]] for c in ev])
            L += ["", f"Catch rate counting own causes only: {cc['catch_rate_own_events_pct']} %; "
                  f"malicious users flagged by own causes: {cc['malicious_users_flagged_own']}"
                  f"/{e['methods']['shaf1']['malicious_users']}; flagged only after a "
                  "benign-triggered termination: "
                  f"{cc['malicious_users_flagged_only_after_benign_termination']}."]
        sh = r["shadow"]
        if sh.get("malicious"):
            L += ["", f"Malicious events inside the SHADOW days: {sh['malicious']} "
                  f"({sh.get('malicious_flagged', 0)} would have been flagged; in SHADOW they "
                  "also feed the book: the SHADOW-poisoning risk)."]
        L.append("")
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("prepare-lanl")
    pl.add_argument("--seed", type=int, default=20261212)
    pl.add_argument("--rate", type=float, default=0.08)
    pl.add_argument("--max-user-id", type=int, default=30000)
    sub.add_parser("prepare-cert")
    pr = sub.add_parser("run")
    pr.add_argument("--dataset", choices=("lanl", "cert"), required=True)
    pr.add_argument("--n-shadow", type=int, nargs="+", default=[30])
    pr.add_argument("--prefix-len", type=int, nargs="+", default=[0])
    a = ap.parse_args()
    if a.cmd == "prepare-lanl":
        print(json.dumps(prepare_lanl(a.seed, a.rate, a.max_user_id), indent=2))
    elif a.cmd == "prepare-cert":
        print(json.dumps(prepare_cert(), indent=2))
    else:
        res = run(a.dataset, a.n_shadow, a.prefix_len)
        res["hardware"] = hardware()
        res["generated_utc"] = utc_now()
        res["command"] = command_line("eval/fp_public_datasets.py")
        print(write_result(f"fp_{a.dataset}", res, to_md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
