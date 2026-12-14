"""Dataset replay through the reference engine: SHADOW -> book -> ENFORCE.

A dataset adapter produces a time-ordered event file (CSV, one event per line):

    t_ms,user,day,actor_class,move,tier,malicious

Replay protocol (identical for every dataset):
  1. SHADOW: days < N. Engine in SHADOW mode, no book. Every decision is written
     to a JSON-lines SHADOW log in the gateway's record format plus `t`, `day`,
     `user` (tools/book_build.py input). `move`/`tier` are the adapter's mapping of
     the event, also when the engine returned early (terminated session).
  2. Book: tools/book_build.py builds the candidate book from that log (§10.4
     defaults k=3 users, d=5 days). The candidate is loaded through
     core.book.parse_book (the same checks as a signed book, minus the signature).
  3. ENFORCE: days >= N. Engine with the book, TEST mode (the ENFORCE decision
     procedure with UNSAFE_TEST_HMAC approval tokens; a fresh random key
     per run). A HOLD on a benign event is approved by a simulated approver and
     the request is released (§11.5); a HOLD on a labelled malicious event is not
     approved. Every approval goes through Engine.submit_approval + release.
  4. Baselines on the same ENFORCE events: static RBAC, step-up on every T1/T2,
     n-gram (Forrest-style) per user trained on the SHADOW days.

Session: one session per (user, day). Burst Guard: no profile (no approved
profile exists for these classes; §8.2 "a class with no profile has no limit").
"""

from __future__ import annotations

import base64
import json
import pathlib
import secrets
import statistics
import sys
from collections import defaultdict
from typing import Any, Iterable, Iterator

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import canonical as cn  # noqa: E402
from core.book import parse_book  # noqa: E402
from core.engine import Engine, EngineParams  # noqa: E402
from core.oob import (UNSAFE_TEST_HMAC, Approver, ApproverRegistry,  # noqa: E402
                      test_hmac_sign)
from eval.baselines import NGram, stepup_needs_approval  # noqa: E402
from tools.book_build import BookBuilder, book_bytes  # noqa: E402

__all__ = ["read_events", "SimApprover", "shadow_pass", "enforce_and_baselines",
           "replay", "WALL_BASE", "CATCH_CAUSES"]

WALL_BASE = 1_796_000_000          # simulated wall clock (Unix s) at t = 0, for token iat/exp
ISSUER = "https://idp.replay.invalid"


def read_events(path: str | pathlib.Path, day_lo: int = 0, day_hi: int = 1 << 30
                ) -> Iterator[tuple[int, str, int, str, str, str, bool]]:
    with open(path, "r", encoding="ascii") as f:
        for line in f:
            t, user, day, ac, move, tier, mal = line.rstrip("\n").split(",")
            d = int(day)
            if d < day_lo:
                continue
            if d >= day_hi:
                break
            yield int(t), user, d, ac, move, tier, mal == "1"


class SimApprover:
    """Approver for replays: a fresh random UNSAFE_TEST_HMAC key per run (TEST mode)."""

    NAME = "sim_approver"

    def __init__(self, zones: Iterable[str]) -> None:
        self.key = secrets.token_bytes(32)
        self.kid = "sim_approver#" + secrets.token_hex(4)
        self.registry = ApproverRegistry((Approver(self.kid, self.NAME, UNSAFE_TEST_HMAC,
                                                   self.key, frozenset(cn.TIERS),
                                                   frozenset(zones)),))

    def approve(self, eng: Engine, cid: str, t: int) -> bool:
        ch = eng.challenge(cid)
        now = WALL_BASE + t // 1000
        tok = {"ver": 1, "alg": UNSAFE_TEST_HMAC, "kid": self.kid, "cid": cid,
               "sid": ch.sid.hex(), "state_digest": ch.state_digest.hex(), "move": ch.move,
               "action_digest": ch.action_digest.hex(), "nonce": secrets.token_hex(16),
               "iat": now, "exp": now + 60, "approver": self.NAME}
        tok["sig"] = base64.b64encode(test_hmac_sign(self.key, cn.token_bytes(tok))).decode()
        return eng.submit_approval(json.dumps(tok).encode(), t, now).accepted


def _sid(dataset: str, user: str, day: int) -> bytes:
    return cn.sid(ISSUER, f"{dataset}/{user}/{day}")


# ---------------------------------------------------------------------------
# 1. SHADOW pass
# ---------------------------------------------------------------------------

def shadow_pass(dataset: str, events_path: str, n_shadow: int, log_path: str,
                params: EngineParams, ngram_n: int) -> dict[str, Any]:
    eng = Engine(routes=None, book=None, params=params, mode="SHADOW")
    counts: dict[str, int] = defaultdict(int)
    ngram = NGram(ngram_n)
    with open(log_path, "w", encoding="utf-8") as log:
        for t, user, day, ac, move, tier, mal in read_events(events_path, 0, n_shadow):
            sid = _sid(dataset, user, day)
            d = eng.decide_mapped(sid, ac, move, tier, t, route_id=f"r_{tier.lower()}",
                                 principal="u_" + user)
            counts[d.decision] += 1
            counts["events"] += 1
            counts["malicious"] += mal
            counts["malicious_flagged"] += mal and d.decision != "PASS"
            log.write(json.dumps({"ev": "decision", "t": t, "day": day, "user": user,
                                  "sid": sid.hex(), "actor_class": ac, "decision": d.decision,
                                  "gateway": d.gateway, "error": d.error, "move": move,
                                  "tier": tier, "book_entry_id": d.book_entry_id},
                                 separators=(",", ":")) + "\n")
            ngram.train(user, (user, day), move)
    ngram.reset_sequences()
    return {"counts": dict(counts), "ngram": ngram}


# ---------------------------------------------------------------------------
# 2. Book
# ---------------------------------------------------------------------------

def build_book_from_log(log_path: str, move_tiers: dict[str, set[str]], params: EngineParams,
                        *, min_users: int, min_days: int, prefix_len: int,
                        out_path: str) -> tuple[Any, dict[str, Any]]:
    b = BookBuilder(w=params.w, ttl_r_ms=params.ttl_r_ms, max_r=params.max_r,
                    prefix_len=prefix_len)
    with open(log_path, "rb") as f:
        for line in f:
            b.feed(json.loads(line))
    entries = b.entries(min_users=min_users, min_days=min_days, added_by="eval_replay",
                        added_at="1970-01-01T00:00:00Z")
    data = book_bytes({"version": 1, "entries": entries})
    pathlib.Path(out_path).write_bytes(data)
    book = parse_book(data, move_tiers, params.w)   # loader checks (§10.2 minus signature)
    st = b.stats()
    st["entries"] = len(entries)
    return book, st


# ---------------------------------------------------------------------------
# 3. ENFORCE pass + 4. baselines (one pass over the ENFORCE events)
# ---------------------------------------------------------------------------

class _Acc:
    """Per-method accumulator over ENFORCE events."""

    def __init__(self) -> None:
        self.per_ud: dict[tuple[str, int], list[int]] = defaultdict(lambda: [0, 0, 0])
        # [approval requests on benign events, drops on benign events, benign events]
        self.flag_benign = self.flag_benign_t12 = 0
        self.mal = self.mal_flagged = 0
        self.mal_users: set[str] = set()
        self.mal_users_flagged: set[str] = set()

    def add(self, user: str, day: int, tier: str, mal: bool, request: bool, drop: bool) -> None:
        if mal:
            self.mal += 1
            self.mal_users.add(user)
            if request or drop:
                self.mal_flagged += 1
                self.mal_users_flagged.add(user)
            return
        u = self.per_ud[(user, day)]
        u[2] += 1
        if request:
            u[0] += 1
        if drop:
            u[1] += 1
        if request or drop:
            self.flag_benign += 1
            self.flag_benign_t12 += tier != "T0"


def _period_metrics(acc: _Acc, days: range, benign_events: int, benign_t12: int,
                    users_filter: set[str] | None) -> dict[str, Any]:
    reqs, drops, flagged_ud, n_ud, ev, fl = [], [], 0, 0, 0, 0
    for (user, day), (r, d, e) in acc.per_ud.items():
        if day not in days or (users_filter is not None and user not in users_filter):
            continue
        n_ud += 1
        reqs.append(r)
        drops.append(d)
        flagged_ud += (r + d) > 0
        ev += e
        fl += r + d
    if not n_ud:
        return {"user_days": 0}
    reqs.sort()
    drops.sort()

    def q(xs, p):
        return xs[min(len(xs) - 1, max(0, int(round(p / 100 * len(xs))) - 1))]
    return {"user_days": n_ud, "benign_events": ev,
            "approval_requests_per_user_day_mean": round(statistics.fmean(reqs), 4),
            "approval_requests_per_user_day_p50": q(reqs, 50),
            "approval_requests_per_user_day_p95": q(reqs, 95),
            "approval_requests_per_user_day_max": reqs[-1],
            "drops_per_user_day_mean": round(statistics.fmean(drops), 4),
            "user_days_with_any_flag_pct": round(100 * flagged_ud / n_ud, 3),
            "fp_rate_events_pct": round(100 * fl / ev, 4) if ev else None}


CATCH_CAUSES = ("hold", "drop_direct", "drop_after_malicious_termination",
                "drop_after_benign_termination", "pass")
OWN_CAUSES = ("hold", "drop_direct", "drop_after_malicious_termination")


def _catch_cause(d: Any, term_trigger: str | None) -> str:
    """Classify SHAF-1's outcome on one malicious event.

    hold: HOLD on the event itself; drop_direct: a DROP decided on the event itself
    (Novelty Budget, Burst Guard, ...); drop_after_*_termination: E_SESSION_TERMINATED,
    split by whether the terminating DROP was on a malicious or a benign event.
    A session terminated by a benign event may still have counted earlier malicious
    denials in `denied_count`; the split names the trigger, not every contribution.
    """
    if d.decision == "PASS":
        return "pass"
    if d.decision == "HOLD":
        return "hold"
    if d.error == "E_SESSION_TERMINATED":
        return ("drop_after_malicious_termination" if term_trigger == "malicious"
                else "drop_after_benign_termination")
    return "drop_direct"


def _cause_summary(causes: dict[str, int], users: dict[str, set[str]]) -> dict[str, Any]:
    total = sum(causes.values())
    own_users = set().union(*(users[c] for c in OWN_CAUSES))
    only_benign = users["drop_after_benign_termination"] - own_users
    own_events = sum(causes[c] for c in OWN_CAUSES)
    return {"events": {c: causes.get(c, 0) for c in CATCH_CAUSES},
            "users": {c: len(users[c]) for c in CATCH_CAUSES},
            "catch_rate_own_events_pct": round(100 * own_events / total, 2) if total else None,
            "malicious_users_flagged_own": len(own_users),
            "malicious_users_flagged_only_after_benign_termination": len(only_benign)}


def enforce_and_baselines(dataset: str, events_path: str, n_shadow: int, book: Any,
                          params: EngineParams, zones: set[str], ngram: NGram,
                          first_week_days: int = 7) -> dict[str, Any]:
    appr = SimApprover(zones)
    eng = Engine(routes=None, book=book, params=params, mode="TEST", approvers=appr.registry)
    methods = {m: _Acc() for m in ("shaf1", "static_rbac", "stepup_t1", "ngram_user")}
    sc: dict[str, int] = defaultdict(int)
    terminated_ud: set[tuple[str, int]] = set()
    # what triggered each terminated session (the event whose DROP terminated it)
    term_cause: dict[tuple[str, int], str] = {}
    causes: dict[str, int] = defaultdict(int)         # SHAF-1 outcome per malicious event
    users_by_cause: dict[str, set[str]] = defaultdict(set)
    last_day = n_shadow
    benign = benign_t12 = 0
    for t, user, day, ac, move, tier, mal in read_events(events_path, n_shadow):
        last_day = max(last_day, day)
        sid = _sid(dataset, user, day)
        d = eng.decide_mapped(sid, ac, move, tier, t, route_id=f"r_{tier.lower()}",
                                 principal="u_" + user)
        sc[d.decision] += 1
        request = drop = False
        if d.decision == "HOLD":
            request = True
            if not mal:
                ok = appr.approve(eng, d.cid, t)
                r = eng.release_mapped(sid, ac, d.cid, move, tier, t, route_id=f"r_{tier.lower()}") \
                    if ok else None
                sc["approved"] += ok
                sc["released_pass"] += r is not None and r.decision == "PASS"
                sc["release_failed"] += r is None or r.decision != "PASS"
            else:
                sc["malicious_hold_rejected"] += 1
        elif d.decision == "DROP":
            drop = True
            sc["drop_" + str(d.error)] += 1
            if d.terminate_session:
                terminated_ud.add((user, day))
                term_cause.setdefault((user, day), "malicious" if mal else "benign")
        if mal:
            cause = _catch_cause(d, term_cause.get((user, day)))
            causes[cause] += 1
            users_by_cause[cause].add(user)
        methods["shaf1"].add(user, day, tier, mal, request, drop)
        # baselines
        methods["static_rbac"].add(user, day, tier, mal, False, False)
        methods["stepup_t1"].add(user, day, tier, mal, stepup_needs_approval(tier), False)
        methods["ngram_user"].add(user, day, tier, mal,
                                  ngram.anomalous(user, (user, day), move), False)
        if not mal:
            benign += 1
            benign_t12 += tier != "T0"
    fw = range(n_shadow, n_shadow + first_week_days)
    st = range(n_shadow + first_week_days, last_day + 1)
    allr = range(n_shadow, last_day + 1)
    out: dict[str, Any] = {"enforce_days": [n_shadow, last_day], "benign_events": benign,
                           "benign_t1_t2_events": benign_t12,
                           "shaf1_decisions": dict(sc),
                           "shaf1_terminated_user_days": len(terminated_ud),
                           "shaf1_terminations_by_trigger": {
                               k: sum(1 for v in term_cause.values() if v == k)
                               for k in ("benign", "malicious")},
                           "shaf1_catch_causes": _cause_summary(causes, users_by_cause),
                           "methods": {}}
    for name, acc in methods.items():
        out["methods"][name] = {
            "all": _period_metrics(acc, allr, benign, benign_t12, None),
            "first_week": _period_metrics(acc, fw, benign, benign_t12, None),
            "steady_state": _period_metrics(acc, st, benign, benign_t12, None),
            "fp_rate_benign_t1_t2_events_pct":
                round(100 * acc.flag_benign_t12 / benign_t12, 4) if benign_t12 else None,
            "malicious_events": acc.mal, "malicious_events_flagged": acc.mal_flagged,
            "catch_rate_events_pct": round(100 * acc.mal_flagged / acc.mal, 2) if acc.mal else None,
            "malicious_users": len(acc.mal_users),
            "malicious_users_flagged": len(acc.mal_users_flagged)}
    return out


def replay(dataset: str, events_path: str, work_dir: str, *, n_shadow: int,
           move_tiers: dict[str, set[str]], zones: set[str], params: EngineParams = EngineParams(),
           min_users: int = 3, min_days: int = 5, prefix_len: int = 0,
           ngram_n: int = 3) -> dict[str, Any]:
    wd = pathlib.Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    tag = f"N{n_shadow}_p{prefix_len}"
    log = wd / f"shadow_{tag}.jsonl"
    sh = shadow_pass(dataset, events_path, n_shadow, str(log), params, ngram_n)
    book, bst = build_book_from_log(str(log), move_tiers, params, min_users=min_users,
                                    min_days=min_days, prefix_len=prefix_len,
                                    out_path=str(wd / f"book_{tag}.json"))
    enf = enforce_and_baselines(dataset, events_path, n_shadow, book, params, zones,
                                sh["ngram"])
    return {"n_shadow_days": n_shadow, "prefix_len": prefix_len, "ngram_n": ngram_n,
            "book_support": {"min_users": min_users, "min_days": min_days},
            "shadow": sh["counts"], "book": bst, "enforce": enf}
