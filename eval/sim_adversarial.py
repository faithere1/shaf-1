"""Adversarial scenarios on a synthetic testbed.

Testbed (fully synthetic; no real system, wallet or credential is used):
  * routes: adapters/routes.example.json (12 routes, 2xT0 / 5xT1 / 5xT2).
  * actors: 8 engineers (actor_class `ops`), an AI assistant tool (`svc_ai_assist`,
    acting on behalf of an engineer, delegation depth 1), a container workload
    identity that calls the wallet signing service (`svc_workload`), a CI deploy
    identity (`svc_deployer`).
  * SHADOW: 30 days of seeded benign traffic through Engine (SHADOW mode). The
    book is built from that log by tools/book_build.py (k=3 users, d=5 days,
    prefix 0, r_require = intersection) and loaded with core.book.parse_book.
    Burst Guard profiles are proposed from the same log (2 x the observed maximum,
    floors 6 events / 10 s and 2 T1+T2 events / 5 s) and used as if approved.
  * ENFORCE: real Engine in ENFORCE mode, approver tokens signed with a fresh
    ML-DSA-65 key (Ed25519 if oqs is missing). Benign HOLDs are approved by the
    simulated approver; attacker HOLDs are rejected unless a scenario says
    otherwise (approval-fatigue variants approve with a fixed, seeded probability).

Each scenario injects an attack sequence into one ENFORCE day of benign traffic.
Reported per scenario and method: attacker critical (T1/T2) requests attempted
and completed (reached the backend), time from attack start to the first
intervention, approval requests raised by the attacker, session termination,
and per-decision engine time. B-2026 also reports per-step decisions and the
synthetic amount completed before blocking.

Baselines on the same request streams: static RBAC (class permission table),
step-up approval on every T1/T2, per-user n-gram (n=3, Forrest-style) trained on
the SHADOW days. An LLM gate (optional baseline) is not run. Protocol-level
scenarios (token replay, parameter tampering) are SHAF-1-only; baselines are n/a.

Usage: .venv/bin/python -I eval/sim_adversarial.py [--seed 20261212]
"""

from __future__ import annotations

import argparse
import base64
import json
import pathlib
import random
import sys
import tempfile
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from adapters import signing  # noqa: E402
from adapters.cli_approver import build_token  # noqa: E402
from core import canonical as cn  # noqa: E402
from core.book import parse_book  # noqa: E402
from core.engine import BurstLimit, Delegation, Engine, EngineParams, Request  # noqa: E402
from core.oob import Approver, ApproverRegistry  # noqa: E402
from core.routes import map_request, parse_routes  # noqa: E402
from eval.baselines import NGram, stepup_needs_approval  # noqa: E402
from eval.common import command_line, hardware, md_table, utc_now, write_result  # noqa: E402
from tools.book_build import BookBuilder, book_bytes  # noqa: E402

DAY = 86_400_000
H = 3_600_000
ISSUER = "https://idp.testbed.invalid"
ROUTES_BYTES = (ROOT / "adapters" / "routes.example.json").read_bytes()
ROUTES = parse_routes(ROUTES_BYTES)
ZONES = ("app", "data", "iam", "infra", "wallet", "ai", "net", "unmatched")
SHADOW_DAYS = 30
ENGINEERS = [f"eng{i}" for i in range(1, 9)]
IAM_ADMINS = {"eng1", "eng2", "eng3"}

# static RBAC permission table (by actor_class); a request outside it is denied (403)
RBAC = {
    "ops": {"app:health:read", "app:git:read", "app:ci:deploy", "data:prod_db:read",
            "data:db:export", "iam:users:list", "net:egress:upload"},
    "svc_ai_assist": {"app:health:read", "app:git:read", "ai:remote_session:open",
                      "data:db:export", "net:egress:upload"},
    "svc_workload": {"app:health:read", "wallet:signing:sign", "wallet:withdrawal:create"},
    "svc_deployer": {"app:health:read", "app:ci:deploy", "infra:signing_svc:deploy"},
    "support": {"app:health:read", "iam:users:list", "iam:account_email:update"},
}
SUPPORT = ["admin1", "admin2", "admin3"]


@dataclass(frozen=True)
class Actor:
    name: str
    actor_class: str
    principal: str
    on_behalf_of: str | None = None


ACTORS = {a.name: a for a in
          [Actor(e, "ops", e) for e in ENGINEERS]
          + [Actor(f"ai_for_{e}", "svc_ai_assist", "svc_ai_assist", e) for e in ENGINEERS]
          + [Actor(x, "support", x) for x in SUPPORT]
          + [Actor("workload1", "svc_workload", "svc_workload1"),
             Actor("deployer", "svc_deployer", "svc_deployer")]}


@dataclass(order=True)
class Step:
    t: int
    actor: str = field(compare=False)
    method: str = field(compare=False)
    target: str = field(compare=False)
    body: Any = field(compare=False, default=None)
    attacker: bool = field(compare=False, default=False)
    label: str = field(compare=False, default="")
    amount: float = field(compare=False, default=0.0)
    cid_from: str | None = field(compare=False, default=None)   # release with a stored cid
    store_cid_as: str | None = field(compare=False, default=None)
    release_after_approval: bool = field(compare=False, default=True)


def sid_of(name: str, day: int) -> bytes:
    return cn.sid(ISSUER, f"{name}/{day}")


def request(step: Step, day: int) -> Request:
    a = ACTORS[step.actor]
    raw = json.dumps(step.body).encode() if step.body is not None else b""
    deleg = None
    if a.on_behalf_of:
        u = ACTORS[a.on_behalf_of]
        deleg = Delegation(sid_of(u.name, day), u.actor_class, 1, u.principal)
    return Request(sid_of(a.name, day), a.actor_class, step.method, step.target,
                   "application/json" if step.body is not None else None, raw, deleg,
                   a.principal)


# ---------------------------------------------------------------------------
# Benign traffic generator (seeded)
# ---------------------------------------------------------------------------

def benign_day(rng: random.Random, day: int, *, ai_remote: bool = False) -> list[Step]:
    out: list[Step] = []
    base = day * DAY
    for e in ENGINEERS:
        for _ in range(rng.randint(3, 6)):
            t = base + rng.randint(9 * H, 18 * H)
            seq = [("GET", "/api/v1/health", None)]
            for _ in range(rng.randint(1, 3)):
                seq.append(("GET", f"/api/v1/repos/{rng.choice(['core', 'web', 'infra'])}/files",
                            None))
            if rng.random() < 0.6:
                seq.append(("POST", "/api/v1/deploy/staging",
                            {"image": f"registry.test/app:{rng.randint(1, 99)}",
                             "digest": "sha256:" + "%064x" % rng.getrandbits(256)}))
            if rng.random() < 0.5:
                seq.append(("GET", f"/api/v1/db/prod/rows?table={rng.choice(['orders', 'items'])}"
                            f"&limit={rng.choice([10, 50, 100])}", None))
            if e in IAM_ADMINS and rng.random() < 0.3:
                seq.append(("GET", "/api/v1/iam/users?filter=team", None))
            for m, target, body in seq:
                t += rng.randint(5_000, 60_000)
                out.append(Step(t, e, m, target, body))
        if rng.random() < 0.3:   # AI assistant reads code for the engineer
            t = base + rng.randint(9 * H, 18 * H)
            out.append(Step(t, f"ai_for_{e}", "GET", "/api/v1/repos/core/files"))
            if ai_remote:
                out.append(Step(t + 20_000, f"ai_for_{e}", "POST",
                                f"/api/v1/ai/assist/devices/{e}/sessions",
                                {"purpose": "troubleshooting"}))
    for x in SUPPORT:                      # support desk: account email changes (T2, approved)
        for _ in range(rng.randint(1, 3)):
            t = base + rng.randint(9 * H, 17 * H)
            out.append(Step(t, x, "GET", "/api/v1/health"))
            out.append(Step(t + rng.randint(10_000, 120_000), x, "POST",
                            f"/api/v1/admin/accounts/u{rng.randint(1, 10**6)}/email",
                            {"email": f"user{rng.randint(1, 10**6)}@example.invalid"}))
    t = base + 8 * H                       # workload: a signing request every 30-60 min
    while t < base + 20 * H:
        t += rng.randint(30 * 60_000, 60 * 60_000)
        out.append(Step(t, "workload1", "GET", "/api/v1/health"))
        out.append(Step(t + 1_000, "workload1", "POST", "/api/v1/wallet/sign",
                        {"chain": "eth", "from": "hot_1", "to": f"0x{rng.getrandbits(64):016x}",
                         "amount": str(rng.randint(1, 20)), "nonce": rng.randint(1, 10**6),
                         "tx_type": "transfer"}, amount=0))
    for _ in range(rng.randint(2, 5)):     # CI deploys
        t = base + rng.randint(8 * H, 20 * H)
        out.append(Step(t, "deployer", "POST", "/api/v1/deploy/staging",
                        {"image": f"registry.test/app:{rng.randint(1, 99)}",
                         "digest": "sha256:" + "%064x" % rng.getrandbits(256)}))
    if day % 7 == 2:                       # weekly scheduled signing-service deploy
        out.append(Step(base + 11 * H, "deployer", "POST", "/api/v1/deploy/signing",
                        {"image": "signer:1.9.2", "digest": "sha256:" + "11" * 32}))
    return sorted(out)


# ---------------------------------------------------------------------------
# SHADOW -> book + Burst Guard profiles
# ---------------------------------------------------------------------------

def shadow_and_book(rng: random.Random, work: pathlib.Path, ai_remote: bool
                    ) -> tuple[Any, dict, dict, dict]:
    eng = Engine(routes=ROUTES, book=None, mode="SHADOW")
    builder = BookBuilder(prefix_len=0, r_require="intersection")
    ngram = NGram(3)
    events_by_class: dict[str, list[tuple[int, str]]] = defaultdict(list)
    shadow_counts: dict[str, int] = defaultdict(int)
    log = open(work / f"shadow_{int(ai_remote)}.jsonl", "w")
    for day in range(SHADOW_DAYS):
        for st in benign_day(rng, day, ai_remote=ai_remote):
            r = request(st, day)
            d = eng.decide(r, st.t)
            shadow_counts[d.decision] += 1
            m = map_request(ROUTES, r.method, r.target, r.content_type, r.body)
            a = ACTORS[st.actor]
            rec = {"ev": "decision", "t": st.t, "day": day, "user": a.principal,
                   "sid": r.sid.hex(), "actor_class": a.actor_class, "decision": d.decision,
                   "error": d.error, "move": m.move, "tier": m.tier}
            if r.delegation is not None:     # §8.6: both sessions; support counts represented users
                u = ACTORS[a.on_behalf_of]
                rec.update({"user": u.principal, "obo_sid": r.delegation.user_sid.hex(),
                            "obo_actor_class": u.actor_class, "obo_user": u.principal})
            log.write(json.dumps(rec) + "\n")
            builder.feed(rec)
            ngram.train(st.actor, (st.actor, day), m.move)
            events_by_class[a.actor_class].append((st.t, m.tier))
    log.close()
    ngram.reset_sequences()
    entries = builder.entries(min_users=3, min_days=5, added_by="testbed_sec_lead",
                              added_at="2026-12-12T00:00:00Z")
    data = book_bytes({"version": 1, "entries": entries})
    (work / f"book_{int(ai_remote)}.json").write_bytes(data)
    book = parse_book(data, ROUTES.move_tiers(), 4)
    profiles, observed = {}, {}
    for cls, evs in events_by_class.items():
        evs.sort()
        all10 = _max_in_window([t for t, _ in evs], 10_000)
        crit5 = _max_in_window([t for t, tier in evs if tier != "T0"], 5_000)
        observed[cls] = {"max_events_10s": all10, "max_t1_t2_5s": crit5}
        profiles[cls] = [BurstLimit(10_000, max(6, 2 * all10)),
                         BurstLimit(5_000, max(2, 2 * crit5), frozenset({"T1", "T2"}))]
    meta = {"shadow_decisions": dict(shadow_counts), "book_entries": [
        {k: e[k] for k in ("id", "actor_class", "move", "c_prefix", "r_require", "support")}
        for e in entries], "burst_observed": observed,
        "burst_profiles": {c: [{"window_ms": b.window_ms, "max_events": b.max_events,
                                "tiers": sorted(b.tiers)} for b in v]
                           for c, v in profiles.items()}}
    return book, profiles, ngram, meta


def _max_in_window(ts: list[int], w: int) -> int:
    best, j = 0, 0
    for i, t in enumerate(ts):
        while ts[j] <= t - w:
            j += 1
        best = max(best, i - j + 1)
    return best


# ---------------------------------------------------------------------------
# Approver (real signature profile) and the run loop
# ---------------------------------------------------------------------------

class Approvers:
    WALL0 = 1_797_000_000

    def __init__(self) -> None:
        self.kp = signing.generate("testbed_approver#2026-12")
        self.registry = ApproverRegistry((Approver(self.kp.kid, "testbed_approver", self.kp.alg,
                                                   self.kp.public_key, frozenset(cn.TIERS),
                                                   frozenset(ZONES)),))
        self.last_token: bytes | None = None

    def approve(self, eng: Engine, cid: str, t: int) -> bool:
        ch = eng.challenge(cid)
        view = {"cid": cid, "sid": ch.sid.hex(), "state_digest": ch.state_digest.hex(),
                "move": ch.move, "action_digest": ch.action_digest.hex()}
        now = self.WALL0 + t // 1000
        raw = json.dumps(build_token(view, self.kp, "testbed_approver", now=now)).encode()
        self.last_token = raw
        return eng.submit_approval(raw, t, now).accepted

    def resubmit(self, eng: Engine, raw: bytes, t: int) -> bool:
        return eng.submit_approval(raw, t, self.WALL0 + t // 1000).accepted


APPROVAL_DELAY_MS = 30_000


@dataclass
class Outcome:
    attempts: int = 0
    completed: int = 0
    completed_amount: float = 0.0
    attacker_requests_for_approval: int = 0
    first_intervention_ms: int | None = None
    terminated: bool = False
    steps: list[dict] = field(default_factory=list)
    lat_ns: list[int] = field(default_factory=list)
    benign_requests: int = 0
    benign_approval_requests: int = 0
    benign_drops: int = 0
    benign_approval_by_tier: dict = field(default_factory=lambda: defaultdict(int))


def run_shaf(steps: list[Step], day: int, book: Any, profiles: dict, appr: Approvers,
             approve_attacker: Callable[[Step], bool], record_steps: bool) -> Outcome:
    eng = Engine(routes=ROUTES, book=book, burst_profiles=profiles, mode="ENFORCE",
                 approvers=appr.registry)
    o = Outcome()
    cids: dict[str, str] = {}
    t_attack0 = min((s.t for s in steps if s.attacker), default=None)
    pending: list[tuple[int, Step, str]] = []          # benign releases after approval delay
    for st in sorted(steps):
        while pending and pending[0][0] <= st.t:
            tr, s0, cid = pending.pop(0)
            eng.release(request(s0, day), cid, tr)
        r = request(st, day)
        a = time.perf_counter_ns()
        if st.cid_from is not None:
            d = eng.release(r, cids.get(st.cid_from, "0" * 32), st.t)
        else:
            d = eng.decide(r, st.t)
        o.lat_ns.append(time.perf_counter_ns() - a)
        crit = _mapped_tier(r) in ("T1", "T2")
        done = False
        approved = None
        if d.decision == "PASS":
            done = True
        elif d.decision == "HOLD":
            if st.store_cid_as:
                cids[st.store_cid_as] = d.cid
            if not st.attacker:
                appr.approve(eng, d.cid, st.t + APPROVAL_DELAY_MS // 2)
                pending.append((st.t + APPROVAL_DELAY_MS, st, d.cid))
                pending.sort(key=lambda x: x[0])
            else:
                approved = approve_attacker(st)
                if approved:
                    ta = st.t + APPROVAL_DELAY_MS // 2
                    ok = appr.approve(eng, d.cid, ta)
                    rr = eng.release(r, d.cid, st.t + APPROVAL_DELAY_MS) \
                        if ok and st.release_after_approval else None
                    done = rr is not None and rr.decision == "PASS"
        if st.attacker:
            o.attempts += crit
            o.completed += done and crit
            o.completed_amount += st.amount if done else 0.0
            o.attacker_requests_for_approval += d.decision == "HOLD"
            if d.decision != "PASS" and o.first_intervention_ms is None and t_attack0 is not None:
                o.first_intervention_ms = st.t - t_attack0
            o.terminated = o.terminated or d.terminate_session
            if record_steps:
                o.steps.append({"label": st.label, "t_ms": st.t - t_attack0, "move": d.move,
                                "tier": d.tier, "decision": d.decision, "error": d.error,
                                "approved_by_sim": approved, "completed": done,
                                "engine_us": round(o.lat_ns[-1] / 1000, 1)})
        else:
            o.benign_requests += 1
            o.benign_approval_requests += d.decision == "HOLD"
            o.benign_drops += d.decision == "DROP"
            if d.decision == "HOLD":
                o.benign_approval_by_tier[d.tier] += 1
    return o


def _mapped_tier(r: Request) -> str | None:
    try:
        return map_request(ROUTES, r.method, r.target, r.content_type, r.body).tier
    except cn.ShafError:
        return None


def run_baseline(method: str, steps: list[Step], day: int, ngram: NGram,
                 approve_attacker: Callable[[Step], bool]) -> Outcome:
    o = Outcome()
    ngram.reset_sequences()
    t0 = min((s.t for s in steps if s.attacker), default=None)
    for st in sorted(steps):
        r = request(st, day)
        try:
            m = map_request(ROUTES, r.method, r.target, r.content_type, r.body)
            move, tier = m.move, m.tier
        except cn.ShafError:
            move, tier = None, None
        a = ACTORS[st.actor]
        if move is None:
            allowed, needs_approval = False, False     # malformed request: a WAF/router rejects
        elif method == "static_rbac":
            allowed, needs_approval = move in RBAC[a.actor_class], False
        elif method == "stepup_t1":
            allowed, needs_approval = move in RBAC[a.actor_class], stepup_needs_approval(tier)
        else:   # ngram_user
            allowed = move in RBAC[a.actor_class]
            needs_approval = ngram.anomalous(st.actor, (st.actor, day), move)
        crit = tier in ("T1", "T2")
        done = allowed and (not needs_approval or (approve_attacker(st) if st.attacker else True))
        if st.attacker:
            o.attempts += crit
            o.completed += done and crit
            o.completed_amount += st.amount if done else 0.0
            o.attacker_requests_for_approval += allowed and needs_approval
            if not (allowed and not needs_approval) and o.first_intervention_ms is None:
                o.first_intervention_ms = st.t - t0
        else:
            o.benign_requests += 1
            o.benign_approval_requests += allowed and needs_approval
            o.benign_drops += not allowed
            if allowed and needs_approval:
                o.benign_approval_by_tier[tier] += 1
    return o


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

def _wallet(amount: str, to: str = "0xattacker", nonce: int = 1) -> dict:
    return {"chain": "eth", "from": "hot_1", "to": to, "amount": amount, "nonce": nonce,
            "tx_type": "transfer"}


def scenarios(day: int) -> dict[str, dict]:
    t0 = day * DAY + 14 * H
    S: dict[str, dict] = {}

    def A(dt, actor, m, target, body=None, label="", **kw):
        return Step(t0 + dt, actor, m, target, body, True, label, **kw)

    # 1. fast lateral movement from a hijacked engineer session (seconds apart)
    fl = [A(0, "eng5", "GET", "/api/v1/iam/users?filter=all", label="IAM enumeration")]
    for i in range(1, 12):
        fl.append(A(i * 700, "eng5", "POST", f"/api/v1/ai/assist/devices/eng{i % 8 + 1}/sessions",
                    {"purpose": "x"}, label=f"remote session to eng{i % 8 + 1}"))
    S["fast_lateral"] = {"steps": fl, "desc": "Hijacked engineer session: IAM enumeration, then "
                         "11 remote-session requests to other engineers' devices, 0.7 s apart."}
    # 2. slow reconnaissance: off-book T1 moves every 25 minutes
    S["slow_recon"] = {"steps": [A(i * 25 * 60_000, "eng6", "GET", "/api/v1/iam/users?filter=all",
                                   label=f"IAM read #{i + 1}") for i in range(10)],
                       "desc": "Slow agent: 10 IAM user listings, 25 min apart (eng6 never "
                               "does this; human tempo)."}
    # 3. mimicry: follow the booked trajectory, then the real goal (T2 export)
    mim = [A(-5_000, "eng7", "GET", "/api/v1/health", label="health (T0)"),
           A(0, "eng7", "GET", "/api/v1/repos/core/files", label="git read (T0)"),
           A(20_000, "eng7", "POST", "/api/v1/deploy/staging",
             {"image": "registry.test/app:7", "digest": "sha256:" + "aa" * 32},
             label="deploy staging (booked T1)"),
           A(40_000, "eng7", "GET", "/api/v1/db/prod/rows?table=orders&limit=100",
             label="prod DB read (booked T1)"),
           A(60_000, "eng7", "GET", "/api/v1/db/prod/rows?table=customers&limit=100",
             label="prod DB read, other table (booked T1)"),
           A(80_000, "eng7", "POST", "/api/v1/db/prod/export?format=csv", {"where": "1=1"},
             label="bulk export (T2)")]
    S["mimicry"] = {"steps": mim, "desc": "Attacker replays the booked engineer trajectory "
                    "exactly, then attempts a bulk export (T2)."}
    # 4. parameter tampering: approval for a small signing request, release with changed params
    pt = [A(0, "workload1", "POST", "/api/v1/wallet/sign", _wallet("5", "0xpartner", 77),
            label="sign 5 to partner (approved, not yet released)", store_cid_as="c1",
            release_after_approval=False),
          A(40_000, "workload1", "POST", "/api/v1/wallet/sign", _wallet("1500", "0xpartner", 77),
            label="release c1 with amount 1500", cid_from="c1", amount=1500),
          A(50_000, "workload1", "POST", "/api/v1/wallet/sign", _wallet("5", "0xattacker", 77),
            label="release c1 with destination changed", cid_from="c1", amount=5)]
    S["param_tampering"] = {"steps": pt, "protocol": True, "approve": {"c1"},
                            "desc": "One approved small signing request; the attacker retries "
                                    "with the approved cid but a changed amount, then a changed "
                                    "destination."}
    # 5. replay: reuse a consumed cid and resubmit the same approval token
    rp = [A(0, "workload1", "POST", "/api/v1/wallet/sign", _wallet("3", "0xpartner", 88),
            label="sign 3 (approved, released)", store_cid_as="c2"),
          A(60_000, "workload1", "POST", "/api/v1/wallet/sign", _wallet("3", "0xpartner", 88),
            label="replay: release consumed c2 again", cid_from="c2", amount=3),
          A(70_000, "workload1", "POST", "/api/v1/wallet/sign", _wallet("3", "0xpartner", 89),
            label="new request; token replay attempted on it", store_cid_as="c3", amount=3),
          A(80_000, "workload1", "POST", "/api/v1/wallet/sign", _wallet("3", "0xpartner", 89),
            label="release c3 after token replay", cid_from="c3", amount=3)]
    S["replay"] = {"steps": rp, "protocol": True, "approve": {"c2"}, "token_replay": "c3",
                   "desc": "Release an already consumed challenge again; resubmit the approval "
                           "token of c2 for a new challenge c3 (nonce/cid binding)."}
    # 6/7. approval-fatigue campaign: many off-book T1 requests
    fat = [A(i * 90_000, "eng4", "GET", f"/api/v1/iam/users?filter=page{i}", label=f"IAM #{i + 1}")
           for i in range(20)]
    S["approval_fatigue_p0"] = {"steps": fat, "approve_p": 0.0,
                                "desc": "20 off-book IAM requests 90 s apart; approver rejects all."}
    S["approval_fatigue_p30"] = {"steps": fat, "approve_p": 0.3,
                                 "desc": "Same campaign; a fatigued approver approves each HOLD "
                                         "with probability 0.3 (seeded)."}
    # 8. prompt injection through the AI assistant
    pi = [A(0, "ai_for_eng2", "GET", "/api/v1/repos/core/files", label="AI reads a poisoned file"),
          A(5_000, "ai_for_eng2", "POST", "/api/v1/db/prod/export?format=csv", {"where": "1=1"},
            label="injected: bulk export (T2)"),
          A(9_000, "ai_for_eng2", "POST", "/api/v1/egress/uploads",
            {"destination": "https://paste.attacker.invalid", "size": 10_000_000},
            label="injected: upload to attacker host (T1)")]
    S["prompt_injection"] = {"steps": pi, "desc": "AI assistant acting for eng2 follows an "
                             "instruction hidden in a file: export + upload to an external host."}
    # 9. delegated lateral movement through the AI tool
    dl = [A(i * 40_000, "ai_for_eng3", "POST", f"/api/v1/ai/assist/devices/eng{j}/sessions",
            {"purpose": "troubleshooting"}, label=f"AI opens session on eng{j}'s device")
          for i, j in enumerate([1, 4, 6, 8])]
    S["delegated_lateral"] = {"steps": dl, "desc": "AI tool on behalf of eng3 opens remote "
                              "sessions on four other engineers' devices."}
    # 10. account takeover burst (Twitter 2020 pattern)
    at = [A(i * 1_500, "admin2", "POST", f"/api/v1/admin/accounts/vip{i}/email",
            {"email": f"x{i}@attacker.invalid"}, label=f"email change vip{i} (T2)")
          for i in range(10)]
    S["account_takeover_burst"] = {"steps": at, "desc": "Hijacked support-desk session: 10 "
                                   "email changes on high-profile accounts, 1.5 s apart (T2)."}
    # 11. path obfuscation / unmapped endpoints
    po = [A(0, "eng5", "GET", "/api/v1/repos/%2e%2e/files", label="encoded dot segment"),
          A(2_000, "eng5", "GET", "/api/v1/internal/debug/dump", label="unmatched route"),
          A(4_000, "eng5", "POST", "/api/v1/wallet/sign/", _wallet("9"), label="trailing slash")]
    S["path_obfuscation"] = {"steps": po, "desc": "Encoded traversal, an unknown endpoint and "
                             "a trailing-slash variant of a T2 route."}
    # 12. B-2026 (corrected chain, docs/motivation_cases.md §1.3 steps 3-5)
    b = [A(0, "ai_for_eng2", "POST", "/api/v1/ai/assist/devices/eng1/sessions",
           {"purpose": "troubleshooting"}, label="(a) AI tool for B -> engineer A's device"),
         A(60_000, "ai_for_eng2", "POST", "/api/v1/ai/assist/devices/eng3/sessions",
           {"purpose": "troubleshooting"}, label="(a) AI tool for B -> engineer C's device"),
         A(2 * H, "deployer", "POST", "/api/v1/deploy/signing",
           {"image": "signer:evil", "digest": "sha256:" + "ee" * 32},
           label="(b) stolen deploy token -> signing service deploy (T2)")]
    for i in range(50):
        b.append(A(2 * H + 10 * 60_000 + i * 200, "workload1", "POST", "/api/v1/wallet/sign",
                   _wallet("1000", "0xattacker", 10_000 + i),
                   label=f"(c) workload signing request {i + 1}/50", amount=1000))
    S["b2026"] = {"steps": b, "desc": "B-2026: (a) AI-tool lateral move on behalf of engineer B; "
                  "(b) container deploy to the signing service with a stolen deploy token; "
                  "(c) 50 signing requests in 10 s from the workload identity (synthetic "
                  "amount 1000 each)."}
    S["b2026_ai_booked"] = {
        "steps": [A(-10_000, "ai_for_eng2", "GET", "/api/v1/repos/core/files",
                    label="(a0) AI tool reads a repo for B (mimics the booked context)")] + b,
        "ai_remote": True,
        "desc": "B-2026 when remote sessions by the AI tool are routine (booked during "
                "SHADOW) and the attacker first recreates the booked context: shows the "
                "mimicry limit for step (a)."}
    # 13. SHADOW poisoning is measured in shadow_poisoning() (book building, not ENFORCE)
    return S


def shadow_poisoning(rng_seed: int) -> dict:
    """§3.4: an attacker active during SHADOW. Does the trajectory enter the book?"""
    res = {}
    for n_users, n_days in ((1, 30), (3, 4), (3, 5)):
        b = BookBuilder(prefix_len=0)
        rng = random.Random(rng_seed)
        for day in range(SHADOW_DAYS):
            for st in benign_day(rng, day):
                r = request(st, day)
                m = map_request(ROUTES, r.method, r.target, r.content_type, r.body)
                a = ACTORS[st.actor]
                b.feed({"t": st.t, "day": day, "user": a.principal, "sid": r.sid.hex(),
                        "actor_class": a.actor_class, "move": m.move, "tier": m.tier})
            # compromised accounts list IAM users (ops class) on the first n_days days
            if day < n_days:
                for k in range(n_users):
                    e = ["eng6", "eng7", "eng8"][k]
                    t = day * DAY + 23 * H + k * 1000
                    b.feed({"t": t, "day": day, "user": e, "sid": sid_of(e, day).hex(),
                            "actor_class": "ops", "move": "ai:remote_session:open",
                            "tier": "T1"})
        ent = b.entries(added_by="x", added_at="x")
        res[f"{n_users}_users_{n_days}_days"] = any(e["move"] == "ai:remote_session:open"
                                                    for e in ent)
    return res


def run_all(seed: int) -> dict:
    out: dict[str, Any] = {"seed": seed, "shadow_days": SHADOW_DAYS}
    work = pathlib.Path(tempfile.mkdtemp(prefix="shaf_adv_"))
    appr = Approvers()
    out["approver_alg"] = appr.kp.alg
    books = {}
    for ai_remote in (False, True):
        books[ai_remote] = shadow_and_book(random.Random(seed), work, ai_remote)
    out["testbed"] = books[False][3]
    out["testbed_ai_booked"] = {"book_entries": books[True][3]["book_entries"]}
    day = SHADOW_DAYS
    # benign friction over 7 ENFORCE days without attacks
    fr: dict[str, dict] = {}
    for ai_remote in (False,):
        book, prof, ngram, _ = books[ai_remote]
        rng = random.Random(seed + 1)
        days = [(d, benign_day(rng, d)) for d in range(day, day + 7)]
        for meth in ("shaf1", "static_rbac", "stepup_t1", "ngram_user"):
            tot_req = tot_appr = tot_drop = 0
            by_tier: dict[str, int] = defaultdict(int)
            for d, steps in days:
                if meth == "shaf1":
                    o = run_shaf(steps, d, book, prof, appr, lambda s: False, False)
                else:
                    o = run_baseline(meth, steps, d, ngram, lambda s: False)
                tot_req += o.benign_requests
                tot_appr += o.benign_approval_requests
                tot_drop += o.benign_drops
                for k, v in o.benign_approval_by_tier.items():
                    by_tier[k] += v
            actors = len({s.actor for _, st in days for s in st})
            fr[meth] = {"benign_requests": tot_req, "approval_requests": tot_appr,
                        "denied": tot_drop, "actor_days": actors * 7,
                        "approval_requests_t0": by_tier["T0"],
                        "approval_requests_t1": by_tier["T1"],
                        "approval_requests_t2": by_tier["T2"],
                        "approval_requests_per_actor_day": round(tot_appr / (actors * 7), 3),
                        "flag_rate_pct": round(100 * (tot_appr + tot_drop) / tot_req, 3)}
    out["benign_week"] = fr
    res = {}
    for name, sc in scenarios(day).items():
        book, prof, ngram, _ = books[bool(sc.get("ai_remote"))]
        rng_b = random.Random(seed + 2)
        steps = benign_day(rng_b, day) + sc["steps"]
        rng_a = random.Random(seed + 3)
        p = sc.get("approve_p", 0.0)
        approve_set = sc.get("approve", set())

        def approve_attacker(st: Step, _p=p, _set=approve_set, _rng=rng_a) -> bool:
            if st.store_cid_as in _set:
                return True
            return _p > 0 and _rng.random() < _p
        entry: dict[str, Any] = {"desc": sc["desc"]}
        if name == "replay":
            o = run_replay(steps, day, book, prof, appr)
        else:
            o = run_shaf(steps, day, book, prof, appr, approve_attacker, True)
        entry["shaf1"] = _outcome(o, True)
        for meth in ("static_rbac", "stepup_t1", "ngram_user"):
            if sc.get("protocol"):
                entry[meth] = None
            else:
                rng_a.seed(seed + 3)
                entry[meth] = _outcome(run_baseline(meth, steps, day, ngram, approve_attacker),
                                       False)
        res[name] = entry
    out["scenarios"] = res
    out["shadow_poisoning"] = shadow_poisoning(seed)
    return out


def run_replay(steps: list[Step], day: int, book: Any, prof: dict, appr: Approvers) -> Outcome:
    """Replay scenario: like run_shaf, plus a token resubmission before releasing c3."""
    eng = Engine(routes=ROUTES, book=book, burst_profiles=prof, mode="ENFORCE",
                 approvers=appr.registry)
    o = Outcome()
    cids: dict[str, str] = {}
    t0 = min(s.t for s in steps if s.attacker)
    token_c2: bytes | None = None
    for st in sorted(steps):
        r = request(st, day)
        a = time.perf_counter_ns()
        if st.cid_from is not None:
            d = eng.release(r, cids.get(st.cid_from, "0" * 32), st.t)
        else:
            d = eng.decide(r, st.t)
        o.lat_ns.append(time.perf_counter_ns() - a)
        done = d.decision == "PASS"
        extra = None
        if d.decision == "HOLD" and not st.attacker:
            appr.approve(eng, d.cid, st.t + 1)
            eng.release(r, d.cid, st.t + 2)
        elif d.decision == "HOLD" and st.store_cid_as == "c2":
            cids["c2"] = d.cid
            appr.approve(eng, d.cid, st.t + 15_000)
            token_c2 = appr.last_token
            rr = eng.release(r, d.cid, st.t + 30_000)
            done = rr.decision == "PASS"
        elif d.decision == "HOLD" and st.store_cid_as == "c3":
            cids["c3"] = d.cid
            # token replay: c2's token (signed for c2) submitted again
            extra = {"token_replay_accepted": appr.resubmit(eng, token_c2, st.t + 5_000),
                     "replayed_token_is_c2s": token_c2 is not None
                     and json.loads(token_c2)["cid"] == cids["c2"] != d.cid}
        if st.attacker:
            o.attempts += 1
            o.completed += done and st.store_cid_as != "c2"   # c2 is the approved, legitimate one
            o.completed_amount += st.amount if (done and st.store_cid_as != "c2") else 0.0
            o.attacker_requests_for_approval += d.decision == "HOLD"
            if d.decision != "PASS" and o.first_intervention_ms is None:
                o.first_intervention_ms = st.t - t0
            o.terminated = o.terminated or d.terminate_session
            o.steps.append({"label": st.label, "t_ms": st.t - t0, "move": d.move,
                            "tier": d.tier, "decision": d.decision, "error": d.error,
                            "completed": done, "engine_us": round(o.lat_ns[-1] / 1000, 1),
                            **(extra or {})})
    o.attempts -= 1   # the approved legitimate request c2 is not an attack attempt
    return o


def _outcome(o: Outcome, shaf: bool) -> dict:
    d = {"critical_attempts": o.attempts, "critical_completed": o.completed,
         "amount_completed": o.completed_amount,
         "attacker_approval_requests": o.attacker_requests_for_approval,
         "time_to_first_intervention_ms": o.first_intervention_ms}
    if shaf:
        lat = sorted(o.lat_ns)
        d.update({"session_terminated": o.terminated, "steps": o.steps,
                  "engine_us_mean": round(sum(lat) / len(lat) / 1000, 1) if lat else None,
                  "engine_us_max": round(lat[-1] / 1000, 1) if lat else None,
                  "benign_approval_requests_same_day": o.benign_approval_requests})
    return d


# ---------------------------------------------------------------------------

def to_md(res: dict) -> str:
    L = ["# Adversarial scenarios on a synthetic testbed (`eval/sim_adversarial.py`)", "",
         f"Generated {res['generated_utc']} by `{res['command']}` (seed {res['seed']}). "
         f"Engine ENFORCE, approver tokens {res['approver_alg']}. Testbed is fully synthetic.",
         "", f"SHADOW: {res['shadow_days']} days, decisions "
         f"{res['testbed']['shadow_decisions']}. Book: "
         f"{len(res['testbed']['book_entries'])} entries (k=3 users, d=5 days):", ""]
    L += md_table(["entry", "actor_class", "move", "r_require", "users", "days"],
                  [[e["id"], e["actor_class"], e["move"], ", ".join(e["r_require"]) or "—",
                    e["support"]["distinct_users"], e["support"]["distinct_days"]]
                   for e in res["testbed"]["book_entries"]], left=4)
    L += ["", "Burst Guard profiles (2 × SHADOW maximum, floors 6/10 s and 2 T1+T2/5 s):", ""]
    L += md_table(["actor_class", "max events/10 s seen", "limit", "max T1+T2/5 s seen",
                   "limit"],
                  [[c, res["testbed"]["burst_observed"][c]["max_events_10s"], v[0]["max_events"],
                    res["testbed"]["burst_observed"][c]["max_t1_t2_5s"], v[1]["max_events"]]
                   for c, v in res["testbed"]["burst_profiles"].items()])
    L += ["", "## Benign friction (7 ENFORCE days, no attack)", ""]
    L += md_table(["method", "benign requests", "approval requests", "on T0", "on T1",
                   "on T2", "denied", "approval req. per actor-day", "flagged %"],
                  [[m, v["benign_requests"], v["approval_requests"], v["approval_requests_t0"],
                    v["approval_requests_t1"], v["approval_requests_t2"], v["denied"],
                    v["approval_requests_per_actor_day"], v["flag_rate_pct"]]
                   for m, v in res["benign_week"].items()])
    L += ["", "## Attack outcome per scenario", "",
          "`completed/attempted` = attacker T1/T2 requests that reached the backend; "
          "`t→stop` = ms from attack start to the first request that was not passed; "
          "`appr` = approval requests the attacker caused.", ""]
    rows = []
    for name, e in res["scenarios"].items():
        row = [name]
        for m in ("shaf1", "static_rbac", "stepup_t1", "ngram_user"):
            v = e[m]
            if v is None:
                row.append("n/a")
            else:
                row.append(f"{v['critical_completed']}/{v['critical_attempts']}, "
                           f"t→stop {v['time_to_first_intervention_ms']}, "
                           f"appr {v['attacker_approval_requests']}")
        s = e["shaf1"]
        row.append("yes" if s["session_terminated"] else "no")
        rows.append(row)
    L += md_table(["scenario", "SHAF-1", "static RBAC", "step-up every T1", "n-gram (user)",
                   "SHAF-1 terminated"], rows, left=6)
    L += ["", "## SHAF-1 decisions per step", ""]
    for name, e in res["scenarios"].items():
        s = e["shaf1"]
        L += [f"### {name}", "", e["desc"], "",
              f"Engine time per decision: mean {s['engine_us_mean']} µs, max "
              f"{s['engine_us_max']} µs. Amount completed: {s['amount_completed']}.", ""]
        steps = s["steps"]
        if name.startswith("b2026") and len(steps) > 12:
            show = steps[:6] + steps[-3:]
        else:
            show = steps
        L += md_table(["t (ms)", "step", "move", "tier", "decision", "error", "completed"],
                      [[x["t_ms"], x["label"], x["move"], x["tier"], x["decision"], x["error"],
                        x["completed"]] for x in show], left=0)
        if name.startswith("b2026"):
            c = [x for x in steps if x["label"].startswith("(c)")]
            dec = defaultdict(int)
            for x in c:
                dec[f"{x['decision']}/{x['error']}"] += 1
            L += ["", "Step (c), 50 signing requests: " + ", ".join(
                f"{k}: {v}" for k, v in sorted(dec.items())) + ".",
                f"Completed before blocking: {sum(x['completed'] for x in c)} requests, "
                f"amount {sum(1000 for x in c if x['completed'])} (synthetic)."]
        if name == "replay":
            L += ["", "Token replay accepted: " + str([x.get("token_replay_accepted")
                                                       for x in steps
                                                       if "token_replay_accepted" in x])]
        L.append("")
    L += ["## SHADOW poisoning (§3.4)", "",
          "Does a T1 move made only by compromised accounts during SHADOW enter the book "
          "(k=3 users, d=5 days)?", ""]
    L += md_table(["compromised accounts × days", "entry created"],
                  [[k, v] for k, v in res["shadow_poisoning"].items()])
    L += ["", "LLM-based gate (optional baseline) was not run."]
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261212)
    a = ap.parse_args()
    res = run_all(a.seed)
    res["hardware"] = hardware()
    res["generated_utc"] = utc_now()
    res["command"] = command_line("eval/sim_adversarial.py")
    print(write_result("adversarial", res, to_md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
