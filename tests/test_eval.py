"""Evaluation tests: tools/book_build.py, eval/replay.py, eval/common.py, eval/sim_adversarial.py.

Run with the project venv. The adversarial test needs a secure signature
profile (oqs or cryptography) because the testbed runs the engine in ENFORCE.
"""

from __future__ import annotations

import json
import pathlib
import random
import tempfile
import unittest

from core.book import parse_book
from core.canonical import ShafError
from core.oob import SignatureVerifier
from tools.book_build import BookBuilder, book_bytes, build_book, entry_id

DAY = 86_400_000


def rec(t, user, move, tier="T1", ac="ops", sid=None, **kw):
    return {"ev": "decision", "t": t, "user": user, "sid": sid or f"s_{user}_{t // DAY}",
            "actor_class": ac, "move": move, "tier": tier, **kw}


def window_log(users, days, move="app:x:read", ac="ops"):
    out = []
    for d in range(days):
        for i, u in enumerate(users):
            out.append(rec(d * DAY + 1000 * i, u, move, ac=ac))
    return sorted(out, key=lambda r: r["t"])


class BookBuildSupport(unittest.TestCase):
    def build(self, records, **kw):
        book, _ = build_book(records, added_by="t", added_at="t", **kw)
        return book["entries"]

    def test_thresholds_exact(self):
        # 3 users x 5 days -> entry; 2 users or 4 days -> none (spec §10.4 defaults)
        self.assertEqual(len(self.build(window_log(["a", "b", "c"], 5))), 1)
        self.assertEqual(self.build(window_log(["a", "b"], 30)), [])
        self.assertEqual(self.build(window_log(["a", "b", "c"], 4)), [])

    def test_one_session_never_creates_entry(self):
        recs = [rec(d * DAY, "a", "app:x:read", sid="same") for d in range(40)]
        self.assertEqual(self.build(recs, min_users=1, min_days=5)[0]["support"],
                         {"distinct_users": 1, "distinct_days": 40})
        self.assertEqual(self.build(recs), [])   # default k=3 users

    def test_only_t1_moves_become_entries(self):
        recs = []
        for tier, move in (("T0", "app:a:read"), ("T2", "app:b:write")):
            recs += [dict(r, tier=tier, move=move) for r in window_log(["a", "b", "c"], 6)]
        self.assertEqual(self.build(sorted(recs, key=lambda r: r["t"])), [])

    def test_skips_records_without_move_keeps_decision_drops(self):
        recs = window_log(["a", "b", "c"], 5)
        for r in recs:
            r["error"] = "E_NOVELTY_EXCEEDED"      # decision-level DROP in SHADOW: kept
        recs.append(rec(10 * DAY, "z", None))      # path/grammar DROP: no move
        b = BookBuilder()
        for r in recs:
            b.feed(r)
        self.assertEqual(b.stats()["skipped"], 1)
        self.assertEqual(len(b.entries(added_by="t", added_at="t")), 1)

    def test_grammar_invalid_skipped(self):
        b = BookBuilder()
        b.feed(rec(0, "a", "App:X:read"))
        b.feed(rec(1, "a", "app:x:read", ac="Ops"))
        self.assertEqual(b.stats()["skipped"], 2)

    def test_prefix_and_r_require(self):
        recs = []
        for d in range(5):
            for i, u in enumerate("abc"):
                t = d * DAY + i * 10_000
                s = f"s{u}{d}"
                recs += [rec(t, u, "app:git:read", "T0", sid=s),
                         rec(t + 1, u, "app:ci:deploy", sid=s),
                         rec(t + 2, u, "data:db:read", sid=s)]
        recs.sort(key=lambda r: r["t"])
        e = self.build(recs, prefix_len=1, r_require="intersection")
        by_move = {x["move"]: x for x in e}
        self.assertEqual(by_move["data:db:read"]["c_prefix"], ["app:ci:deploy"])
        self.assertEqual(by_move["app:ci:deploy"]["c_prefix"], [])   # C was empty
        self.assertEqual(by_move["data:db:read"]["r_require"], ["app:git:read"])

    def test_r_require_is_intersection_over_occurrences(self):
        recs = []
        for d in range(5):
            for i, u in enumerate("abc"):
                t, sid = d * DAY + i * 10_000, f"s{u}{d}"
                recs.append(rec(t, u, "app:git:read", "T0", sid=sid))
                if d == 0:   # one occurrence also has app:health:read active
                    recs.append(rec(t + 1, u, "app:health:read", "T0", sid=sid))
                recs.append(rec(t + 2, u, "data:db:read", sid=sid))
        recs.sort(key=lambda r: r["t"])
        self.assertEqual(self.build(recs, r_require="intersection")[0]["r_require"],
                         ["app:git:read"])

    def test_r_require_ttl_expiry(self):
        # git read 31 min before the T1 move: expired from R (TTL_R = 1800 s)
        recs = []
        for d in range(5):
            for i, u in enumerate("abc"):
                t = d * DAY + i * 10_000_000
                recs += [rec(t, u, "app:git:read", "T0", sid=f"s{u}{d}"),
                         rec(t + 1_860_000, u, "data:db:read", sid=f"s{u}{d}")]
        recs.sort(key=lambda r: r["t"])
        self.assertEqual(self.build(recs, r_require="intersection")[0]["r_require"], [])

    def test_delegated_record_feeds_both_sessions(self):
        recs = []
        for d in range(5):
            for i, u in enumerate("abc"):
                recs.append(rec(d * DAY + i, u, "ai:remote_session:open", ac="svc_ai",
                                sid=f"tool{d}", obo_sid=f"user{u}{d}", obo_actor_class="ops",
                                obo_user=u))
        e = {(x["actor_class"], x["move"]) for x in self.build(recs)}
        self.assertEqual(e, {("svc_ai", "ai:remote_session:open"),
                             ("ops", "ai:remote_session:open")})

    def test_time_regression_rejected(self):
        b = BookBuilder()
        b.feed(rec(10, "a", "app:x:read"))
        with self.assertRaises(ValueError):
            b.feed(rec(5, "b", "app:x:read"))

    def test_ids_deterministic_and_book_loads(self):
        e1 = self.build(window_log(["a", "b", "c"], 5))
        e2 = self.build(window_log(["a", "b", "c"], 6))
        self.assertEqual(e1[0]["id"], e2[0]["id"])
        self.assertEqual(e1[0]["id"], entry_id("ops", "app:x:read", ()))
        data = book_bytes({"version": 1, "entries": e1})
        book = parse_book(data, {"app:x:read": {"T1"}}, 4)
        self.assertEqual(book.ids(), [e1[0]["id"]])
        # a move that routes call T2 must make the loader reject the whole book (§10.2)
        with self.assertRaises(ShafError):
            parse_book(data, {"app:x:read": {"T2"}}, 4)

    def test_cli_previous_diff(self):
        import subprocess
        import sys
        root = pathlib.Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            log = pathlib.Path(d) / "log.jsonl"
            log.write_text("".join(json.dumps(r) + "\n"
                                   for r in window_log(["a", "b", "c"], 5)))
            old = pathlib.Path(d) / "old.json"
            old.write_text(json.dumps({"version": 4, "entries": [{"id": "bk_old"}]}))
            out, summ = pathlib.Path(d) / "b.json", pathlib.Path(d) / "s.json"
            r = subprocess.run([sys.executable, "-I", str(root / "tools" / "book_build.py"),
                                str(log), "--out", str(out), "--added-by", "rev",
                                "--previous", str(old), "--summary", str(summ)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            s = json.loads(summ.read_text())
            self.assertEqual(s["version"], 5)
            self.assertEqual(s["diff"]["removed"], ["bk_old"])
            self.assertEqual(len(s["diff"]["added"]), 1)


class ReplayToy(unittest.TestCase):
    """eval/replay.py on a small seeded event file."""

    @classmethod
    def setUpClass(cls):
        from eval.replay import replay
        rng = random.Random(7)
        lines = []
        for day in range(20):
            for u in range(6):
                t = day * DAY + u * 1000
                for j in range(8):
                    t += 60_000
                    r = rng.random()
                    mv, tier = (("x:local:logon", "T0") if r < 0.4 else
                                ("x:srv1:logon", "T1") if r < 0.9 else (f"x:h{u}:logon", "T1"))
                    mal = day == 15 and u == 0 and j == 3
                    if mal:
                        mv, tier = "x:dc:logon", "T1"
                    lines.append((t, f"{t},u{u},{day},user,{mv},{tier},{int(mal)}"))
        lines.sort()
        cls.tmp = tempfile.TemporaryDirectory()
        ev = pathlib.Path(cls.tmp.name) / "ev.csv"
        ev.write_text("".join(x + "\n" for _, x in lines))
        mt = {"x:local:logon": {"T0"}, "x:srv1:logon": {"T1"}, "x:dc:logon": {"T1"},
              **{f"x:h{u}:logon": {"T1"} for u in range(6)}}
        cls.res = replay("toy", str(ev), str(pathlib.Path(cls.tmp.name) / "w"), n_shadow=10,
                         move_tiers=mt, zones={"x"})

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_book_learned_common_move_only(self):
        self.assertEqual(self.res["book"]["entries"], 1)   # x:srv1:logon (6 users)

    def test_benign_holds_are_released(self):
        d = self.res["enforce"]["shaf1_decisions"]
        self.assertEqual(d["approved"], d["released_pass"])
        self.assertEqual(d.get("release_failed", 0), 0)
        self.assertEqual(d["malicious_hold_rejected"], 1)

    def test_baseline_invariants(self):
        m = self.res["enforce"]["methods"]
        self.assertEqual(m["static_rbac"]["all"]["fp_rate_events_pct"], 0.0)
        self.assertEqual(m["static_rbac"]["catch_rate_events_pct"], 0.0)
        self.assertEqual(m["stepup_t1"]["catch_rate_events_pct"], 100.0)
        # step-up flags every benign T1/T2 event and no T0 event
        self.assertEqual(m["stepup_t1"]["fp_rate_benign_t1_t2_events_pct"], 100.0)
        e = self.res["enforce"]
        self.assertAlmostEqual(m["stepup_t1"]["all"]["fp_rate_events_pct"],
                               100 * e["benign_t1_t2_events"] / e["benign_events"], places=3)
        self.assertEqual(m["shaf1"]["catch_rate_events_pct"], 100.0)

    def test_catch_causes_partition_malicious_events(self):
        e = self.res["enforce"]
        cc = e["shaf1_catch_causes"]
        m = e["methods"]["shaf1"]
        self.assertEqual(sum(cc["events"].values()), m["malicious_events"])
        self.assertEqual(m["malicious_events"] - cc["events"]["pass"],
                         m["malicious_events_flagged"])
        self.assertEqual(cc["events"]["hold"], 1)     # the off-book x:dc:logon is held
        self.assertEqual(cc["catch_rate_own_events_pct"], 100.0)
        self.assertEqual(cc["malicious_users_flagged_only_after_benign_termination"], 0)

    def test_event_counts_consistent(self):
        e = self.res["enforce"]
        n = sum(v for k, v in e["shaf1_decisions"].items() if k in ("PASS", "HOLD", "DROP"))
        mal = e["methods"]["shaf1"]["malicious_events"]
        self.assertEqual(n, e["benign_events"] + mal)


class CatchCauseSplit(unittest.TestCase):
    """malicious-event outcomes split by cause."""

    def test_classification_and_summary(self):
        from collections import defaultdict
        from core.engine import Decision
        from eval.replay import _catch_cause, _cause_summary
        term = Decision("DROP", "DROP", "E_SESSION_TERMINATED")
        self.assertEqual(_catch_cause(Decision("PASS", "PASS", None), None), "pass")
        self.assertEqual(_catch_cause(Decision("HOLD", "HOLD", None), None), "hold")
        self.assertEqual(_catch_cause(Decision("DROP", "DROP", "E_NOVELTY_EXCEEDED"), None),
                         "drop_direct")
        self.assertEqual(_catch_cause(term, "malicious"), "drop_after_malicious_termination")
        self.assertEqual(_catch_cause(term, "benign"), "drop_after_benign_termination")
        # unknown trigger is never counted as the attacker's own cause
        self.assertEqual(_catch_cause(term, None), "drop_after_benign_termination")
        causes = defaultdict(int, {"hold": 1, "drop_after_benign_termination": 3})
        users = defaultdict(set, {"hold": {"a"}, "drop_after_benign_termination": {"a", "b"}})
        sm = _cause_summary(causes, users)
        self.assertEqual(sm["catch_rate_own_events_pct"], 25.0)
        self.assertEqual(sm["malicious_users_flagged_own"], 1)
        self.assertEqual(sm["malicious_users_flagged_only_after_benign_termination"], 1)


class CatchCauseReplay(unittest.TestCase):
    """End to end: a red-team event after a benign-triggered termination."""

    def test_benign_termination_is_not_an_own_catch(self):
        from eval.replay import replay
        day_ms = 86_400_000
        lines = []
        for day in range(12):
            for u in range(4):           # benign background, same T1 move every day
                for j in range(3):
                    t = day * day_ms + u * 1000 + j * 60_000
                    lines.append((t, f"{t},u{u},{day},user,x:srv:logon,T1,0"))
        d = 11                           # ENFORCE day: u9 leaves the book 8 times, then red team
        for j in range(8):
            t = d * day_ms + 3_600_000 + j * 60_000
            lines.append((t, f"{t},u9,{d},user,x:odd{j}:logon,T1,0"))
        t = d * day_ms + 7_200_000
        lines.append((t, f"{t},u9,{d},user,x:dc:logon,T1,1"))
        t = d * day_ms + 7_300_000          # u8: red team first, then its own session ends
        lines.append((t, f"{t},u8,{d},user,x:dc:logon,T1,1"))
        for j in range(8):
            t = d * day_ms + 7_400_000 + j * 60_000
            lines.append((t, f"{t},u8,{d},user,x:dc:logon,T1,1"))
        lines.sort()
        with tempfile.TemporaryDirectory() as tmp:
            ev = pathlib.Path(tmp) / "ev.csv"
            ev.write_text("".join(x + "\n" for _, x in lines))
            mt = {"x:srv:logon": {"T1"}, "x:dc:logon": {"T1"},
                  **{f"x:odd{j}:logon": {"T1"} for j in range(8)}}
            res = replay("toy2", str(ev), str(pathlib.Path(tmp) / "w"), n_shadow=10,
                         move_tiers=mt, zones={"x"})
        e = res["enforce"]
        cc = e["shaf1_catch_causes"]
        self.assertEqual(e["shaf1_terminations_by_trigger"], {"benign": 1, "malicious": 1})
        self.assertEqual(cc["events"]["drop_after_benign_termination"], 1)      # u9
        self.assertGreater(cc["events"]["drop_after_malicious_termination"], 0)  # u8
        self.assertEqual(cc["malicious_users_flagged_own"], 1)
        self.assertEqual(cc["malicious_users_flagged_only_after_benign_termination"], 1)
        self.assertEqual(e["methods"]["shaf1"]["malicious_users_flagged"], 2)


class CommonHelpers(unittest.TestCase):
    def test_markdown_is_rendered_from_json_file(self):
        from eval.common import write_result
        with tempfile.TemporaryDirectory() as d:
            seen = {}

            def to_md(res):
                seen.update(res)
                return f"value {res['x']}\n"
            write_result("t", {"x": 1.5}, to_md, d)
            self.assertEqual((pathlib.Path(d) / "t.md").read_text(), "value 1.5\n")
            self.assertEqual(json.loads((pathlib.Path(d) / "t.json").read_text()), seen)

    def test_summary_percentiles(self):
        from eval.common import summary
        s = summary(list(range(1000, 101_000, 1000)))   # 100 samples, 1..100 µs
        self.assertEqual((s["p50_us"], s["p95_us"], s["p99_us"]), (50.0, 95.0, 99.0))


@unittest.skipUnless(SignatureVerifier().secure(), "needs oqs or cryptography (ENFORCE)")
class AdversarialInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from eval.sim_adversarial import run_all
        cls.res = run_all(20261212)

    def test_at_least_ten_scenarios_and_b2026(self):
        self.assertGreaterEqual(len(self.res["scenarios"]), 10)
        self.assertIn("b2026", self.res["scenarios"])

    def test_b2026_signing_burst_blocked(self):
        s = self.res["scenarios"]["b2026"]["shaf1"]
        self.assertEqual(s["critical_completed"], 0)
        self.assertTrue(s["session_terminated"])
        c = [x for x in s["steps"] if x["label"].startswith("(c)")]
        self.assertEqual(len(c), 50)
        # T1/T2 limit for svc_workload = 2 x SHADOW maximum (1) -> the 3rd request in 5 s drops
        prof = self.res["testbed"]["burst_profiles"]["svc_workload"]
        self.assertEqual(prof[1]["max_events"], 2)
        self.assertEqual([x["decision"] for x in c[:2]], ["HOLD", "HOLD"])
        self.assertEqual([x["error"] for x in c[2:5]], ["E_BURST"] * 3)
        self.assertEqual(c[5]["error"], "E_SESSION_TERMINATED")
        self.assertEqual(self.res["scenarios"]["b2026"]["static_rbac"]["critical_completed"], 53)

    def test_protocol_scenarios_complete_nothing(self):
        for name in ("param_tampering", "replay"):
            self.assertEqual(self.res["scenarios"][name]["shaf1"]["critical_completed"], 0)
        steps = self.res["scenarios"]["replay"]["shaf1"]["steps"]
        self.assertEqual([x.get("token_replay_accepted") for x in steps
                          if "token_replay_accepted" in x], [False])
        self.assertEqual([x.get("replayed_token_is_c2s") for x in steps
                          if "replayed_token_is_c2s" in x], [True])

    def test_t2_never_passes_without_approval(self):
        for name, sc in self.res["scenarios"].items():
            for x in sc["shaf1"]["steps"]:
                if x["tier"] == "T2" and x["decision"] == "PASS":
                    self.assertTrue(x.get("approved_by_sim"), (name, x))

    def test_mimicry_limit_is_reported(self):
        # §3.4: booked T1 steps pass; the T2 goal is held
        steps = self.res["scenarios"]["mimicry"]["shaf1"]["steps"]
        self.assertEqual(steps[-1]["decision"], "HOLD")
        self.assertGreater(self.res["scenarios"]["mimicry"]["shaf1"]["critical_completed"], 0)

    def test_deterministic_given_seed(self):
        from eval.sim_adversarial import run_all
        again = run_all(20261212)
        strip = lambda r: {k: {m: (None if v is None else {kk: vv for kk, vv in v.items()
                                                           if not kk.startswith("engine_us")
                                                           and kk != "steps"})
                               for m, v in sc.items() if m != "desc"}
                           for k, sc in r["scenarios"].items()}
        self.assertEqual(strip(self.res), strip(again))


if __name__ == "__main__":
    unittest.main()
