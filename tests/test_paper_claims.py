"""Numbers written in the paper's prose and README match results/*.json.

Tables are generated (eval/paper_tables.py, checked by `test_tables_current`).
Prose numbers are typed; each one listed here is recomputed from the JSON and
must appear in the text exactly as formatted.
"""

from __future__ import annotations

import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
RES = ROOT / "results"
PAPER = ROOT / "paper" / "shaf1_position_paper.md"
NEEDED = ("adversarial.json", "latency.json", "fp_lanl.json", "fp_cert.json")


def j(name):
    return json.loads((RES / name).read_text())


def run(fp, n, p):
    return next(r for r in fp["runs"] if r["shadow_days"] == n and r["prefix_len"] == p)


def sp(n: int) -> str:     # thousands with a thin-space style used in the paper
    return f"{n:,}".replace(",", " ")


@unittest.skipUnless(all((RES / f).exists() for f in NEEDED) and PAPER.exists(), "inputs missing")
class PaperClaims(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = PAPER.read_text()
        cls.adv, cls.lat = j("adversarial.json"), j("latency.json")
        cls.lanl, cls.cert = j("fp_lanl.json"), j("fp_cert.json")

    def has(self, s):
        self.assertTrue(s in self.text, f"not in paper: {s!r}")

    def test_tables_current(self):
        from eval.paper_tables import update
        self.assertEqual(update(check=True), [])

    def test_b2026_and_testbed(self):
        b = self.adv["scenarios"]["b2026"]
        self.has(f"{b['shaf1']['critical_completed']} of {b['shaf1']['critical_attempts']} "
                 "critical requests completed")
        self.has(f"against {b['static_rbac']['critical_completed']} of "
                 f"{b['static_rbac']['critical_attempts']} under static")
        self.has(f"{b['stepup_t1']['attacker_approval_requests']} in B-2026 against "
                 f"{b['shaf1']['attacker_approval_requests']} for SHAF-1")
        bw = self.adv["benign_week"]
        self.has(f"SHAF-1 asked {bw['shaf1']['approval_requests_per_actor_day']} approval")
        self.has(f"step-up {bw['stepup_t1']['approval_requests_per_actor_day']}, n-gram "
                 f"{bw['ngram_user']['approval_requests_per_actor_day']}")
        self.has(f"({bw['shaf1']['approval_requests_t2']} of {bw['shaf1']['approval_requests']}) "
                 "are `T2` actions")
        zero = sum(1 for v in self.adv["scenarios"].values()
                   if v["shaf1"]["critical_completed"] == 0)
        self.has(f"in {zero} of the {len(self.adv['scenarios'])} scenarios")

    def test_lanl(self):
        e = run(self.lanl, 7, 0)["enforce"]
        cc, m = e["shaf1_catch_causes"], e["methods"]
        ev = cc["events"]
        self.has(f"{m['shaf1']['malicious_events']} red-team events fall in the ENFORCE days")
        self.has(f"held {ev['hold']} of them, dropped {ev['drop_direct']} on the event itself "
                 f"and {ev['drop_after_malicious_termination']} in sessions")
        self.has(f"{ev['drop_after_benign_termination']} were dropped only because")
        self.has(f"and {ev['pass']} passed")
        self.has(f"flagged {cc['catch_rate_own_events_pct']:.1f}% of red-team events and "
                 f"{cc['malicious_users_flagged_own']} of {m['shaf1']['malicious_users']} "
                 "red-team users")
        self.has(f"{cc['malicious_users_flagged_only_after_benign_termination']} users appear")
        self.has(f"({m['shaf1']['catch_rate_events_pct']:.1f}%, "
                 f"{m['shaf1']['malicious_users_flagged']} of {m['shaf1']['malicious_users']} users)")
        t = e["shaf1_terminations_by_trigger"]
        self.has(f"{sp(t['benign'])} sessions were terminated by benign events and "
                 f"{t['malicious']} by red-team events")
        self.has(f"n-gram {m['ngram_user']['catch_rate_events_pct']:.1f}%, step-up "
                 f"{m['stepup_t1']['catch_rate_events_pct']:.0f}%")
        self.has(f"ask for {m['ngram_user']['all']['approval_requests_per_user_day_mean']:.0f} "
                 f"and {m['stepup_t1']['all']['approval_requests_per_user_day_mean']:.0f} approvals")
        self.has(f"against {m['shaf1']['all']['approval_requests_per_user_day_mean']:.2f} for SHAF-1")
        self.has(f"interrupt {m['ngram_user']['all']['user_days_with_any_flag_pct']:.1f}% and "
                 f"{m['stepup_t1']['all']['user_days_with_any_flag_pct']:.1f}% of normal")
        self.has(f"interrupted {m['shaf1']['all']['user_days_with_any_flag_pct']:.1f}% of normal "
                 "LANL user-days")
        e30 = run(self.lanl, 30, 0)["enforce"]["methods"]["shaf1"]["all"]
        self.has(f"With a 30-day book SHAF-1 interrupted "
                 f"{e30['user_days_with_any_flag_pct']:.1f}% of user-days")

    def test_cert(self):
        m = run(self.cert, 30, 0)["enforce"]["methods"]
        cc = run(self.cert, 30, 0)["enforce"]["shaf1_catch_causes"]
        self.has(f"SHAF-1 interrupted {m['shaf1']['all']['user_days_with_any_flag_pct']:.1f}% "
                 "of normal user-days")
        self.has(f"n-gram ({m['ngram_user']['all']['user_days_with_any_flag_pct']:.1f}%) or "
                 f"step-up ({m['stepup_t1']['all']['user_days_with_any_flag_pct']:.1f}%)")
        self.has(f"flagged only {cc['catch_rate_own_events_pct']:.1f}% of insider events "
                 f"({cc['malicious_users_flagged_own']} of {m['shaf1']['malicious_users']} insiders; "
                 f"{m['shaf1']['catch_rate_events_pct']:.1f}% counting all causes)")
        self.has(f"({cc['catch_rate_own_events_pct']:.1f}% of insider events flagged)")

    def test_latency(self):
        e = self.lat["engine"]["all"]
        c = self.lat["gateway"]["check_mode"]["all"]
        self.has(f"engine decides in {e['p50_us']:.1f} µs at the median and {e['p99_us']:.1f} µs "
                 "at the 99th percentile")
        self.has(f"check mode adds the HTTP hop: {c['p50_us']:.1f} µs median, "
                 f"{c['p99_us']:.1f} µs p99")


if __name__ == "__main__":
    unittest.main()
