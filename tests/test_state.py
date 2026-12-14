"""Unit tests for core/state.py (spec §7, §9.2)."""

from __future__ import annotations

import unittest

from core import canonical as cn
from core.state import LogicalClock, MonotonicClock, SessionState, StateParams


class TestExpiry(unittest.TestCase):
    def test_ttl_boundary_is_exclusive(self):
        st = SessionState("dev", StateParams(ttl_r_ms=100))
        st.apply("app:git:read", "T0", 0)
        self.assertEqual(st.snapshot(99).r_sorted, ("app:git:read",))  # 99 < 100: active
        self.assertEqual(st.snapshot(100).r_sorted, ())                  # 100 >= 100: removed

    def test_refresh_extends_life(self):
        st = SessionState("dev", StateParams(ttl_r_ms=100))
        st.apply("app:git:read", "T0", 0)
        st.apply("app:git:read", "T0", 90)
        self.assertEqual(st.snapshot(189).r_sorted, ("app:git:read",))
        self.assertEqual(st.last_seen("app:git:read"), 90)

    def test_expired_entries_are_removed_before_overflow(self):
        # An expired entry must not occupy a slot that would evict an active one.
        st = SessionState("dev", StateParams(ttl_r_ms=10, max_r=2))
        st.apply("app:a:read", "T0", 0)
        st.apply("app:b:read", "T0", 5)
        st.apply("app:c:read", "T0", 12)  # a expired at 10; b stays active
        self.assertEqual(st.snapshot(12).r_sorted, ("app:b:read", "app:c:read"))

    def test_critical_moves_do_not_expire(self):
        st = SessionState("dev", StateParams(ttl_r_ms=10))
        st.apply("data:db:read", "T1", 0)
        self.assertEqual(st.snapshot(10_000_000).c, ("data:db:read",))


class TestOverflowAndWindow(unittest.TestCase):
    def test_lru_and_byte_order_tie_break(self):
        st = SessionState("dev", StateParams(max_r=2))
        st.apply("app:b:read", "T0", 1)
        st.apply("app:a:read", "T0", 1)
        st.apply("app:c:read", "T0", 2)  # a and b tie at 1; a (smaller bytes) is evicted
        self.assertEqual(st.snapshot(3).r_sorted, ("app:b:read", "app:c:read"))

    def test_tie_break_uses_utf8_bytes_not_code_points(self):
        # Grammar is ASCII-only, so UTF-8 order equals code point order here; the
        # tie-break key is still computed from bytes as §7 requires.
        st = SessionState("dev", StateParams(max_r=1))
        st.apply("app:z:read", "T0", 1)
        st.apply("app:_:read", "T0", 1)  # '_' (0x5f) < 'z' (0x7a)
        self.assertEqual(st.snapshot(1).r_sorted, ("app:z:read",))

    def test_window_keeps_last_w_with_t2(self):
        st = SessionState("dev", StateParams(w=2))
        for i, (m, tier) in enumerate([("a:a:a", "T1"), ("b:b:b", "T2"), ("c:c:c", "T1")]):
            st.apply(m, tier, i)
        self.assertEqual(st.c_items(), ("b:b:b", "c:c:c"))

    def test_t0_never_enters_c_and_t1_never_enters_r(self):
        st = SessionState("dev")
        st.apply("app:git:read", "T0", 0)
        st.apply("data:db:read", "T1", 0)
        snap = st.snapshot(0)
        self.assertEqual(snap.r_sorted, ("app:git:read",))
        self.assertEqual(snap.c, ("data:db:read",))


class TestDigestProperties(unittest.TestCase):
    def test_snapshot_is_frozen(self):
        st = SessionState("dev")
        before = st.snapshot(0)
        d = before.digest()
        st.apply("app:git:read", "T0", 1)
        st.apply("data:db:read", "T1", 2)
        self.assertEqual(before.digest(), d)
        self.assertNotEqual(st.snapshot(3).digest(), d)

    def test_digest_matches_canonical(self):
        st = SessionState("ops")
        st.apply("app:git:read", "T0", 0)
        st.apply("app:ci:deploy", "T1", 1)
        snap = st.snapshot(2)
        self.assertEqual(snap.digest(), cn.state_digest("ops", ["app:git:read"], ["app:ci:deploy"]))
        self.assertEqual(snap.r_set(), frozenset({"app:git:read"}))


class TestFailClosed(unittest.TestCase):
    def test_bad_inputs_raise(self):
        st = SessionState("dev")
        cases = [
            lambda: st.apply("App:git:read", "T0", 0),
            lambda: st.apply("app:git:read", "T3", 0),
            lambda: st.apply("app:git:read", "t0", 0),
            lambda: st.apply("app:git:read", "T0", -1),
            lambda: st.apply("app:git:read", "T0", 1.5),
            lambda: st.apply("app:git:read", "T0", True),
            lambda: SessionState("Dev"),
            lambda: SessionState(""),
            lambda: StateParams(w=0),
            lambda: StateParams(max_r=-1),
        ]
        for i, f in enumerate(cases):
            with self.subTest(i), self.assertRaises(cn.ShafError):
                f()

    def test_time_regression_rejected_and_state_unchanged(self):
        st = SessionState("dev")
        st.apply("app:git:read", "T0", 100)
        before = st.snapshot(100).digest()
        with self.assertRaises(cn.ShafError) as cm:
            st.apply("app:wiki:read", "T0", 99)
        self.assertEqual(cm.exception.code, "E_INTERNAL")
        self.assertEqual(st.snapshot(100).digest(), before)

    def test_invalid_move_leaves_state_unchanged(self):
        st = SessionState("dev")
        st.apply("app:git:read", "T0", 0)
        before = st.snapshot(0).digest()
        with self.assertRaises(cn.ShafError):
            st.apply("app:git:READ", "T0", 0)
        self.assertEqual(st.snapshot(0).digest(), before)

    def test_new_session_defaults(self):
        st = SessionState("dev")
        self.assertEqual((st.denied_count, st.terminated), (0, False))


class TestClocks(unittest.TestCase):
    def test_logical(self):
        c = LogicalClock(5)
        self.assertEqual(c.advance(10), 15)
        with self.assertRaises(cn.ShafError):
            c.set(14)
        with self.assertRaises(cn.ShafError):
            c.advance(-1)

    def test_monotonic_non_decreasing(self):
        c = MonotonicClock()
        a, b = c.now_ms(), c.now_ms()
        self.assertIsInstance(a, int)
        self.assertLessEqual(a, b)


if __name__ == "__main__":
    unittest.main()
