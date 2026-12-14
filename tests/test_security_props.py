"""Security properties (spec §13.1 fail-closed).

Canonicalisation and state; then (below those
classes) T2 lock, Burst Guard, Novelty Budget, unsigned/broken book and
routes, grammar, unmatched route, state change during HOLD, release binding,
delegation, SHADOW mode and engine fail-closed; at the end:
approval tokens (§11.4: format, key/alg pinning and downgrade, lifetime,
expiry, signature, replay, binding incl. wrong cid and parameter change,
authorisation and self-approval, two-person rule), signature profiles and
ENFORCE start-up refusal (§12), approver registry loading (§9.8, §13.3) and
the state store.
"""

from __future__ import annotations

import ast
import os
import pathlib
import random
import secrets
import sys
import tempfile
import unittest

from core import canonical as cn
from core.state import SessionState

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORE = ROOT / "core"

# §13.2 codes that canonicalisation may produce.
ALLOWED_CODES = {
    "E_GRAMMAR", "E_PATH_INVALID", "E_PATH_BAD_ESCAPE", "E_PATH_ENCODED_FORBIDDEN",
    "E_PATH_EMPTY_SEGMENT", "E_PATH_DOT_SEGMENT", "E_PATH_INVALID_UTF8",
    "E_QUERY_BAD_ESCAPE", "E_QUERY_INVALID_UTF8", "E_JSON_INVALID", "E_ENCODING_LENGTH",
    "E_INTERNAL", "E_TOKEN_FORMAT",
}

ALPHABET = "/?&=%+.~{}\\\x00\x7f\x20abcAZ09-_:é\ud800" + "2F2E5C00C3A8GgFf"


class TestStdlibOnly(unittest.TestCase):
    """core/ uses the standard library only and never imports tools/.

    Single exception: core/oob.py may import `oqs` and
    `cryptography`, and only lazily inside a function, so importing core never
    requires them.
    """

    OPTIONAL = {"oqs", "cryptography"}

    def test_imports(self):
        stdlib = set(sys.stdlib_module_names)
        for path in sorted(CORE.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            lazy = set()
            if path.name == "oob.py":
                for fn in ast.walk(tree):
                    if isinstance(fn, ast.FunctionDef):
                        lazy |= {id(n) for n in ast.walk(fn)}
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    if node.level:  # relative import inside core
                        continue
                    names = [node.module or ""]
                for n in names:
                    top = n.split(".")[0]
                    with self.subTest(file=path.name, module=n):
                        self.assertNotEqual(top, "tools")
                        if top in self.OPTIONAL and id(node) in lazy:
                            continue
                        self.assertTrue(top in stdlib or top in ("core", "__future__"), n)


class TestCanonicalFailClosed(unittest.TestCase):
    """Random hostile inputs produce either a result or a ShafError with a §13.2 code.

    No other exception type escapes, so the engine can always map the outcome
    to a specific error code; the engine still maps anything else to E_INTERNAL.
    """

    def _fuzz(self, fn, gen, n=4000, seed=1):
        rng = random.Random(seed)
        ok = err = 0
        for _ in range(n):
            arg = gen(rng)
            try:
                fn(arg)
                ok += 1
            except cn.ShafError as e:
                self.assertIn(e.code, ALLOWED_CODES, repr(arg))
                err += 1
        self.assertGreater(err, 0)
        return ok, err

    @staticmethod
    def _rand_str(rng, n=24):
        return "".join(rng.choice(ALPHABET) for _ in range(rng.randrange(n)))

    def test_targets(self):
        def run(target):
            path, query = cn.split_target(target)
            if len(cn.parse_path(path)) == 1:
                cn.request_action("GET", target, "/{a}", ["path.a", "query.a"], None, b"")
            cn.parse_query(query)
        self._fuzz(run, lambda r: "/" + self._rand_str(r))

    def test_query(self):
        self._fuzz(cn.parse_query, self._rand_str)

    def test_bodies(self):
        seeds = [b'{"a":1}', b'[1,2,{"b":"c"}]', b'{"x":"\\u00e9"}', b'"s"', b"1e5"]

        def gen(rng):
            b = bytearray(rng.choice(seeds))
            for _ in range(rng.randrange(1, 4)):
                op = rng.randrange(3)
                i = rng.randrange(len(b) + 1)
                if op == 0:
                    b.insert(i, rng.randrange(256))
                elif op == 1 and b:
                    del b[min(i, len(b) - 1)]
                elif b:
                    b[min(i, len(b) - 1)] = rng.randrange(256)
            return bytes(b)

        self._fuzz(lambda body: cn.action_params_object(["body./a"], {}, [], "application/json", body),
                   gen, n=6000)

    def test_moves(self):
        self._fuzz(cn.check_move, lambda r: self._rand_str(r, 12) + ":" + self._rand_str(r, 6))

    def test_state_rejects_without_mutation(self):
        rng = random.Random(7)
        st = SessionState("dev")
        st.apply("app:git:read", "T0", 0)
        ref = st.snapshot(0).digest()
        for _ in range(2000):
            move = self._rand_str(rng, 10) + ":" + self._rand_str(rng, 4) + ":x"
            tier = rng.choice(["T0", "T1", "T2", "T3", "", None])
            try:
                cn.check_move(move)
                cn.check_tier(tier)
                continue  # a valid move would legitimately change state; skip
            except cn.ShafError:
                pass
            with self.assertRaises(cn.ShafError):
                st.apply(move, tier, 0)
            self.assertEqual(st.snapshot(0).digest(), ref)



# ===========================================================================
# Routes, book, engine
# ===========================================================================

import base64  # noqa: E402
import hashlib  # noqa: E402
import hmac  # noqa: E402
import json  # noqa: E402

from core.book import Book, BookEntry, load_book  # noqa: E402
from core.engine import (BurstLimit, Delegation, Engine, EngineParams,  # noqa: E402
                         Request)
from core.routes import load_routes, parse_routes  # noqa: E402
from tests.tokens import approve, registry  # noqa: E402

REG = registry()  # TEST_ONLY approver registry (UNSAFE_TEST_HMAC, TEST mode only)

ROUTES_RAW = (ROOT / "adapters" / "routes.example.json").read_bytes()
TABLE = parse_routes(ROUTES_RAW)
TEST_ONLY_CONFIG_KEY = b"TEST_ONLY config signing key, never use in production"
TEST_ONLY_KID = "TEST_ONLY_cfg_1"


def cfg_verifier(signing_input, alg, kid, sig):
    """TEST_ONLY verifier: HMAC-SHA3-256, alg pinned to UNSAFE_TEST_HMAC for one kid."""
    if kid != TEST_ONLY_KID or alg != "UNSAFE_TEST_HMAC":
        return False
    good = hmac.new(TEST_ONLY_CONFIG_KEY, signing_input, hashlib.sha3_256).digest()
    return hmac.compare_digest(good, sig)


def sign(tag, file_bytes, key=TEST_ONLY_CONFIG_KEY, alg="UNSAFE_TEST_HMAC", kid=TEST_ONLY_KID):
    mac = hmac.new(key, cn.config_signing_input(tag, file_bytes), hashlib.sha3_256).digest()
    return json.dumps({"ver": 1, "alg": alg, "kid": kid,
                       "sig": base64.b64encode(mac).decode("ascii")}).encode("utf-8")


def entry(**kw):
    e = {"id": "bk_1", "actor_class": "ops", "move": "app:ci:deploy", "c_prefix": [],
         "r_require": ["app:git:read"], "r_forbid": [],
         "support": {"distinct_users": 3, "distinct_days": 5},
         "added_by": "TEST_ONLY_reviewer", "added_at": "2026-12-01T10:00:00Z"}
    e.update(kw)
    return e


def book_bytes(*entries, version=1):
    return json.dumps({"version": version, "entries": list(entries)}).encode("utf-8")


def sid_of(n):
    return cn.sid("https://idp.test.invalid", f"TEST_ONLY_session_{n}")


SID_A, SID_B, SID_U = sid_of("a"), sid_of("b"), sid_of("user")
DEPLOY_BODY = b'{"image":"registry.test/app:1","digest":"sha256:00"}'


ACTOR = "TEST_ONLY_alice"


def req(target, method="GET", sid=SID_A, ac="ops", body=b"", ctype=None, delegation=None,
        principal=ACTOR):
    if body and ctype is None:
        ctype = "application/json"
    return Request(sid, ac, method, target, ctype, body, delegation, principal)


GIT = "/api/v1/repos/core/files"
DEPLOY = "/api/v1/deploy/staging"
SIGN = "/api/v1/wallet/sign"


def loaded_engine(**kw):
    bb = book_bytes(entry())
    eng = Engine.from_config(ROUTES_RAW, sign("ROUTESSIG", ROUTES_RAW), bb,
                             sign("BOOKSIG", bb), cfg_verifier, **{"mode": "TEST", **kw})
    assert eng.config_errors == {}, eng.config_errors
    return eng


class TestT2Lock(unittest.TestCase):
    """§6: T2 is always HOLD, for every actor_class, whatever the book says."""

    def test_t2_always_hold(self):
        # A T2 entry cannot be loaded, so it is injected past the loader on purpose.
        t2 = BookEntry("bk_t2", "ops", "wallet:signing:sign", (), frozenset(), frozenset())
        for ac in ("ops", "dev", "svc_workload", "agent_code"):
            eng = Engine(mode="TEST", approvers=REG, routes=TABLE, book=Book.from_entries([t2]))
            d = eng.decide(req(SIGN, "POST", ac=ac, body=b'{"amount":"1"}'), 0)
            self.assertEqual((d.decision, d.tier), ("HOLD", "T2"), ac)
            self.assertIsNone(d.book_entry_id)
            self.assertEqual(eng.peek(SID_A, 0).c, ())  # not applied while held

    def test_loader_rejects_t2_entry(self):
        bb = book_bytes(entry(), entry(id="bk_2", move="wallet:signing:sign"))
        with self.assertRaises(cn.ShafError) as cm:
            load_book(bb, sign("BOOKSIG", bb), cfg_verifier, TABLE, 4)
        self.assertEqual(cm.exception.code, "E_BOOK_T2_ENTRY")


class TestBurstGuard(unittest.TestCase):
    PROFILE = {"dev": (BurstLimit(10_000, 12), BurstLimit(5_000, 3, frozenset({"T1", "T2"})))}

    def eng(self, strict=False):
        return Engine(mode="TEST", approvers=REG, routes=TABLE, burst_profiles=self.PROFILE,
                      params=EngineParams(strict_burst=strict))

    def test_distinct_t0_over_limit_dropped(self):
        eng = self.eng()  # 13 distinct T0 moves (none coalesced) within 10 s
        moves = [f"app:m{i}:read" for i in range(13)]
        res = [eng.decide_mapped(SID_A, "dev", m, "T0", i * 100) for i, m in enumerate(moves)]
        self.assertTrue(all(d.decision == "PASS" for d in res[:12]))
        self.assertEqual((res[12].decision, res[12].error, res[12].alarm), ("DROP", "E_BURST", True))
        self.assertNotIn("app:m12:read", eng.peek(SID_A, 1200).r_sorted)
        self.assertEqual(eng.session_counters(SID_A), (1, False))

    def test_coalesced_not_counted(self):
        eng = self.eng()
        for i in range(100):  # one move, 10 ms apart: one non-coalesced event per 2 s
            d = eng.decide_mapped(SID_A, "dev", "app:git:read", "T0", i * 10)
            self.assertEqual(d.decision, "PASS")
            self.assertEqual(d.coalesced, i > 0)

    def test_critical_limit_and_strict_mode(self):
        for strict, want in ((False, "DROP"), (True, "HOLD")):
            eng = self.eng(strict)
            res = [eng.decide_mapped(SID_A, "dev", "net:egress:upload", "T2", i) for i in range(4)]
            self.assertEqual([d.decision for d in res[:3]], ["HOLD"] * 3)
            self.assertEqual((res[3].decision, res[3].error, res[3].alarm), (want, "E_BURST", True))

    def test_window_slides(self):
        eng = self.eng()
        for i in range(3):
            eng.decide_mapped(SID_A, "dev", "net:egress:upload", "T2", i)
        d = eng.decide_mapped(SID_A, "dev", "net:egress:upload", "T2", 5_002)
        self.assertEqual(d.decision, "HOLD")  # events at 0, 1 left (t-5000, t]

    def test_coalescing_window_expires(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE, burst_profiles={"dev": (BurstLimit(60_000, 2),)})
        res = [eng.decide_mapped(SID_A, "dev", "app:git:read", "T0", t)
               for t in (0, 1999, 2000, 3999, 4000)]
        self.assertEqual([d.coalesced for d in res], [False, True, False, True, False])
        self.assertEqual(res[4].error, "E_BURST")  # 3rd non-coalesced event in 60 s

    def test_no_profile_no_limit(self):
        eng = self.eng()
        res = [eng.decide_mapped(SID_A, "ops", f"app:m{i}:read", "T0", i) for i in range(50)]
        self.assertTrue(all(d.decision == "PASS" for d in res))


class TestNoveltyBudget(unittest.TestCase):
    def test_sixth_miss_dropped_and_window(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE, params=EngineParams(deny_limit=10))
        moves = ["iam:users:list", "data:prod_db:read", "net:egress:upload",
                 "app:ci:deploy", "ai:remote_session:open"]
        res = [eng.decide_mapped(SID_A, "ops", m, "T1", i * 1000) for i, m in enumerate(moves)]
        self.assertEqual([d.decision for d in res], ["HOLD"] * 5)
        d6 = eng.decide_mapped(SID_A, "ops", "iam:users:list", "T1", 6000)
        self.assertEqual((d6.decision, d6.error, d6.alarm), ("DROP", "E_NOVELTY_EXCEEDED", True))
        self.assertIsNone(d6.cid)  # no challenge: no approval can rescue it
        # dropped attempts are recorded too; the window is (t - 24 h, t]
        # at t = 24 h + 999 the window (999, t] still holds 1000..4000 and 6000: n = 5
        d7 = eng.decide_mapped(SID_A, "ops", "iam:users:list", "T1", 86_400_000 + 999)
        self.assertEqual(d7.decision, "DROP")
        # at t = 24 h + 6000 the window (6000, t] holds only d7: n = 1
        d8 = eng.decide_mapped(SID_A, "ops", "iam:users:list", "T1", 86_400_000 + 6000)
        self.assertEqual(d8.decision, "HOLD")

    def test_unmatched_requests_count(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE, params=EngineParams(novelty_budget=2))
        res = [eng.decide(req(f"/nope/{i}"), i) for i in range(3)]
        self.assertEqual([d.decision for d in res], ["HOLD", "HOLD", "DROP"])
        self.assertEqual(res[2].error, "E_NOVELTY_EXCEEDED")

    def test_book_hits_do_not_count(self):
        eng = loaded_engine(params=EngineParams(novelty_budget=1))
        eng.decide(req(GIT), 0)
        for i in range(5):
            d = eng.decide(req(DEPLOY, "POST", body=DEPLOY_BODY), 10 + i)
            self.assertEqual((d.decision, d.book_entry_id), ("PASS", "bk_1"))


class TestBookLoading(unittest.TestCase):
    def assertRejected(self, code, bb, sig=None, verifier=cfg_verifier, w=4):
        with self.assertRaises(cn.ShafError) as cm:
            load_book(bb, sign("BOOKSIG", bb) if sig is None else sig, verifier, TABLE, w)
        self.assertEqual(cm.exception.code, code)

    def test_valid_loads(self):
        bb = book_bytes(entry())
        self.assertEqual(load_book(bb, sign("BOOKSIG", bb), cfg_verifier, TABLE, 4).ids(), ["bk_1"])

    def test_signature_failures(self):
        bb = book_bytes(entry())
        good = sign("BOOKSIG", bb)
        doc = json.loads(good)
        bad_sigs = [
            b"", b"not json", sign("ROUTESSIG", bb),                 # wrong domain tag
            sign("BOOKSIG", bb, key=b"TEST_ONLY other key"),
            sign("BOOKSIG", bb, alg="Ed25519"),                       # alg not pinned for kid
            sign("BOOKSIG", bb, kid="TEST_ONLY_unknown"),
            json.dumps({**doc, "ver": 2}).encode(), json.dumps({**doc, "ver": True}).encode(),
            json.dumps({**doc, "extra": 1}).encode(),
            json.dumps({k: doc[k] for k in ("ver", "alg", "kid")}).encode(),
            json.dumps({**doc, "sig": doc["sig"].rstrip("=")}).encode(),   # no padding
            json.dumps({**doc, "sig": "!!" + doc["sig"]}).encode(),
        ]
        for sig in bad_sigs:
            with self.subTest(sig=sig[:40]):
                self.assertRejected("E_CONFIG_UNVERIFIED", bb, sig)
        self.assertRejected("E_CONFIG_UNVERIFIED", bb + b" ", good)       # one byte added
        self.assertRejected("E_CONFIG_UNVERIFIED", bb, good, verifier=None)

        def boom(*a):
            raise RuntimeError("verifier crashed")
        self.assertRejected("E_CONFIG_UNVERIFIED", bb, good, verifier=boom)
        self.assertRejected("E_CONFIG_UNVERIFIED", bb, good, verifier=lambda *a: 1)

    def test_content_failures(self):
        e = entry()
        cases = [
            ("E_BOOK_INVALID", b"{"),
            ("E_BOOK_INVALID", book_bytes(e, entry())),                       # duplicate id
            ("E_BOOK_INVALID", book_bytes({**e, "extra": 1})),                # unknown member
            ("E_BOOK_INVALID", book_bytes({k: v for k, v in e.items() if k != "support"})),
            ("E_BOOK_INVALID", book_bytes(e, version=0)),
            ("E_BOOK_INVALID", book_bytes(entry(move="app:git:read"))),       # T0 move
            ("E_BOOK_INVALID", book_bytes(entry(move="app:unknown:x"))),      # no route
            ("E_BOOK_INVALID", book_bytes(entry(c_prefix=["app:ci:deploy"] * 5))),  # > W
            ("E_GRAMMAR", book_bytes(entry(actor_class="Ops"))),
            ("E_GRAMMAR", book_bytes(entry(r_forbid=["iam:users"]))),
            ("E_BOOK_T2_ENTRY", book_bytes(entry(move="data:db:export"))),
        ]
        for code, bb in cases:
            with self.subTest(code=code, bb=bb[:60]):
                self.assertRejected(code, bb)

    def test_engine_without_book_holds_t1(self):
        bb = book_bytes(entry())
        eng = Engine.from_config(ROUTES_RAW, sign("ROUTESSIG", ROUTES_RAW), bb,
                                 sign("BOOKSIG", bb + b"x"), cfg_verifier, mode="TEST")
        self.assertEqual(eng.config_errors, {"book": "E_CONFIG_UNVERIFIED"})
        eng.decide(req(GIT), 0)
        d = eng.decide(req(DEPLOY, "POST", body=DEPLOY_BODY), 1)
        self.assertEqual((d.decision, d.book_entry_id), ("HOLD", None))


class TestRoutesLoading(unittest.TestCase):
    def mutate(self, fn):
        doc = json.loads(ROUTES_RAW)
        fn(doc)
        return json.dumps(doc).encode("utf-8")

    def test_rejections(self):
        def amb(d):
            d["routes"].append({**d["routes"][1], "id": "r_dup_tpl", "action_params": [],
                                "path_template": "/api/v1/repos/{name}/files"})
        cases = [
            ("E_ROUTES_INVALID", self.mutate(lambda d: d.update(unmatched_route_policy="PASS"))),
            ("E_ROUTES_INVALID", self.mutate(lambda d: d.pop("unmatched_route_policy"))),
            ("E_ROUTES_INVALID", self.mutate(lambda d: d.update(extra=1))),
            ("E_ROUTES_INVALID", self.mutate(lambda d: d["routes"][0].update(extra=1))),
            ("E_ROUTES_INVALID", self.mutate(lambda d: d["routes"][1].update(id="r_health"))),
            ("E_ROUTES_INVALID", self.mutate(lambda d: d["routes"][0].update(method="get"))),
            ("E_ROUTES_INVALID", self.mutate(lambda d: d["routes"][0].update(tier="T3"))),
            ("E_ROUTES_INVALID", self.mutate(lambda d: d["routes"][0].update(
                move="unmatched:route:unknown"))),
            ("E_ROUTES_INVALID", self.mutate(lambda d: d["routes"][1].update(
                action_params=["path.nope"]))),
            ("E_ROUTES_INVALID", self.mutate(lambda d: d["routes"][1].update(
                action_params=["body.x"]))),
            ("E_ROUTES_INVALID", self.mutate(lambda d: d.update(coalesce_ms=-1))),
            ("E_ROUTES_INVALID", self.mutate(amb)),
            ("E_GRAMMAR", self.mutate(lambda d: d["routes"][0].update(move="App:health:read"))),
            ("E_ROUTES_INVALID", b"\xff"),
        ]
        for code, raw in cases:
            with self.subTest(code=code, raw=raw[-80:]):
                with self.assertRaises(cn.ShafError) as cm:
                    load_routes(raw, sign("ROUTESSIG", raw), cfg_verifier)
                self.assertEqual(cm.exception.code, code)

    def test_tier_precedence_is_not_ambiguity(self):
        self.assertEqual(len(parse_routes(ROUTES_RAW).routes), 12)

    def test_overlap_rules(self):
        def table(*routes):
            return parse_routes(json.dumps({"version": 1, "unmatched_route_policy": "HOLD",
                                            "coalesce_ms": 0, "routes": [
                {"id": f"r{i}", "method": "GET", "path_template": tp, "move": f"a:b:c{i}",
                 "tier": tier, "action_params": []} for i, (tp, tier) in enumerate(routes)]}
            ).encode())
        # tier beats literal count (§5.4 step 1 before step 2)
        t = table(("/a/b/c", "T1"), ("/a/{x}/c", "T2"))
        self.assertEqual(t.match("GET", ["a", "b", "c"])[0].id, "r1")
        # same tier: more literal segments win; this is not ambiguous
        t = table(("/a/b/{y}", "T1"), ("/a/{x}/{y}", "T1"))
        self.assertEqual(t.match("GET", ["a", "b", "c"])[0].id, "r0")
        self.assertEqual(t.match("GET", ["a", "z", "c"])[0].id, "r1")
        # same tier, same literal count, overlapping -> the whole file is rejected
        for pair in ((("/a/{x}", "T0"), ("/a/{y}", "T0")),
                     (("/a/b/{y}", "T1"), ("/a/{x}/c", "T1"))):
            with self.assertRaises(cn.ShafError) as cm:
                table(*pair)
            self.assertEqual(cm.exception.code, "E_ROUTES_INVALID")
        # disjoint literals or different lengths do not overlap
        self.assertEqual(len(table(("/a/{x}", "T0"), ("/b/{x}", "T0"), ("/a/{x}/c", "T0"))
                             .routes), 3)

    def test_unverified_routes_hold_everything(self):
        for sig in (None, sign("ROUTESSIG", ROUTES_RAW + b" "), sign("BOOKSIG", ROUTES_RAW)):
            eng = Engine.from_config(ROUTES_RAW, sig, None, None, cfg_verifier, mode="TEST")
            self.assertEqual(eng.config_errors, {"routes": "E_CONFIG_UNVERIFIED"})
            for i in range(10):  # no Novelty / Burst accounting: never DROP
                d = eng.decide(req("/api/v1/health"), i)
                self.assertEqual((d.decision, d.error), ("HOLD", "E_CONFIG_UNVERIFIED"))
                self.assertIsNotNone(d.cid)
            self.assertEqual(eng.session_counters(SID_A), (0, False))

    def test_invalid_signed_routes_never_pass(self):
        raw = self.mutate(lambda d: d.update(unmatched_route_policy="PASS"))
        eng = Engine.from_config(raw, sign("ROUTESSIG", raw), None, None, cfg_verifier,
                                 mode="TEST")
        self.assertEqual(eng.config_errors, {"routes": "E_ROUTES_INVALID"})
        d = eng.decide(req("/api/v1/health"), 0)
        self.assertEqual((d.decision, d.move), ("HOLD", cn.UNMATCHED_MOVE))


class TestGrammarAndActor(unittest.TestCase):
    def test_bad_actor_class(self):
        for ac in (None, "", "Ops", "ops ", "o" * 33, "op:s", 5):
            eng = Engine(mode="TEST", approvers=REG, routes=TABLE)
            d = eng.decide(req("/api/v1/health", ac=ac), 0)
            self.assertEqual((d.decision, d.error), ("DROP", "E_ACTOR"), repr(ac))
            self.assertIsNone(eng.peek(SID_A, 0))  # no session is created

    def test_actor_class_fixed_per_session(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE)
        eng.decide(req("/api/v1/health"), 0)
        d = eng.decide(req("/api/v1/health", ac="dev"), 1)
        self.assertEqual((d.decision, d.error), ("DROP", "E_ACTOR"))
        self.assertEqual(eng.session_counters(SID_A), (1, False))

    def test_move_grammar(self):
        for mv in ("App:git:read", "app:git", "app:git:read:x", "app: git:read", "app:gït:read",
                   "", None, "app:git:read\n"):
            eng = Engine(mode="TEST")
            d = eng.decide_mapped(SID_A, "dev", mv, "T0", 0)
            self.assertEqual((d.decision, d.error), ("DROP", "E_GRAMMAR"), repr(mv))
            self.assertEqual(eng.peek(SID_A, 0).r_sorted, ())

    def test_path_errors_drop(self):
        cases = {"/api/v1/repos/x%2Fy/files": "E_PATH_ENCODED_FORBIDDEN",
                 "/api/v1/../v1/health": "E_PATH_DOT_SEGMENT",
                 "/api//v1/health": "E_PATH_EMPTY_SEGMENT",
                 "api/v1/health": "E_PATH_INVALID", "/api/v1/health?x=%zz": "E_QUERY_BAD_ESCAPE"}
        for target, code in cases.items():
            d = Engine(mode="TEST", approvers=REG, routes=TABLE).decide(req(target), 0)
            self.assertEqual((d.decision, d.error), ("DROP", code), target)

    def test_invalid_json_body_drop_even_unreferenced(self):
        d = Engine(mode="TEST", approvers=REG, routes=TABLE).decide(req("/api/v1/health", body=b'{"a":1,"a":2}'), 0)
        self.assertEqual((d.decision, d.error), ("DROP", "E_JSON_INVALID"))


class TestUnmatchedRoute(unittest.TestCase):
    def test_hold_with_challenge(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE)
        for method, target in (("GET", "/api/v1/unknown"), ("HEAD", "/api/v1/health"),
                               ("DELETE", GIT), ("GET", "/")):
            d = eng.decide(req(target, method), 0)
            self.assertEqual((d.decision, d.move, d.tier), ("HOLD", cn.UNMATCHED_MOVE, "T1"))
            self.assertIsNotNone(eng.challenge(d.cid))

    def test_unmatched_invalid_json_dropped(self):
        d = Engine(mode="TEST", approvers=REG, routes=TABLE).decide(req("/api/v1/unknown", "POST", body=b'{"a":NaN}'), 0)
        self.assertEqual((d.decision, d.error), ("DROP", "E_JSON_INVALID"))

    def test_drop_policy(self):
        doc = json.loads(ROUTES_RAW)
        doc["unmatched_route_policy"] = "DROP"
        eng = Engine(mode="TEST", approvers=REG, routes=parse_routes(json.dumps(doc).encode()))
        d = eng.decide(req("/api/v1/unknown"), 0)
        self.assertEqual((d.decision, d.move), ("DROP", cn.UNMATCHED_MOVE))


class TestHoldAndRelease(unittest.TestCase):
    """§8.1, §11.5: frozen S_before, current-state release, strict release binding."""

    def setUp(self):
        self.eng = Engine(mode="TEST", approvers=REG, routes=TABLE)
        self.eng.decide(req(GIT), 0)
        self.held = req(DEPLOY, "POST", body=DEPLOY_BODY)
        self.d = self.eng.decide(self.held, 1000)
        self.assertEqual(self.d.decision, "HOLD")

    def test_state_change_during_hold(self):
        ch = self.eng.challenge(self.d.cid)
        s_before = self.eng.peek(SID_A, 1000)
        self.assertEqual(ch.state_digest, s_before.digest())
        self.assertEqual(ch.display["C"], [])
        self.eng.decide(req("/api/v1/health"), 2000)          # T0 while held
        self.assertEqual(ch.state_digest, s_before.digest())  # challenge unchanged
        self.assertTrue(approve(self.eng, self.d.cid, 2500).accepted)
        r = self.eng.release(self.held, self.d.cid, 3000)
        self.assertEqual(r.decision, "PASS")
        snap = self.eng.peek(SID_A, 3000)
        self.assertIn("app:health:read", snap.r_sorted)  # kept
        self.assertEqual(snap.c, ("app:ci:deploy",))

    def assertReleaseDropped(self, request, cid, t=3000):
        r = self.eng.release(request, cid, t)
        self.assertEqual((r.decision, r.error), ("DROP", "E_RELEASE"))
        self.assertEqual(self.eng.peek(SID_A, t).c, ())

    def test_release_requires_approval(self):
        self.assertReleaseDropped(self.held, self.d.cid)

    def test_release_bindings(self):
        self.eng = Engine(mode="TEST", approvers=REG, routes=TABLE, params=EngineParams(deny_limit=100))
        self.eng.decide(req(GIT), 0)
        d = self.eng.decide(self.held, 1000)
        self.assertTrue(approve(self.eng, d.cid, 1000).accepted)
        other_body = b'{"image":"registry.test/evil:1","digest":"sha256:00"}'
        self.assertReleaseDropped(req(DEPLOY, "POST", body=other_body), d.cid)  # params
        self.assertReleaseDropped(req("/api/v1/deploy/prod", "POST", body=DEPLOY_BODY), d.cid)
        self.assertReleaseDropped(self.held, "0" * 32)                          # wrong cid
        self.assertReleaseDropped(self.held, None)
        r = self.eng.release(req(DEPLOY, "POST", sid=SID_B, body=DEPLOY_BODY), d.cid, 3000)
        self.assertEqual((r.decision, r.error), ("DROP", "E_RELEASE"))          # other session
        self.assertEqual(self.eng.release(self.held, d.cid, 3000).decision, "PASS")
        r2 = self.eng.release(self.held, d.cid, 3001)                           # single use
        self.assertEqual((r2.decision, r2.error), ("DROP", "E_RELEASE"))
        self.assertEqual(self.eng.peek(SID_A, 3001).c, ("app:ci:deploy",))

    def test_expired_challenge(self):
        a = approve(self.eng, self.d.cid, 1000 + 300_000)  # t == exp: closed
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_BINDING"))
        self.setUp()
        self.assertTrue(approve(self.eng, self.d.cid, 1000 + 299_999).accepted)
        self.assertReleaseDropped(self.held, self.d.cid, 1000 + 300_000)
        self.assertIsNone(self.eng.challenge(self.d.cid))  # purged at exp

    def test_terminated_session_cannot_release(self):
        self.assertTrue(approve(self.eng, self.d.cid, 1500).accepted)
        for i in range(3):
            self.eng.decide(req("/x/%2F"), 2000 + i)
        r = self.eng.release(self.held, self.d.cid, 3000)
        self.assertEqual((r.decision, r.error), ("DROP", "E_SESSION_TERMINATED"))

    def test_denial_and_termination(self):
        d = None
        for i in range(3):
            d = self.eng.decide(req("/x/%2F"), 2000 + i)
        self.assertTrue(d.terminate_session)
        d = self.eng.decide(req("/api/v1/health"), 3000)
        self.assertEqual((d.decision, d.error), ("DROP", "E_SESSION_TERMINATED"))


class TestDelegation(unittest.TestCase):
    """§4.5, §8.6: dual check, most restrictive decision, apply to both."""

    def dele(self, **kw):
        return Delegation(**{"user_sid": SID_U, "user_actor_class": "ops", **kw})

    def test_both_sessions_updated_on_pass(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE)
        d = eng.decide(req(GIT, ac="svc_ai_assist", delegation=self.dele()), 0)
        self.assertEqual(d.decision, "PASS")
        self.assertIn("app:git:read", eng.peek(SID_A, 0).r_sorted)
        self.assertIn("app:git:read", eng.peek(SID_U, 0).r_sorted)

    def test_user_side_miss_holds_and_binds_both(self):
        bk = [BookEntry("bk_t", "svc_ai_assist", "app:ci:deploy", (), frozenset(), frozenset())]
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE, book=Book.from_entries(bk))
        d = eng.decide(req(DEPLOY, "POST", ac="svc_ai_assist", body=DEPLOY_BODY,
                           delegation=self.dele()), 0)
        self.assertEqual((d.decision, d.book_entry_id, d.user_book_entry_id),
                         ("HOLD", "bk_t", None))
        ch = eng.challenge(d.cid)
        self.assertEqual(ch.user_sid, SID_U)
        self.assertEqual(ch.user_state_digest, eng.peek(SID_U, 0).digest())
        self.assertEqual(eng.peek(SID_A, 0).c, ())
        self.assertTrue(approve(eng, d.cid, 1).accepted)
        # §8.6: release only with the same represented user (both digests are bound).
        for dl in (None, self.dele(user_sid=SID_B)):
            r = eng.release(req(DEPLOY, "POST", ac="svc_ai_assist", body=DEPLOY_BODY,
                                delegation=dl), d.cid, 2)
            self.assertEqual((r.decision, r.error), ("DROP", "E_RELEASE"))
        r = eng.release(req(DEPLOY, "POST", ac="svc_ai_assist", body=DEPLOY_BODY,
                            delegation=self.dele()), d.cid, 2)
        self.assertEqual(r.decision, "PASS")
        self.assertEqual(eng.peek(SID_U, 2).c, ("app:ci:deploy",))
        self.assertEqual(eng.peek(SID_A, 2).c, ("app:ci:deploy",))

    def test_missing_user_session_or_deep_chain_holds(self):
        for dl in (self.dele(user_sid=None), self.dele(depth=2)):
            eng = Engine(mode="TEST", approvers=REG, routes=TABLE)
            d = eng.decide(req("/api/v1/health", ac="svc_ai_assist", delegation=dl), 0)
            self.assertEqual(d.decision, "HOLD", dl)
            self.assertIsNotNone(d.note)

    def test_user_drop_counts_in_user_session_only(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE, params=EngineParams(novelty_budget=0))
        bk = BookEntry("bk_t", "svc_ai_assist", "app:ci:deploy", (), frozenset(), frozenset())
        eng.book = Book.from_entries([bk])
        d = eng.decide(req(DEPLOY, "POST", ac="svc_ai_assist", body=DEPLOY_BODY,
                           delegation=self.dele()), 0)
        self.assertEqual((d.decision, d.error), ("DROP", "E_NOVELTY_EXCEEDED"))
        self.assertEqual(eng.session_counters(SID_U), (1, False))
        self.assertEqual(eng.session_counters(SID_A), (0, False))


class TestShadowMode(unittest.TestCase):
    def test_shadow_logs_but_passes(self):
        shadow = Engine(routes=TABLE, mode="SHADOW")
        enforce = Engine(mode="TEST", approvers=REG, routes=TABLE)  # ENFORCE decisions
        reqs = [req(GIT), req(DEPLOY, "POST", body=DEPLOY_BODY),
                req(SIGN, "POST", body=b'{"amount":"1"}'), req("/x/%2F")]
        for i, r in enumerate(reqs):
            ds, de = shadow.decide(r, i), enforce.decide(r, i)
            self.assertEqual(ds.gateway, "PASS")
            self.assertEqual((ds.decision, ds.error), (de.decision, de.error))
            self.assertEqual(shadow.peek(SID_A, i), enforce.peek(SID_A, i))
            if ds.decision == "HOLD":
                self.assertIsNone(ds.cid)  # logged, not issued

    def test_shadow_error_paths_never_pass(self):
        eng = Engine(routes=TABLE, mode="SHADOW")
        d = eng.decide(Request(SID_A, "ops", None, "/api/v1/health"), 0)  # E_INTERNAL at step 2
        self.assertEqual((d.decision, d.gateway, d.error), ("DROP", "DROP", "E_INTERNAL"))

    def test_bad_mode_refuses_to_start(self):
        with self.assertRaises(ValueError):
            Engine(mode="enforce")


class TestEngineFailClosed(unittest.TestCase):
    """§13.1: no error path yields PASS; unexpected exceptions give DROP (E_INTERNAL)."""

    def test_exceptions_become_drop(self):
        class Boom:
            def lookup(self, *a, **k):
                raise RuntimeError("boom")
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE, book=Boom())
        eng.decide(req(GIT), 0)
        d = eng.decide(req(DEPLOY, "POST", body=DEPLOY_BODY), 1)
        self.assertEqual((d.decision, d.gateway, d.error), ("DROP", "DROP", "E_INTERNAL"))
        self.assertEqual(eng.session_counters(SID_A), (1, False))
        self.assertEqual(eng.peek(SID_A, 1).c, ())

    def test_shadow_exception_is_drop(self):
        class Boom:
            def lookup(self, *a, **k):
                raise RuntimeError("boom")
        eng = Engine(routes=TABLE, book=Boom(), mode="SHADOW")
        d = eng.decide(req(DEPLOY, "POST", body=DEPLOY_BODY), 1)
        self.assertEqual((d.decision, d.gateway, d.error), ("DROP", "DROP", "E_INTERNAL"))

    def test_bad_inputs(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE)
        for bad in (Request(b"short", "ops", "GET", "/api/v1/health"),
                    Request(SID_A, "ops", None, "/api/v1/health"),
                    Request(SID_A, "ops", "GET", None),
                    Request(SID_A, "ops", "GET", "/api/v1/health", None, "not bytes"),
                    None):
            d = eng.decide(bad, 0)
            self.assertNotEqual(d.gateway, "PASS", repr(bad))
        d = Engine(mode="TEST", approvers=REG, routes=TABLE).decide(req("/api/v1/health"), -1)
        self.assertEqual((d.decision, d.error), ("DROP", "E_INTERNAL"))

    def test_time_regression(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE)
        eng.decide(req("/api/v1/health"), 100)
        d = eng.decide(req("/api/v1/health"), 99)
        self.assertEqual((d.decision, d.error), ("DROP", "E_INTERNAL"))

    def test_duplicate_cid(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE, cid_factory=lambda: "same")
        self.assertEqual(eng.decide(req(SIGN, "POST", body=b"{}"), 0).decision, "HOLD")
        d = eng.decide(req(SIGN, "POST", body=b"{}"), 1)
        self.assertEqual((d.decision, d.error), ("DROP", "E_INTERNAL"))

    def test_fuzz_never_pass_without_reason(self):
        """Random requests: PASS only for a matched T0 route or a book hit, never on error."""
        rng = random.Random(2026)
        eng = loaded_engine(params=EngineParams(deny_limit=10**9, novelty_budget=10**9))
        targets = [GIT, DEPLOY, SIGN, "/api/v1/health", "/api/v1/iam/users?filter=a",
                   "/api/v1/db/prod/rows?table=t&limit=1", "/api/v1/deploy/signing"]
        bodies = [b"", DEPLOY_BODY, b'{"a":', b'{"a":1e999}', b"\xff", b"[]"]
        n_pass = 0
        for i in range(6000):
            target = rng.choice(targets)
            if rng.random() < 0.5:
                target = "".join(c if rng.random() > 0.08 else rng.choice(ALPHABET)
                                 for c in target)
            r = Request(rng.choice([SID_A, SID_B]), rng.choice(["ops", "ops", "dev", "Ops"]),
                        rng.choice(["GET", "POST", "HEAD", "get"]), target,
                        rng.choice([None, "application/json", "text/plain"]),
                        rng.choice(bodies))
            d = eng.decide(r, i)
            self.assertIn(d.decision, ("PASS", "HOLD", "DROP"))
            self.assertEqual(d.gateway, d.decision)
            if d.decision == "PASS":
                n_pass += 1
                self.assertIsNone(d.error)
                self.assertTrue(d.tier == "T0" or d.book_entry_id is not None, d)
                self.assertIsNotNone(d.route_id)
            if d.error is not None:
                self.assertNotEqual(d.decision, "PASS")
        self.assertGreater(n_pass, 0)


# ---------------------------------------------------------------------------
# Tokens, profiles, registry, store
# ---------------------------------------------------------------------------

import base64 as _b64  # noqa: E402

from core.challenge import Challenge, NonceCache, check_token_format  # noqa: E402
from core.engine import StartupError  # noqa: E402
from core.oob import (ED25519, ML_DSA_65, UNSAFE_TEST_HMAC, Approver,  # noqa: E402
                      ApproverRegistry, Keyring, SignatureVerifier, load_approvers,
                      parse_approvers)
from core.stores import MemoryStore, StateStore  # noqa: E402
from tests.tokens import (NOW, TEST_ONLY_APPROVER_KEY, approver, make_token,  # noqa: E402
                          sign_token, wire)

TOKEN_CODES = {"E_TOKEN_FORMAT", "E_TOKEN_KEY", "E_TOKEN_LIFETIME", "E_TOKEN_EXPIRED",
               "E_TOKEN_SIG", "E_TOKEN_REPLAY", "E_TOKEN_BINDING", "E_TOKEN_AUTHZ"}
BOB_KEY = b"TEST_ONLY second approver key, never use in production"


def never_verifies(pk, msg, sig):
    """TEST_ONLY stand-in for a secure backend: it rejects every signature."""
    return False


class _TokenCase(unittest.TestCase):
    def setUp(self):
        self.eng = Engine(mode="TEST", approvers=REG, routes=TABLE,
                          params=EngineParams(deny_limit=100))
        self.held = req(SIGN, "POST", body=b'{"amount":"1","to":"0xabc"}')   # T2
        self.d = self.eng.decide(self.held, 1000)
        self.assertEqual(self.d.decision, "HOLD")
        self.ch = self.eng.challenge(self.d.cid)

    def submit(self, tok, t=2000, now=NOW, eng=None):
        raw = tok if isinstance(tok, bytes) else wire(tok)
        return (eng or self.eng).submit_approval(raw, t, now)

    def assertRejected(self, tok, code, **kw):
        a = self.submit(tok, **kw)
        self.assertEqual((a.accepted, a.error), (False, code))
        self.assertEqual((self.ch.status, self.ch.approvals), ("open", []))  # unchanged
        return a


class TestTokenValidation(_TokenCase):
    """§11.4 steps 1-7 and §11.5 with real tokens (UNSAFE_TEST_HMAC, TEST mode)."""

    def test_valid_token_approves_and_releases_once(self):
        a = self.submit(make_token(self.ch))
        self.assertEqual((a.accepted, a.error, a.status), (True, None, "approved"))
        self.assertEqual(self.ch.approvals, ["TEST_ONLY_sec_lead"])
        self.assertEqual(self.eng.release(self.held, self.d.cid, 3000).decision, "PASS")
        r = self.eng.release(self.held, self.d.cid, 3001)
        self.assertEqual((r.decision, r.error), ("DROP", "E_RELEASE"))

    def test_replay(self):
        tok = make_token(self.ch)
        self.assertTrue(self.submit(tok).accepted)
        d2 = self.eng.decide(self.held, 1500)        # a second, identical challenge
        ch2 = self.eng.challenge(d2.cid)
        a = self.submit(tok)                          # same token again
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_REPLAY"))
        a = self.submit(make_token(ch2, nonce=tok["nonce"]))   # same nonce, other cid
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_REPLAY"))
        self.assertEqual(ch2.status, "open")
        self.assertTrue(self.submit(make_token(ch2)).accepted)

    def test_nonce_kept_until_exp_plus_skew(self):
        tok = make_token(self.ch, lifetime=60)
        self.assertTrue(self.submit(tok).accepted)
        cache = self.eng._validator.nonces
        cache.purge(NOW + 60 + 30)
        self.assertEqual(len(cache), 1)               # kept through exp + MAX_CLOCK_SKEW
        cache.purge(NOW + 60 + 31)
        self.assertEqual(len(cache), 0)

    def test_forged_token_does_not_burn_nonce(self):
        good = make_token(self.ch)
        forged = dict(good, sig=_b64.b64encode(b"\x00" * 32).decode())
        self.assertRejected(forged, "E_TOKEN_SIG")
        self.assertTrue(self.submit(good).accepted)

    def test_expired_and_future_tokens(self):
        self.assertRejected(make_token(self.ch, now=NOW - 60, lifetime=60), "E_TOKEN_EXPIRED")
        self.assertRejected(make_token(self.ch, now=NOW - 120, lifetime=120), "E_TOKEN_EXPIRED")
        self.assertRejected(make_token(self.ch, now=NOW + 31), "E_TOKEN_EXPIRED")  # iat > now+skew
        self.assertTrue(self.submit(make_token(self.ch, now=NOW + 30)).accepted)   # boundary

    def test_lifetime(self):
        for life in (121, 0, -5):
            self.assertRejected(make_token(self.ch, lifetime=life), "E_TOKEN_LIFETIME")
        self.assertTrue(self.submit(make_token(self.ch, lifetime=120)).accepted)

    def test_parameter_change(self):
        other = self.eng.decide(req(SIGN, "POST", body=b'{"amount":"1000","to":"0xevil"}'), 1100)
        other_ch = self.eng.challenge(other.cid)
        tok = make_token(self.ch, action_digest=other_ch.action_digest.hex())
        self.assertRejected(tok, "E_TOKEN_BINDING")
        self.assertTrue(self.submit(make_token(self.ch)).accepted)
        changed = req(SIGN, "POST", body=b'{"amount":"1000","to":"0xabc"}')
        r = self.eng.release(changed, self.d.cid, 3000)              # approved, params changed
        self.assertEqual((r.decision, r.error), ("DROP", "E_RELEASE"))

    def test_binding_fields(self):
        z = "0" * 64
        for field, val in (("sid", z), ("state_digest", z), ("move", "wallet:signing:list"),
                           ("action_digest", z)):
            with self.subTest(field=field):
                self.assertRejected(make_token(self.ch, **{field: val}), "E_TOKEN_BINDING")

    def test_wrong_cid(self):
        self.assertRejected(make_token(self.ch, cid="0" * 32), "E_TOKEN_BINDING")   # unknown
        other = self.eng.decide(req(SIGN, "POST", body=b'{"amount":"2","to":"0xabc"}'), 1100)
        # Other cid, this challenge's other fields: every field must match one record.
        tok = make_token(self.ch, cid=other.cid)
        a = self.submit(tok)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_BINDING"))
        # ... and a token for the other challenge cannot release this one.
        self.assertTrue(self.submit(make_token(self.eng.challenge(other.cid))).accepted)
        r = self.eng.release(self.held, self.d.cid, 3000)
        self.assertEqual((r.decision, r.error), ("DROP", "E_RELEASE"))

    def test_state_change_during_hold_keeps_binding(self):
        self.eng.decide(req("/api/v1/health"), 1500)       # T0 while held
        self.assertNotEqual(self.eng.peek(SID_A, 1500).digest(), self.ch.state_digest)
        self.assertTrue(self.submit(make_token(self.ch)).accepted)  # bound to S_before
        self.assertEqual(self.eng.release(self.held, self.d.cid, 3000).decision, "PASS")

    def test_challenge_not_open(self):
        self.assertTrue(self.submit(make_token(self.ch)).accepted)
        a = self.submit(make_token(self.ch))                       # already approved
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_BINDING"))
        self.eng.release(self.held, self.d.cid, 3000)
        a = self.submit(make_token(self.ch), t=3001)               # consumed
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_BINDING"))

    def test_shadow_has_nothing_to_approve(self):
        eng = Engine(routes=TABLE, mode="SHADOW", approvers=None)
        d = eng.decide(self.held, 0)
        self.assertIsNone(d.cid)
        a = self.submit(make_token(self.ch), eng=eng, t=1)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_KEY"))   # no registry

    def test_format(self):
        good = make_token(self.ch)
        bad = []
        for k in good:
            bad.append({x: y for x, y in good.items() if x != k})       # missing member
        bad += [dict(good, extra=1), dict(good, ver=2), dict(good, ver=True),
                dict(good, iat=float(NOW)), dict(good, cid=good["cid"].upper()),
                dict(good, nonce=good["nonce"][:-2]), dict(good, sid=good["sid"] + "00"),
                dict(good, move="Wallet:signing:sign"), dict(good, kid=""),
                dict(good, approver=7), dict(good, sig=""), dict(good, sig=good["sig"].rstrip("=")),
                dict(good, sig="-" + good["sig"][1:]), dict(good, iat=-1),
                dict(good, exp=2**63), dict(good, kid="\ud800"), dict(good, kid="k" * 70000)]
        for tok in bad:
            with self.subTest(tok=sorted(tok)):
                self.assertRejected(tok, "E_TOKEN_FORMAT")
        # Non-canonical base64: same 32 decoded bytes, unused low bits of the last
        # character set. Accepting it would make the token text malleable.
        alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        sg = good["sig"]
        odd = sg[:42] + alpha[alpha.index(sg[42]) ^ 1] + sg[43:]
        self.assertEqual(_b64.b64decode(odd), _b64.b64decode(sg))
        self.assertRejected(dict(good, sig=odd), "E_TOKEN_FORMAT")
        raw = wire(good)
        for blob in (b"", b"[]", b"null", b"{", raw[:-1], raw.replace(b'"ver": 1', b'"ver": 1.0'),
                     raw.replace(b"{", b'{"ver": 1, ', 1), b"\xff" + raw, b" " * 20000,
                     b"[" * 5000 + b"]" * 5000):
            with self.subTest(blob=blob[:40]):
                self.assertRejected(blob, "E_TOKEN_FORMAT")
        self.assertRejected("not bytes".encode("utf-16"), "E_TOKEN_FORMAT")

    def test_key_and_alg_downgrade(self):
        # Registry pins Ed25519 for this kid; the token claims UNSAFE_TEST_HMAC (downgrade).
        pinned = Approver("TEST_ONLY_ed#1", "TEST_ONLY_sec_lead", ED25519, bytes(32),
                          frozenset(cn.TIERS), frozenset({"wallet"}))
        eng = Engine(mode="TEST", approvers=ApproverRegistry([pinned]), routes=TABLE)
        ch = eng.challenge(eng.decide(self.held, 0).cid)
        a = self.submit(make_token(ch, kid="TEST_ONLY_ed#1"), eng=eng, t=1)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_KEY"))
        # Token claims the pinned alg but carries an HMAC: the Ed25519 check fails.
        a = self.submit(make_token(ch, kid="TEST_ONLY_ed#1", alg=ED25519), eng=eng, t=1)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_SIG"))
        # Registry pins UNSAFE_TEST_HMAC; token says Ed25519 / ML-DSA-65.
        for alg in (ED25519, ML_DSA_65, "none", "HS256"):
            self.assertRejected(make_token(self.ch, alg=alg), "E_TOKEN_KEY")
        self.assertRejected(make_token(self.ch, kid="TEST_ONLY_unknown#1"), "E_TOKEN_KEY")
        self.assertRejected(make_token(self.ch, name="TEST_ONLY_mallory"), "E_TOKEN_KEY")

    def test_signature(self):
        self.assertRejected(make_token(self.ch, key=b"TEST_ONLY wrong key 0123456789"),
                            "E_TOKEN_SIG")
        tok = make_token(self.ch)
        tampered = dict(tok, exp=tok["exp"] - 1)   # changed after signing
        self.assertRejected(tampered, "E_TOKEN_SIG")

    def test_registry_not_loaded(self):
        eng = Engine(mode="TEST", approvers=None, routes=TABLE)
        ch = eng.challenge(eng.decide(self.held, 0).cid)
        a = self.submit(make_token(ch), eng=eng, t=1)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_KEY"))

    def test_fuzz_never_approves_mutated_token(self):
        rng = random.Random(2027)
        raw = wire(make_token(self.ch))
        for _ in range(3000):
            b = bytearray(raw)
            for _ in range(rng.randrange(1, 4)):
                i = rng.randrange(len(b))
                b[i] = rng.randrange(256)
            a = self.submit(bytes(b))
            if a.accepted:       # only a mutation that leaves the token unchanged in meaning
                self.assertEqual(json.loads(bytes(b)), json.loads(raw))
                return
            self.assertIn(a.error, TOKEN_CODES)


class TestApprovalAuthz(_TokenCase):
    """§11.4 step 8, two-person rule (§17 approvals_required)."""

    def test_tier_and_zone(self):
        reg = ApproverRegistry([approver(tiers=("T1",)), approver(kid="k2", name="bob",
                                                                  key=BOB_KEY, zones=("data",))])
        eng = Engine(mode="TEST", approvers=reg, routes=TABLE)
        ch = eng.challenge(eng.decide(self.held, 0).cid)          # wallet, T2
        a = self.submit(make_token(ch), eng=eng, t=1)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_AUTHZ"))
        a = self.submit(make_token(ch, kid="k2", name="bob", key=BOB_KEY), eng=eng, t=1)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_AUTHZ"))

    def test_self_approval(self):
        reg = ApproverRegistry([approver(name=ACTOR)])
        eng = Engine(mode="TEST", approvers=reg, routes=TABLE)
        ch = eng.challenge(eng.decide(self.held, 0).cid)
        a = self.submit(make_token(ch, name=ACTOR), eng=eng, t=1)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_AUTHZ"))

    def test_unknown_actor_identity_fails_closed(self):
        d = self.eng.decide(req(SIGN, "POST", body=b"{}", principal=None), 1100)
        a = self.submit(make_token(self.eng.challenge(d.cid)))
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_AUTHZ"))

    def test_represented_user_cannot_approve(self):
        reg = ApproverRegistry([approver(name="TEST_ONLY_user")])
        eng = Engine(mode="TEST", approvers=reg, routes=TABLE)
        dl = Delegation(SID_U, "ops", user_principal="TEST_ONLY_user")
        d = eng.decide(req(SIGN, "POST", ac="svc_ai_assist", body=b"{}", delegation=dl), 0)
        ch = eng.challenge(d.cid)
        self.assertEqual(ch.principals, frozenset({ACTOR, "TEST_ONLY_user"}))
        a = self.submit(make_token(ch, name="TEST_ONLY_user"), eng=eng, t=1)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_AUTHZ"))

    def test_two_person_rule(self):
        reg = ApproverRegistry([approver(), approver(kid="TEST_ONLY_sec_lead#2027-01"),
                                approver(kid="k_bob", name="TEST_ONLY_bob", key=BOB_KEY)])
        eng = Engine(mode="TEST", approvers=reg, routes=TABLE,
                     params=EngineParams(approvals_required={"T0": 1, "T1": 1, "T2": 2}))
        ch = eng.challenge(eng.decide(self.held, 0).cid)
        a = self.submit(make_token(ch), eng=eng, t=1)
        self.assertEqual((a.accepted, a.status), (True, "open"))
        r = eng.release(self.held, ch.cid, 2)
        self.assertEqual((r.decision, r.error), ("DROP", "E_RELEASE"))   # one approval only
        # Same approver, second key: does not count.
        a = self.submit(make_token(ch, kid="TEST_ONLY_sec_lead#2027-01"), eng=eng, t=3)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_AUTHZ"))
        a = self.submit(make_token(ch, kid="k_bob", name="TEST_ONLY_bob", key=BOB_KEY),
                        eng=eng, t=4)
        self.assertEqual((a.accepted, a.status), (True, "approved"))
        self.assertEqual(ch.approvals, ["TEST_ONLY_sec_lead", "TEST_ONLY_bob"])
        self.assertEqual(eng.release(self.held, ch.cid, 5).decision, "PASS")

    def test_bad_approvals_required(self):
        for bad in ({"T2": 2}, {"T0": 1, "T1": 1, "T2": 0}, {"T0": 1, "T1": True, "T2": 1}):
            with self.assertRaises(ValueError):
                EngineParams(approvals_required=bad)


class TestProfilesAndStartup(unittest.TestCase):
    """§12: profile preference, UNSAFE_TEST_HMAC confinement, ENFORCE start-up refusal."""

    def test_preference_order(self):
        both = {ML_DSA_65: never_verifies, ED25519: never_verifies}
        self.assertEqual(SignatureVerifier(backends=both).preferred(), ML_DSA_65)
        self.assertEqual(SignatureVerifier(backends={ED25519: never_verifies}).preferred(),
                         ED25519)
        self.assertEqual(SignatureVerifier(backends={}, allow_unsafe_test=True).preferred(),
                         UNSAFE_TEST_HMAC)
        with self.assertRaises(StartupError):
            SignatureVerifier(backends={}).preferred()
        with self.assertRaises(ValueError):
            SignatureVerifier(backends={UNSAFE_TEST_HMAC: never_verifies})

    def test_unsafe_hmac_only_in_test(self):
        mac = cn.sha3(b"x")
        self.assertFalse(SignatureVerifier(backends={}).verify(UNSAFE_TEST_HMAC, b"k" * 32, b"m", mac))

    def test_enforce_refuses_to_start(self):
        secure = SignatureVerifier(backends={ED25519: never_verifies})
        cases = [dict(verifier=SignatureVerifier(backends={})),                 # no secure verifier
                 dict(verifier=SignatureVerifier(backends={ED25519: never_verifies},
                                                 allow_unsafe_test=True)),
                 dict(verifier=secure, approvers=REG)]                          # HMAC approver key
        for kw in cases:
            with self.subTest(kw=sorted(kw)), self.assertRaises(StartupError):
                Engine(routes=TABLE, mode="ENFORCE", **kw)
        eng = Engine(routes=TABLE, mode="ENFORCE", verifier=secure)            # starts
        self.assertEqual(eng.decide(req("/api/v1/health"), 0).decision, "PASS")

    def test_enforce_default_depends_on_installed_backend(self):
        if SignatureVerifier().secure():
            Engine(routes=TABLE)
        else:
            with self.assertRaises(StartupError):
                Engine(routes=TABLE)

    def test_enforce_config_verifier_must_be_secure_keyring(self):
        secure = SignatureVerifier(backends={ED25519: never_verifies})
        unsafe_ring = Keyring({TEST_ONLY_KID: (UNSAFE_TEST_HMAC, TEST_ONLY_CONFIG_KEY)},
                              SignatureVerifier(allow_unsafe_test=True))
        for v in (cfg_verifier, unsafe_ring, None):
            with self.assertRaises(StartupError):
                Engine.from_config(ROUTES_RAW, sign("ROUTESSIG", ROUTES_RAW), None, None, v,
                                   verifier=secure)
        ring = Keyring({"cfg#1": (ED25519, bytes(32))}, secure)
        eng = Engine.from_config(ROUTES_RAW, sign("ROUTESSIG", ROUTES_RAW), None, None, ring,
                                 verifier=secure)
        self.assertEqual(eng.config_errors, {"routes": "E_CONFIG_UNVERIFIED"})  # never verifies
        d = eng.decide(req("/api/v1/health"), 0)
        self.assertEqual((d.decision, d.error), ("HOLD", "E_CONFIG_UNVERIFIED"))

    def test_keyring_pins_alg(self):
        tv = SignatureVerifier(allow_unsafe_test=True)
        ring = Keyring({TEST_ONLY_KID: (UNSAFE_TEST_HMAC, TEST_ONLY_CONFIG_KEY)}, tv)
        si = cn.config_signing_input("ROUTESSIG", ROUTES_RAW)
        mac = hmac.new(TEST_ONLY_CONFIG_KEY, si, hashlib.sha3_256).digest()
        self.assertTrue(ring(si, UNSAFE_TEST_HMAC, TEST_ONLY_KID, mac))
        self.assertFalse(ring(si, ED25519, TEST_ONLY_KID, mac))
        self.assertFalse(ring(si, UNSAFE_TEST_HMAC, "other", mac))
        self.assertFalse(ring(si + b"x", UNSAFE_TEST_HMAC, TEST_ONLY_KID, mac))
        with self.assertRaises(StartupError):
            Keyring({TEST_ONLY_KID: (UNSAFE_TEST_HMAC, TEST_ONLY_CONFIG_KEY)}, SignatureVerifier())
        for bad in ({"k": (ED25519, bytes(31))}, {"k": (ML_DSA_65, bytes(32))},
                    {"k": ("RS256", bytes(32))}, {"": (ED25519, bytes(32))},
                    {"k": (UNSAFE_TEST_HMAC, b"short")}):
            with self.assertRaises(ValueError):
                Keyring(bad, tv)

    def test_verifier_never_raises(self):
        def boom(pk, msg, sig):
            raise RuntimeError("boom")
        v = SignatureVerifier(backends={ED25519: boom})
        self.assertFalse(v.verify(ED25519, bytes(32), b"m", b"s"))
        self.assertFalse(v.verify(None, bytes(32), b"m", b"s"))

    @unittest.skipUnless(ED25519 in SignatureVerifier().available(), "cryptography not installed")
    def test_real_ed25519(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        sk = Ed25519PrivateKey.generate()
        pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        v = SignatureVerifier()
        self.assertTrue(v.verify(ED25519, pk, b"m", sk.sign(b"m")))
        self.assertFalse(v.verify(ED25519, pk, b"n", sk.sign(b"m")))

    @unittest.skipUnless(ML_DSA_65 in SignatureVerifier().available(), "oqs not installed")
    def test_real_ml_dsa_65(self):
        import oqs
        with oqs.Signature(ML_DSA_65) as s:
            pk = s.generate_keypair()
            sig = s.sign(b"m")
        v = SignatureVerifier()
        self.assertTrue(v.verify(ML_DSA_65, pk, b"m", sig))
        self.assertFalse(v.verify(ML_DSA_65, pk, b"n", sig))


HAVE_REAL = {ML_DSA_65, ED25519} <= set(SignatureVerifier().available())


class TestRealCryptoEnforce(unittest.TestCase):
    """ENFORCE end to end with real signatures: Ed25519 config keys,
    ML-DSA-65 and Ed25519 approver keys. All keys are generated per run (secrets-grade
    RNG inside the libraries); nothing here is a fixed key."""

    def test_rfc8032_ed25519_known_answer(self):
        if ED25519 not in SignatureVerifier().available():
            self.skipTest("cryptography not installed")
        # RFC 8032 §7.1, TEST 1 (empty message).
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        v = SignatureVerifier()
        self.assertTrue(v.verify(ED25519, pk, b"", sig))
        self.assertFalse(v.verify(ED25519, pk, b"\x00", sig))

    @unittest.skipUnless(HAVE_REAL, "oqs and cryptography needed")
    def test_enforce_end_to_end(self):
        import oqs
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        def raw(pub):
            return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)

        cfg_sk = Ed25519PrivateKey.generate()
        ring = Keyring({"cfg#1": (ED25519, raw(cfg_sk.public_key()))}, SignatureVerifier())

        def cfg_sig(tag, data):
            sig = cfg_sk.sign(cn.config_signing_input(tag, data))
            return json.dumps({"ver": 1, "alg": ED25519, "kid": "cfg#1",
                               "sig": _b64.b64encode(sig).decode()}).encode()

        ml = oqs.Signature(ML_DSA_65)
        ml_pk = ml.generate_keypair()
        ed_sk = Ed25519PrivateKey.generate()
        reg = json.dumps({"version": 1, "approvers": [
            {"kid": "alice#pq", "approver": "alice", "alg": ML_DSA_65,
             "public_key": _b64.b64encode(ml_pk).decode(), "allowed_tiers": ["T1", "T2"],
             "allowed_zones": ["wallet"]},
            {"kid": "bob#ed", "approver": "bob", "alg": ED25519,
             "public_key": _b64.b64encode(raw(ed_sk.public_key())).decode(),
             "allowed_tiers": ["T1", "T2"], "allowed_zones": ["wallet"]}]}).encode()
        eng = Engine.from_config(ROUTES_RAW, cfg_sig("ROUTESSIG", ROUTES_RAW), None, None, ring,
                                 approvers_bytes=reg, approvers_sig=cfg_sig("APPROVERSSIG", reg),
                                 mode="ENFORCE",
                                 params=EngineParams(approvals_required={"T0": 1, "T1": 1, "T2": 2}))
        self.assertEqual((eng.mode, eng.config_errors), ("ENFORCE", {}))
        held = req(SIGN, "POST", body=b'{"amount":"1","to":"0xabc"}')
        d = eng.decide(held, 0)
        self.assertEqual(d.decision, "HOLD")
        ch = eng.challenge(d.cid)

        def token(kid, name, alg, signer):
            t = {"ver": 1, "alg": alg, "kid": kid, "cid": ch.cid, "sid": ch.sid.hex(),
                 "state_digest": ch.state_digest.hex(), "move": ch.move,
                 "action_digest": ch.action_digest.hex(), "nonce": secrets.token_hex(16),
                 "iat": NOW, "exp": NOW + 60, "approver": name}
            t["sig"] = _b64.b64encode(signer(cn.token_bytes(t))).decode()
            return t

        # HMAC token in ENFORCE: kid unknown to the registry -> rejected.
        a = eng.submit_approval(wire(make_token(ch)), 1, NOW)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_KEY"))
        # ML-DSA-65 token with one byte of the signature flipped -> E_TOKEN_SIG.
        bad = token("alice#pq", "alice", ML_DSA_65, ml.sign)
        sb = bytearray(_b64.b64decode(bad["sig"]))
        sb[10] ^= 1
        bad["sig"] = _b64.b64encode(bytes(sb)).decode()
        a = eng.submit_approval(wire(bad), 1, NOW)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_SIG"))
        # Downgrade: alice's kid with an Ed25519 signature -> E_TOKEN_KEY.
        a = eng.submit_approval(wire(token("alice#pq", "alice", ED25519, ed_sk.sign)), 1, NOW)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_KEY"))
        # Two-person rule with real signatures: ML-DSA-65 (alice) + Ed25519 (bob).
        a = eng.submit_approval(wire(token("alice#pq", "alice", ML_DSA_65, ml.sign)), 2, NOW)
        self.assertEqual((a.accepted, a.status), (True, "open"))
        a = eng.submit_approval(wire(token("bob#ed", "bob", ED25519, ed_sk.sign)), 3, NOW)
        self.assertEqual((a.accepted, a.status), (True, "approved"))
        r = eng.release(held, d.cid, 4)
        self.assertEqual((r.decision, r.gateway), ("PASS", "PASS"))
        ml.free()

    def test_no_auto_install_of_liboqs(self):
        """core/oob.py never lets liboqs-python download/build liboqs at import."""
        from unittest import mock
        from core import oob
        with tempfile.TemporaryDirectory() as empty, \
                mock.patch.dict(os.environ, {"OQS_INSTALL_PATH": empty}), \
                mock.patch("ctypes.util.find_library", return_value=None):
            self.assertFalse(oob._liboqs_present())
            self.assertNotIn(ML_DSA_65, oob._load_backends())
            self.assertEqual(os.listdir(empty), [])   # nothing downloaded or built


def _reg_entry(**kw):
    e = {"kid": "TEST_ONLY_sec_lead#2026-12", "approver": "TEST_ONLY_sec_lead",
         "alg": UNSAFE_TEST_HMAC,
         "public_key": _b64.b64encode(TEST_ONLY_APPROVER_KEY).decode("ascii"),
         "allowed_tiers": ["T1", "T2"], "allowed_zones": ["data", "wallet"]}
    e.update(kw)
    return e


def _reg_bytes(*entries, version=1):
    return json.dumps({"version": version, "approvers": list(entries)}).encode("utf-8")


class TestApproverRegistry(unittest.TestCase):
    """§11.4 registry, signed with approvers.sig (§9.8); atomic (§13.3)."""

    TV = SignatureVerifier(allow_unsafe_test=True)

    def test_signed_registry_loads_and_approves(self):
        rb = _reg_bytes(_reg_entry())
        eng = Engine.from_config(ROUTES_RAW, sign("ROUTESSIG", ROUTES_RAW), None, None,
                                 cfg_verifier, mode="TEST", approvers_bytes=rb,
                                 approvers_sig=sign("APPROVERSSIG", rb))
        self.assertEqual(eng.config_errors, {})
        self.assertEqual(eng.approvers.kids(), ("TEST_ONLY_sec_lead#2026-12",))
        held = req(SIGN, "POST", body=b"{}")
        ch = eng.challenge(eng.decide(held, 0).cid)
        self.assertTrue(eng.submit_approval(wire(make_token(ch)), 1, NOW).accepted)
        self.assertEqual(eng.release(held, ch.cid, 2).decision, "PASS")

    def test_unverified_registry_accepts_no_token(self):
        rb = _reg_bytes(_reg_entry())
        for sig in (None, sign("APPROVERSSIG", rb + b" "), sign("BOOKSIG", rb),
                    sign("APPROVERSSIG", rb, alg=ED25519)):
            eng = Engine.from_config(ROUTES_RAW, sign("ROUTESSIG", ROUTES_RAW), None, None,
                                     cfg_verifier, mode="TEST", approvers_bytes=rb,
                                     approvers_sig=sig)
            self.assertEqual(eng.config_errors, {"approvers": "E_CONFIG_UNVERIFIED"})
            ch = eng.challenge(eng.decide(req(SIGN, "POST", body=b"{}"), 0).cid)
            a = eng.submit_approval(wire(make_token(ch)), 1, NOW)
            self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_KEY"))

    def test_content_rejected_whole(self):
        good = _reg_entry()
        cases = [b"[]", b"{", _reg_bytes(good, version=2), _reg_bytes(good, good),
                 _reg_bytes(good, _reg_entry(approver="x", allowed_tiers=["T3"])),
                 _reg_bytes(_reg_entry(allowed_tiers=[])), _reg_bytes(_reg_entry(allowed_zones=["Data"])),
                 _reg_bytes(_reg_entry(allowed_zones=["data", "data"])),
                 _reg_bytes(_reg_entry(alg="RS256")), _reg_bytes(_reg_entry(public_key="***")),
                 _reg_bytes(_reg_entry(public_key=_b64.b64encode(b"short").decode())),
                 _reg_bytes(_reg_entry(alg=ED25519)),            # 47-byte key is not Ed25519
                 _reg_bytes(dict(good, extra=1)), _reg_bytes(_reg_entry(kid="")),
                 _reg_bytes(_reg_entry(approver=5)),
                 json.dumps({"version": 1, "approvers": [], "x": 1}).encode()]
        for rb in cases:
            with self.subTest(rb=rb[:70]):
                with self.assertRaises(cn.ShafError) as cm:
                    load_approvers(rb, sign("APPROVERSSIG", rb), cfg_verifier, self.TV)
                self.assertEqual(cm.exception.code, "E_APPROVERS_INVALID")

    def test_approver_key_distinct_from_config_key(self):
        ring = Keyring({TEST_ONLY_KID: (UNSAFE_TEST_HMAC, TEST_ONLY_CONFIG_KEY)}, self.TV)
        same_key = _reg_bytes(_reg_entry(
            public_key=_b64.b64encode(TEST_ONLY_CONFIG_KEY).decode()))
        same_kid = _reg_bytes(_reg_entry(kid=TEST_ONLY_KID))
        for rb in (same_key, same_kid):
            with self.assertRaises(cn.ShafError) as cm:
                load_approvers(rb, sign("APPROVERSSIG", rb), ring, self.TV)
            self.assertEqual(cm.exception.code, "E_APPROVERS_INVALID")
        ok = _reg_bytes(_reg_entry())
        self.assertEqual(len(load_approvers(ok, sign("APPROVERSSIG", ok), ring, self.TV)), 1)

    def test_unsafe_key_outside_test_mode(self):
        rb = _reg_bytes(_reg_entry())
        with self.assertRaises(StartupError):
            parse_approvers(rb, SignatureVerifier(backends={ED25519: never_verifies}))


class TestStores(unittest.TestCase):
    def test_purge_expired_challenges(self):
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE)
        held = req(SIGN, "POST", body=b"{}")
        cids = [eng.decide(held, t).cid for t in (0, 10, 20)]
        self.assertEqual(eng.store.counts(), (1, 3))
        eng.decide(req("/api/v1/health"), 300_010)   # exp of the first two reached
        self.assertEqual(eng.store.counts(), (1, 1))
        self.assertIsNone(eng.challenge(cids[0]))
        self.assertIsNotNone(eng.challenge(cids[2]))
        a = approve(eng, cids[0], 300_011)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_BINDING"))

    def test_duplicate_cid_rejected(self):
        st = MemoryStore()
        ch = Challenge("a" * 32, bytes(32), "ops", bytes(32), None, None, "app:x:y", "T1",
                       "GET", "/", {}, bytes(32), {}, 0, 10)
        st.add_challenge(ch)
        with self.assertRaises(cn.ShafError):
            st.add_challenge(ch)
        self.assertEqual(st.purge_challenges(9), 0)
        self.assertEqual(st.purge_challenges(10), 1)

    def test_store_returning_wrong_challenge(self):
        """Defence in depth: the token's cid is compared with the record, not only used
        as the lookup key."""
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE)
        held = req(SIGN, "POST", body=b"{}")
        ch = eng.challenge(eng.decide(held, 0).cid)

        class Confused(MemoryStore):
            def get_challenge(self, cid):
                return ch
        eng.store.__class__ = Confused
        a = eng.submit_approval(wire(make_token(ch, cid="f" * 32)), 1, NOW)
        self.assertEqual((a.accepted, a.error), (False, "E_TOKEN_BINDING"))

    def test_broken_store_fails_closed(self):
        class Broken(MemoryStore):
            def get_session(self, sid):
                raise OSError("store down")
        eng = Engine(mode="TEST", approvers=REG, routes=TABLE, store=Broken())
        d = eng.decide(req("/api/v1/health"), 0)
        self.assertEqual((d.decision, d.error), ("DROP", "E_INTERNAL"))
        self.assertEqual(eng.release(req(GIT), "a" * 32, 1).decision, "DROP")
        with self.assertRaises(ValueError):
            Engine(mode="TEST", store=object())
        self.assertTrue(issubclass(MemoryStore, StateStore))

    def test_nonce_cache(self):
        c = NonceCache()
        self.assertTrue(c.check_and_add("n1", 100, 0))
        self.assertFalse(c.check_and_add("n1", 100, 50))
        self.assertFalse(c.check_and_add("n1", 100, 100))   # kept through keep_until
        self.assertTrue(c.check_and_add("n1", 300, 101))     # purged after it
        self.assertEqual(len(c), 1)

    def test_check_token_format_is_pure(self):
        tok = make_token(Challenge("b" * 32, bytes(32), "ops", bytes(32), None, None,
                                   "app:x:y", "T1", "GET", "/", {}, bytes(32), {}, 0, 10))
        out = check_token_format(tok)
        self.assertNotIn("sig_bytes", tok)
        self.assertEqual(out["sig_bytes"], _b64.b64decode(tok["sig"]))


if __name__ == "__main__":
    unittest.main()
