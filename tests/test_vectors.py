"""Run spec/test_vectors.json against core/.

Written with unittest so it runs under `python3 -m unittest` and under pytest.
Vector types whose modules are not implemented yet are skipped with the phase
that implements them; no vector type may be left unhandled.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import unittest

from core import canonical as cn
from core.book import Book, BookEntry, parse_book
from core.challenge import check_lifetime, zone_of
from core.engine import Engine, EngineParams, Request
from core.oob import UNSAFE_TEST_HMAC, Approver, ApproverRegistry, SignatureVerifier
from core.routes import map_request, parse_routes
from core.state import SessionState, StateParams
from tests.tokens import approve, approver, registry, sign_token, wire

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "spec" / "test_vectors.json").read_text(encoding="utf-8"))["vectors"]

PENDING: dict[str, str] = {}  # type -> sub-phase that implements it (none left after 2c)


def H(b: bytes) -> str:
    return hashlib.sha3_256(b).hexdigest()


def run_move_grammar(tc, v):
    exp = v["expected"]
    if exp["valid"]:
        tc.assertEqual(cn.check_move(v["input"]["move"]), v["input"]["move"])
        tc.assertEqual(cn.utf8(v["input"]["move"]).hex(), exp["bytes_hex"])
    else:
        with tc.assertRaises(cn.ShafError) as cm:
            cn.check_move(v["input"]["move"])
        tc.assertEqual(cm.exception.code, exp["error"])


def _relation(tc, v, digests):
    rel = v.get("relation")
    if rel == "all_equal":
        tc.assertEqual(len(set(digests)), 1)
    elif rel == "all_distinct":
        tc.assertEqual(len(set(digests)), len(digests))
    else:
        tc.assertIsNone(rel)


def run_state_digest(tc, v):
    digests = []
    for inp, exp in zip(v["input"]["variants"], v["expected"]["variants"], strict=True):
        st = SessionState(inp["actor_class"],
                          StateParams(w=inp["w"], ttl_r_ms=inp["ttl_r_ms"], max_r=inp["max_r"]))
        for op in inp["ops"]:
            st.apply(op["move"], op["tier"], op["t"])
        snap = st.snapshot(inp["t_eval"])
        tc.assertEqual(list(snap.r_sorted), exp["R_sorted"])
        tc.assertEqual(list(snap.c), exp["C"])
        tc.assertEqual(snap.state_bytes().hex(), exp["bytes_hex"])
        tc.assertEqual(snap.digest().hex(), exp["sha3_256"])
        digests.append(exp["sha3_256"])
    _relation(tc, v, digests)


def run_domain_separation(tc, v):
    body = bytes.fromhex(v["input"]["body_hex"])
    got = []
    for name, exp in zip(v["input"]["tags"], v["expected"]["results"], strict=True):
        tc.assertEqual(exp["tag"], name)
        b = cn.tagged(name, body)
        tc.assertEqual(b.hex(), exp["bytes_hex"])
        tc.assertEqual(H(b), exp["sha3_256"])
        got.append(H(b))
    tc.assertEqual(len(set(got)), len(got))


def run_book_key(tc, v):
    inp = v["input"]
    digests = []
    for k, exp in zip(inp["k_values"], v["expected"]["keys"], strict=True):
        prefix = inp["C"][len(inp["C"]) - k:] if k else []
        tc.assertEqual(prefix, exp["c_prefix"])
        b = cn.book_key_bytes(inp["actor_class"], inp["move"], prefix)
        tc.assertEqual(b.hex(), exp["bytes_hex"])
        tc.assertEqual(cn.book_key(inp["actor_class"], inp["move"], prefix).hex(), exp["sha3_256"])
        digests.append(exp["sha3_256"])
    _relation(tc, v, digests)


def run_action_digest(tc, v):
    digests = []
    for inp, exp in zip(v["input"]["variants"], v["expected"]["variants"], strict=True):
        obj, dig = cn.request_action(inp["method"], inp["target"], inp["path_template"],
                                     inp["action_params"], inp["content_type"],
                                     bytes.fromhex(inp["body_hex"]))
        tc.assertEqual(cn.jcs(obj).decode("utf-8"), exp["params_jcs"])
        tc.assertEqual(cn.action_bytes(inp["method"], inp["path_template"], obj).hex(),
                       exp["bytes_hex"])
        tc.assertEqual(dig.hex(), exp["sha3_256"])
        digests.append(exp["sha3_256"])
    _relation(tc, v, digests)


def run_action_digest_error(tc, v):
    inp = v["input"]
    with tc.assertRaises(cn.ShafError) as cm:
        cn.action_params_object(inp["action_params"], {}, [], inp["content_type"],
                                bytes.fromhex(inp["body_hex"]))
    tc.assertEqual(cm.exception.code, v["expected"]["error"])


def run_token(tc, v):
    b = cn.token_bytes(v["input"]["token"])
    tc.assertEqual(b.hex(), v["expected"]["bytes_hex"])
    tc.assertEqual(H(b), v["expected"]["sha3_256"])
    # UNSAFE_TEST_HMAC profile of core/oob.py: HMAC-SHA3-256 over token_bytes.
    key = bytes.fromhex(v["input"]["TEST_ONLY_hmac_key_hex"])
    mac = bytes.fromhex(v["expected"]["hmac_sha3_256"])
    tc.assertTrue(SignatureVerifier(allow_unsafe_test=True).verify(UNSAFE_TEST_HMAC, key, b, mac))
    tc.assertFalse(SignatureVerifier(allow_unsafe_test=True).verify(
        UNSAFE_TEST_HMAC, key, b + b"\x00", mac))
    tc.assertFalse(SignatureVerifier().verify(UNSAFE_TEST_HMAC, key, b, mac))  # not in TEST
    tok = v["input"]["token"]
    life = tok["exp"] - tok["iat"]
    tc.assertEqual(0 < life <= v["input"]["max_token_lifetime_s"], v["expected"]["valid_lifetime"])
    # Full §11.4 run: steps 1-6 pass with the vector's key; no challenge -> step 7 fails.
    r = _vector_engine(tok, key).submit_approval(wire(sign_token(tok, key)), 0, tok["iat"])
    tc.assertEqual((r.accepted, r.error), (False, "E_TOKEN_BINDING"))


def _vector_engine(tok, key):
    reg = ApproverRegistry([Approver(tok["kid"], tok["approver"], tok["alg"], key,
                                     frozenset(cn.TIERS), frozenset([zone_of(tok["move"])]))])
    return Engine(mode="TEST", approvers=reg)


def run_token_lifetime(tc, v):
    tok = v["input"]["token"]
    max_life = v["input"]["max_token_lifetime_s"]
    with tc.assertRaises(cn.ShafError) as cm:
        check_lifetime(tok["iat"], tok["exp"], max_life)
    tc.assertEqual(cm.exception.code, v["expected"]["error"])
    # Through the engine (§11.4 order): format and key pass, step 3 rejects.
    key = b"TEST_ONLY_vector_lifetime_key_0123456789"
    eng = _vector_engine(tok, key)
    tc.assertEqual(eng.params.max_token_lifetime_s, max_life)
    r = eng.submit_approval(wire(sign_token(tok, key)), 0, tok["iat"])
    tc.assertEqual((r.accepted, r.error), (False, v["expected"]["error"]))


def run_sid(tc, v):
    digests = []
    for inp, exp in zip(v["input"]["variants"], v["expected"]["variants"], strict=True):
        tc.assertEqual(cn.sid_bytes(inp["issuer"], inp["session_id"]).hex(), exp["bytes_hex"])
        tc.assertEqual(cn.sid(inp["issuer"], inp["session_id"]).hex(), exp["sha3_256"])
        digests.append(exp["sha3_256"])
    _relation(tc, v, digests)


def run_path_hygiene(tc, v):
    exp = v["expected"]
    if "error" in exp:
        with tc.assertRaises(cn.ShafError) as cm:
            cn.parse_path(v["input"]["path"])
        tc.assertEqual(cm.exception.code, exp["error"])
    else:
        tc.assertEqual(cn.parse_path(v["input"]["path"]), exp["segments"])


def run_config_signing_input(tc, v):
    b = cn.config_signing_input(v["input"]["tag"], bytes.fromhex(v["input"]["file_hex"]))
    tc.assertEqual(b.hex(), v["expected"]["bytes_hex"])
    tc.assertEqual(H(b), v["expected"]["sha3_256"])


def _entries(raw):
    return [BookEntry(e["id"], e["actor_class"], e["move"], tuple(e["c_prefix"]),
                      frozenset(e["r_require"]), frozenset(e["r_forbid"])) for e in raw]


def run_book_match(tc, v):
    inp, exp = v["input"], v["expected"]
    book = Book.from_entries(_entries(inp["book"]))
    res = book.lookup(inp["actor_class"], inp["move"], inp["R"], inp["C"], inp["w"])
    tc.assertEqual([k.hex() for k in res.keys], exp["lookup_keys"])
    tc.assertEqual(res.entry_id, exp["match"])


def run_book_load(tc, v):
    inp, exp = v["input"], v["expected"]
    raw = json.dumps(inp["book"]).encode("utf-8")
    tiers = {m: {t} for m, t in inp["move_tiers"].items()}
    if "error" in exp:
        with tc.assertRaises(cn.ShafError) as cm:
            parse_book(raw, tiers, inp["w"])
        tc.assertEqual(cm.exception.code, exp["error"])
    else:
        tc.assertEqual(parse_book(raw, tiers, inp["w"]).ids(), exp["loaded_ids"])


SID = bytes(range(32))  # TEST_ONLY session identifier
ACTOR = "TEST_ONLY_actor"


def run_scenario(tc, v):
    inp, exp = v["input"], v["expected"]
    p = inp["params"]
    # Symbolic vector cids c1, c2, ... <-> real 32-hex cids (a token carries 32 hex).
    hex_cids = iter(f"{i:032x}" for i in range(1, 1000))
    sym = {}

    def name(cid):
        return sym.setdefault(cid, f"c{len(sym) + 1}") if cid else cid
    zones = {zone_of(ev["move"]) for ev in inp["events"] if "move" in ev}
    eng = Engine(mode="TEST", approvers=registry(approver(zones=zones)),
                 book=Book.from_entries(_entries(inp["book"])),
                 params=EngineParams(w=p["w"], ttl_r_ms=p["ttl_r_ms"], max_r=p["max_r"],
                                     deny_limit=p["deny_limit"],
                                     novelty_budget=p["novelty_budget"],
                                     novelty_window_ms=p["novelty_window_ms"]),
                 cid_factory=lambda: next(hex_cids))
    ac = inp["actor_class"]
    empty = cn.state_digest(ac, [], []).hex()
    held = {}

    def digest(t):
        snap = eng.peek(SID, t)
        return snap.digest().hex() if snap else empty

    for ev, want in zip(inp["events"], exp["steps"], strict=True):
        t = ev["t"]
        got = {"state_digest_before": digest(t)}
        if ev["type"] == "request":
            d = eng.decide_mapped(SID, ac, ev["move"], ev["tier"], t, principal=ACTOR)
            if d.decision == "HOLD":
                held[name(d.cid)] = (ev, d.cid)
                got["challenge"] = name(d.cid)
                got["challenge_state_digest"] = d.challenge_state_digest.hex()
        else:
            orig, cid = held[ev["challenge"]]
            a = approve(eng, cid, t)  # a valid §11.4 token (TEST_ONLY key)
            tc.assertEqual((a.accepted, a.status), (True, "approved"), a)
            d = eng.release_mapped(SID, ac, cid, orig["move"], orig["tier"], t)
            got["challenge"] = name(d.cid)
        tc.assertEqual(d.gateway, d.decision)
        got["decision"] = d.decision
        if d.error:
            got["error"] = d.error
        if d.book_entry_id:
            got["book_entry_id"] = d.book_entry_id
        got["state_digest_after"] = digest(t)
        got["denied_count"], got["terminated"] = eng.session_counters(SID)
        tc.assertEqual(got, want, f"step t={t}")
    snap = eng.peek(SID, inp["events"][-1]["t"])
    fin = exp["final"]
    tc.assertEqual(list(snap.r_sorted), fin["R_sorted"])
    tc.assertEqual(list(snap.c), fin["C"])
    tc.assertEqual(snap.state_bytes().hex(), fin["state_bytes_hex"])
    tc.assertEqual(snap.digest().hex(), fin["state_digest"])


def run_route_match(tc, v):
    inp = v["input"]
    raw = (ROOT / inp["routes_file"]).read_bytes()
    tc.assertEqual(H(raw), inp["routes_sha3_256"])
    table = parse_routes(raw)
    for i, (req, exp) in enumerate(zip(inp["requests"], v["expected"]["results"], strict=True)):
        # The engine must agree with the mapper: a fresh session per request.
        d = Engine(mode="TEST", routes=table).decide(
            Request(bytes([i]) * 32, "ops", req["method"], req["target"]), 1000)
        if "error" in exp:
            with tc.assertRaises(cn.ShafError) as cm:
                map_request(table, req["method"], req["target"], None, b"")
            tc.assertEqual(cm.exception.code, exp["error"])
            tc.assertEqual((d.decision, d.error), ("DROP", exp["error"]))
            continue
        tc.assertEqual((d.move, d.tier, d.route_id), (exp["move"], exp["tier"], exp["route_id"]))
        if "decision" in exp:
            tc.assertEqual(d.decision, exp["decision"])
        m = map_request(table, req["method"], req["target"], None, b"")
        got = {"route_id": m.route_id, "move": m.move, "tier": m.tier}
        if m.route_id is None:
            got["decision"] = table.unmatched_route_policy
        tc.assertEqual(got, exp)


RUNNERS = {
    "move_grammar": run_move_grammar,
    "state_digest": run_state_digest,
    "domain_separation": run_domain_separation,
    "book_key": run_book_key,
    "action_digest": run_action_digest,
    "action_digest_error": run_action_digest_error,
    "token": run_token,
    "token_lifetime": run_token_lifetime,
    "sid": run_sid,
    "path_hygiene": run_path_hygiene,
    "config_signing_input": run_config_signing_input,
    "book_match": run_book_match,
    "book_load": run_book_load,
    "scenario": run_scenario,
    "route_match": run_route_match,
}


class TestVectors(unittest.TestCase):
    def test_every_type_is_handled(self):
        types = {v["type"] for v in VECTORS}
        self.assertEqual(types - set(RUNNERS) - set(PENDING), set())

    def test_vector_count(self):
        self.assertEqual(len(VECTORS), 55)


def _make(v):
    def test(self):
        if v["type"] in PENDING:
            self.skipTest(f"{v['type']}: implemented in Phase {PENDING[v['type']]}")
        RUNNERS[v["type"]](self, v)
    test.__doc__ = f"{v['id']} {v['type']}: {v['description']}"
    return test


for _v in VECTORS:
    setattr(TestVectors, f"test_{_v['id']}", _make(_v))
del _v

if __name__ == "__main__":
    unittest.main()
