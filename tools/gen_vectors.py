#!/usr/bin/env python3
"""Generate spec/test_vectors.json for SHAF-1 v0.1.

Standard library only. This file contains its own small implementation of the
canonical encodings in spec/SHAF-1-v0.1.md. It does not import `core/`.
The independent check is tools/verify_vectors_independent.py, written separately.

Usage:  python3 -I tools/gen_vectors.py [--check]
  --check  regenerate in memory and compare with the file on disk (exit 1 on diff)
"""
import hashlib
import hmac
import json
import math
import re
import sys
from decimal import Decimal
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "spec" / "test_vectors.json"

TAG = {
    "STATE": b"SHAF-1:STATE:v1\x00",
    "BOOKKEY": b"SHAF-1:BOOKKEY:v1\x00",
    "ACTION": b"SHAF-1:ACTION:v1\x00",
    "TOKEN": b"SHAF-1:TOKEN:v1\x00",
    "SID": b"SHAF-1:SID:v1\x00",
    "BOOKSIG": b"SHAF-1:BOOKSIG:v1\x00",
    "ROUTESSIG": b"SHAF-1:ROUTESSIG:v1\x00",
    "APPROVERSSIG": b"SHAF-1:APPROVERSSIG:v1\x00",
}
TIER_RANK = {"T0": 0, "T1": 1, "T2": 2}
COMPONENT = re.compile(r"[a-z0-9_-]{1,32}")


class ShafError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def sha3(b):
    return hashlib.sha3_256(b).hexdigest()


# ---------------------------------------------------------------- canonical
def u16(n):
    if not 0 <= n <= 0xFFFF:
        raise ShafError("E_ENCODING_LENGTH")
    return n.to_bytes(2, "big")


def lp(x):
    b = x if isinstance(x, bytes) else x.encode("utf-8")
    return u16(len(b)) + b


def lst(items):
    return u16(len(items)) + b"".join(lp(i) for i in items)


def check_component(c):
    if not isinstance(c, str) or COMPONENT.fullmatch(c) is None:
        raise ShafError("E_GRAMMAR")


def check_move(m):
    if not isinstance(m, str):
        raise ShafError("E_GRAMMAR")
    parts = m.split(":")
    if len(parts) != 3:
        raise ShafError("E_GRAMMAR")
    for p in parts:
        check_component(p)


def state_bytes(actor_class, r_moves, c_window):
    r_sorted = sorted(r_moves, key=lambda s: s.encode("utf-8"))
    return TAG["STATE"] + lp(actor_class) + lst(r_sorted) + lst(c_window)


def bookkey_bytes(actor_class, move, c_prefix):
    return TAG["BOOKKEY"] + lp(actor_class) + lp(move) + lst(c_prefix)


def sid_bytes(issuer, session_id):
    return TAG["SID"] + lp(issuer) + lp(session_id)


TOKEN_FIELDS = ["ver", "alg", "kid", "cid", "sid", "state_digest", "move",
                "action_digest", "nonce", "iat", "exp", "approver"]


def token_bytes(tok):
    out = TAG["TOKEN"]
    for f in TOKEN_FIELDS:
        v = tok[f]
        out += lp(str(v) if isinstance(v, int) else v)
    return out


# ---------------------------------------------------------------- JCS (RFC 8785)
def jcs_number(x):
    if not math.isfinite(x):
        raise ShafError("E_JSON_INVALID")
    if x == 0:
        return "0"
    neg = x < 0
    d = Decimal(repr(abs(x)))  # shortest round-trip digits
    sign, digits, exp = d.normalize().as_tuple()
    ds = "".join(map(str, digits))
    k = len(ds)
    n = exp + k  # value = 0.ds * 10^n
    if k <= n <= 21:
        s = ds + "0" * (n - k)
    elif 0 < n <= 21:
        s = ds[:n] + "." + ds[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + ds
    else:
        e = n - 1
        mant = ds[0] + ("." + ds[1:] if k > 1 else "")
        s = mant + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return ("-" if neg else "") + s


def jcs_string(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return jcs_number(float(v))
    if isinstance(v, str):
        return jcs_string(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(i) for i in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(jcs_string(k) + ":" + jcs(v[k]) for k in keys) + "}"
    raise ShafError("E_JSON_INVALID")


def parse_ijson(raw):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ShafError("E_JSON_INVALID")

    def pairs(ps):
        d = {}
        for k, val in ps:
            if k in d:
                raise ShafError("E_JSON_INVALID")
            d[k] = val
        return d

    def bad_const(_):
        raise ShafError("E_JSON_INVALID")

    try:
        v = json.loads(text, object_pairs_hook=pairs, parse_int=float,
                       parse_float=float, parse_constant=bad_const)
    except ShafError:
        raise
    except ValueError:
        raise ShafError("E_JSON_INVALID")

    def walk(x):
        if isinstance(x, float) and not math.isfinite(x):
            raise ShafError("E_JSON_INVALID")
        if isinstance(x, str):
            try:
                x.encode("utf-8")
            except UnicodeEncodeError:
                raise ShafError("E_JSON_INVALID")
        if isinstance(x, list):
            for i in x:
                walk(i)
        if isinstance(x, dict):
            for k, i in x.items():
                walk(k)
                walk(i)
    walk(v)
    return v


# ---------------------------------------------------------------- book loader
BOOK_ENTRY_KEYS = {"id", "actor_class", "move", "c_prefix", "r_require", "r_forbid",
                   "support", "added_by", "added_at"}


def load_book(book, move_tiers, w):
    """Return the entries or raise; a single bad entry rejects the whole book."""
    if not isinstance(book, dict) or set(book) != {"version", "entries"}:
        raise ShafError("E_BOOK_INVALID")
    ids = set()
    for e in book["entries"]:
        if set(e) != BOOK_ENTRY_KEYS or e["id"] in ids:
            raise ShafError("E_BOOK_INVALID")
        ids.add(e["id"])
        check_component(e["actor_class"])
        for m in [e["move"]] + e["c_prefix"] + e["r_require"] + e["r_forbid"]:
            check_move(m)
        tier = move_tiers.get(e["move"])
        if tier == "T2":
            raise ShafError("E_BOOK_T2_ENTRY")
        if tier != "T1" or len(e["c_prefix"]) > w:
            raise ShafError("E_BOOK_INVALID")
    return book["entries"]


# ---------------------------------------------------------------- request handling
HEX = "0123456789abcdefABCDEF"


def pct_decode(s, bad_code):
    out = bytearray()
    i = 0
    while i < len(s):
        if s[i] == "%":
            h = s[i + 1:i + 3]
            if len(h) != 2 or any(c not in HEX for c in h):
                raise ShafError(bad_code)
            out.append(int(h, 16))
            i += 3
        else:
            out += s[i].encode("utf-8")
            i += 1
    return bytes(out)


def split_target(target):
    path, _, query = target.partition("?")
    return path, query


def path_segments(path):
    if not path.startswith("/") or any(not (0x21 <= ord(c) <= 0x7E) for c in path):
        raise ShafError("E_PATH_INVALID")
    i = 0
    while i < len(path):
        if path[i] == "%":
            h = path[i + 1:i + 3]
            if len(h) != 2 or any(c not in HEX for c in h):
                raise ShafError("E_PATH_BAD_ESCAPE")
            if h.upper() in ("2F", "5C", "2E", "00"):
                raise ShafError("E_PATH_ENCODED_FORBIDDEN")
            i += 3
        else:
            i += 1
    if path == "/":
        return []
    if path.endswith("/"):
        path = path[:-1]
    raw = path[1:].split("/")
    for s in raw:
        if s == "":
            raise ShafError("E_PATH_EMPTY_SEGMENT")
        if s in (".", ".."):
            raise ShafError("E_PATH_DOT_SEGMENT")
    segs = []
    for s in raw:
        try:
            segs.append(pct_decode(s, "E_PATH_BAD_ESCAPE").decode("utf-8"))
        except UnicodeDecodeError:
            raise ShafError("E_PATH_INVALID_UTF8")
    return segs


def parse_query(q):
    out = []
    if q == "":
        return out
    for part in q.split("&"):
        if part == "":
            continue
        k, _, v = part.partition("=")
        try:
            k = pct_decode(k.replace("+", " "), "E_QUERY_BAD_ESCAPE").decode("utf-8")
            v = pct_decode(v.replace("+", " "), "E_QUERY_BAD_ESCAPE").decode("utf-8")
        except UnicodeDecodeError:
            raise ShafError("E_QUERY_INVALID_UTF8")
        out.append((k, v))
    return out


def template_match(template, segs):
    tsegs = [] if template == "/" else template[1:].split("/")
    if len(tsegs) != len(segs):
        return None
    params = {}
    literals = 0
    for t, s in zip(tsegs, segs):
        if t.startswith("{") and t.endswith("}"):
            params[t[1:-1]] = s
        elif t == s:
            literals += 1
        else:
            return None
    return params, literals


def route_request(routes, method, target):
    path, _ = split_target(target)
    segs = path_segments(path)
    best = None
    for r in routes["routes"]:
        if r["method"] != method:
            continue
        m = template_match(r["path_template"], segs)
        if m is None:
            continue
        rank = (TIER_RANK[r["tier"]], m[1])
        if best is None or rank > best[0]:
            best = (rank, r, m[0])
    if best is None:
        return {"route_id": None, "move": "unmatched:route:unknown", "tier": "T1",
                "decision": routes["unmatched_route_policy"]}
    return {"route_id": best[1]["id"], "move": best[1]["move"], "tier": best[1]["tier"],
            "path_params": best[2]}


def is_json_ctype(ct):
    if ct is None:
        return False
    mt = ct.split(";", 1)[0].strip().lower()
    return mt == "application/json" or mt.endswith("+json")


def json_pointer(doc, ptr):
    if ptr == "" or not ptr.startswith("/"):
        raise ShafError("E_CONFIG")
    cur = doc
    for tok in ptr[1:].split("/"):
        tok = tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            if tok not in cur:
                return None
            cur = cur[tok]
        elif isinstance(cur, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", tok) or int(tok) >= len(cur):
                return None
            cur = cur[int(tok)]
        else:
            return None
    return cur


def action_object(refs, path_params, query, content_type, body):
    obj = {}
    has_body_ref = any(r.startswith("body.") for r in refs)
    doc = None
    json_body = is_json_ctype(content_type) and len(body) > 0
    if json_body:
        doc = parse_ijson(body)  # invalid JSON body -> DROP, checked always
    for r in refs:
        kind, _, name = r.partition(".")
        if kind == "path":
            obj[r] = path_params.get(name)
        elif kind == "query":
            vals = [v for k, v in query if k == name]
            obj[r] = None if not vals else (vals[0] if len(vals) == 1 else vals)
        elif kind == "body":
            obj[r] = json_pointer(doc, name) if json_body else None
        else:
            raise ShafError("E_CONFIG")
    if has_body_ref and not is_json_ctype(content_type):
        obj["_body_sha3"] = sha3(body)
        obj["_ctype"] = content_type
    return obj


def action_bytes(method, template, obj):
    return TAG["ACTION"] + lp(method) + lp(template) + lp(jcs(obj))


# ---------------------------------------------------------------- state machine
class Session:
    def __init__(self, actor_class, p, book):
        self.ac = actor_class
        self.p = p
        self.book = {}
        for e in book:
            k = sha3(bookkey_bytes(e["actor_class"], e["move"], e["c_prefix"]))
            self.book.setdefault(k, []).append(e)
        self.R = {}
        self.C = []
        self.denied = 0
        self.terminated = False
        self.novelty = []
        self.challenges = {}
        self.n_challenges = 0

    def expire(self, t):
        for m in [m for m, ls in self.R.items() if t - ls >= self.p["ttl_r_ms"]]:
            del self.R[m]

    def digest(self):
        return sha3(state_bytes(self.ac, list(self.R), self.C))

    def apply(self, move, tier, t):
        if tier == "T0":
            self.R[move] = t
            while len(self.R) > self.p["max_r"]:
                victim = min(self.R, key=lambda m: (self.R[m], m.encode("utf-8")))
                del self.R[victim]
        else:
            self.C = (self.C + [move])[-self.p["w"]:]

    def lookup(self, move):
        for k in range(0, min(self.p["w"], len(self.C)) + 1):
            pref = self.C[len(self.C) - k:] if k else []
            key = sha3(bookkey_bytes(self.ac, move, pref))
            for e in self.book.get(key, []):
                if all(m in self.R for m in e["r_require"]) and \
                        not any(m in self.R for m in e["r_forbid"]):
                    return e["id"]
        return None

    def deny(self, code):
        self.denied += 1
        if self.denied >= self.p["deny_limit"]:
            self.terminated = True
        return {"decision": "DROP", "error": code}

    def request(self, ev):
        t = ev["t"]
        if self.terminated:
            return {"decision": "DROP", "error": "E_SESSION_TERMINATED"}
        try:
            check_move(ev["move"])
        except ShafError as e:
            return self.deny(e.code)
        self.expire(t)
        move, tier = ev["move"], ev["tier"]
        before = self.digest()
        if tier == "T0":
            self.apply(move, tier, t)
            return {"decision": "PASS"}
        if tier == "T1":
            hit = self.lookup(move)
            if hit:
                self.apply(move, tier, t)
                return {"decision": "PASS", "book_entry_id": hit}
            win = [x for x in self.novelty if t - x < self.p["novelty_window_ms"]]
            self.novelty = win + [t]
            if len(win) >= self.p["novelty_budget"]:
                return self.deny("E_NOVELTY_EXCEEDED")
        self.n_challenges += 1
        cid = "c%d" % self.n_challenges
        self.challenges[cid] = {"move": move, "tier": tier, "state_digest": before}
        return {"decision": "HOLD", "challenge": cid, "challenge_state_digest": before}

    def release(self, ev):
        if self.terminated:
            return {"decision": "DROP", "error": "E_SESSION_TERMINATED"}
        ch = self.challenges.pop(ev["challenge"])
        self.expire(ev["t"])
        self.apply(ch["move"], ch["tier"], ev["t"])
        return {"decision": "PASS", "challenge": ev["challenge"]}


def run_scenario(inp):
    s = Session(inp["actor_class"], inp["params"], inp["book"])
    steps = []
    for ev in inp["events"]:
        s.expire(ev["t"])
        before = s.digest()
        r = s.request(ev) if ev["type"] == "request" else s.release(ev)
        r.update({"state_digest_before": before, "state_digest_after": s.digest(),
                  "denied_count": s.denied, "terminated": s.terminated})
        steps.append(r)
    final = {"R_sorted": sorted(s.R, key=lambda m: m.encode("utf-8")), "C": s.C,
             "state_bytes_hex": state_bytes(s.ac, list(s.R), s.C).hex(),
             "state_digest": s.digest()}
    return {"steps": steps, "final": final}


def run_state_ops(inp):
    p = {"ttl_r_ms": inp["ttl_r_ms"], "w": inp["w"], "max_r": inp["max_r"]}
    s = Session(inp["actor_class"], p, [])
    for op in inp["ops"]:
        s.expire(op["t"])
        check_move(op["move"])
        s.apply(op["move"], op["tier"], op["t"])
    s.expire(inp["t_eval"])
    b = state_bytes(s.ac, list(s.R), s.C)
    return {"R_sorted": sorted(s.R, key=lambda m: m.encode("utf-8")), "C": s.C,
            "bytes_hex": b.hex(), "sha3_256": sha3(b)}


# ---------------------------------------------------------------- vectors
def err(fn):
    try:
        fn()
    except ShafError as e:
        return {"error": e.code}
    raise AssertionError("expected error")


V = []


def add(vid, item, vtype, desc, inp, expected, relation=None):
    # item: coverage label used only while generating; not written to the file
    v = {"id": vid, "type": vtype, "description": desc,
         "input": inp, "expected": expected}
    if relation:
        v["relation"] = relation
    V.append(v)


def grammar(vid, item, desc, move):
    try:
        check_move(move)
        exp = {"valid": True, "bytes_hex": move.encode("utf-8").hex()}
    except ShafError as e:
        exp = {"valid": False, "error": e.code}
    add(vid, item, "move_grammar", desc, {"move": move}, exp)


def state_vec(vid, item, desc, variants, relation=None):
    exp = [run_state_ops(v) for v in variants]
    add(vid, item, "state_digest", desc, {"variants": variants}, {"variants": exp}, relation)


def T0ops(moves, t0=1000, step=10):
    return [{"t": t0 + i * step, "move": m, "tier": "T0"} for i, m in enumerate(moves)]


def base(ops, t_eval, ac="dev", w=4, max_r=64, ttl=1800000):
    return {"actor_class": ac, "ttl_r_ms": ttl, "w": w, "max_r": max_r,
            "ops": ops, "t_eval": t_eval}


def build():
    V.clear()
    # --- grammar
    grammar("V01", 1, "32-character component is accepted (upper bound).",
            "app:" + "a" * 32 + ":read")
    grammar("V02", 2, "33-character component is rejected.", "app:" + "a" * 33 + ":read")
    grammar("V03a", 3, "'|' inside a component is rejected.", "app:git|admin:read")
    grammar("V03b", 3, "Space inside a component is rejected (no trimming).", "app:git :read")
    grammar("V03c", 3, "Upper case is rejected (no lower-casing).", "app:Git:read")
    grammar("V03d", 3, "Homoglyph: CYRILLIC SMALL LETTER A (U+0430) is rejected.",
            "аpp:git:read")
    grammar("V03e", 3, "Empty component is rejected.", "app::read")
    grammar("V04a", 4, "Missing ':' (two components) is rejected.", "app:git")
    grammar("V04b", 4, "Extra ':' (four components) is rejected.", "app:git:read:x")

    # --- state digest (items 5-12)
    state_vec("V05", 5, "Empty session: R = {}, C = [].", [base([], 1000)])
    m3 = ["app:git:read", "app:wiki:read", "app:ci:status"]
    state_vec("V06", 6, "Transposition: the same three T0 moves in three orders give one digest.",
              [base(T0ops(m3), 2000), base(T0ops([m3[2], m3[0], m3[1]]), 2000),
               base(T0ops([m3[1], m3[2], m3[0]]), 2000)], "all_equal")
    state_vec("V07", 7, "Idempotency: one T0 move five times equals the move once.",
              [base(T0ops(["app:git:read"] * 5), 2000), base(T0ops(["app:git:read"]), 2000)],
              "all_equal")
    A, B = "app:ci:deploy", "data:prod_db:read"
    state_vec("V08", 8, "Order sensitivity: C = [A, B] and C = [B, A] differ.",
              [base([{"t": 1000, "move": A, "tier": "T1"}, {"t": 1010, "move": B, "tier": "T1"}], 2000),
               base([{"t": 1000, "move": B, "tier": "T1"}, {"t": 1010, "move": A, "tier": "T1"}], 2000)],
              "all_distinct")
    c5 = ["app:ci:deploy", "data:prod_db:read", "iam:users:list", "net:egress:upload",
          "ai:remote_session:open"]
    state_vec("V09", 9, "Sliding window: with W = 4 the fifth critical move drops the oldest.",
              [base([{"t": 1000 + i, "move": m, "tier": "T1"} for i, m in enumerate(c5)], 2000),
               base([{"t": 1000 + i, "move": m, "tier": "T1"} for i, m in enumerate(c5[1:])], 2000)],
              "all_equal")
    ops10 = T0ops(["app:git:read"]) + [{"t": 1100, "move": A, "tier": "T1"}]
    state_vec("V10", 10, "actor_class isolation: identical moves for 'dev' and 'ops' differ.",
              [base(ops10, 2000, ac="dev"), base(ops10, 2000, ac="ops")], "all_distinct")
    state_vec("V11", 11,
              "TTL: an R item with t_eval - last_seen >= TTL_R is not encoded. "
              "TTL_R = 1800000 ms; app:wiki:read is seen at 1000 and evaluated at 1801000.",
              [base([{"t": 1000, "move": "app:wiki:read", "tier": "T0"},
                     {"t": 900000, "move": "app:git:read", "tier": "T0"}], 1801000),
               base([{"t": 900000, "move": "app:git:read", "tier": "T0"}], 1801000)],
              "all_equal")
    state_vec("V12", 12,
              "MAX_R overflow (MAX_R = 3). Variant 0: LRU evicts app:a:read (oldest last_seen). "
              "Variant 1: app:b:read and app:c:read tie on last_seen; the smaller UTF-8 string "
              "(app:b:read) is evicted.",
              [base([{"t": 1, "move": "app:a:read", "tier": "T0"},
                     {"t": 2, "move": "app:b:read", "tier": "T0"},
                     {"t": 3, "move": "app:c:read", "tier": "T0"},
                     {"t": 4, "move": "app:d:read", "tier": "T0"}], 5, max_r=3),
               base([{"t": 7, "move": "app:c:read", "tier": "T0"},
                     {"t": 7, "move": "app:b:read", "tier": "T0"},
                     {"t": 8, "move": "app:a:read", "tier": "T0"},
                     {"t": 9, "move": "app:d:read", "tier": "T0"}], 10, max_r=3)])

    # --- domain separation (item 13)
    body = lp("dev") + lp("app:git:read") + lst([])
    add("V13", 13, "domain_separation",
        "The same body bytes under every registered tag give pairwise different digests.",
        {"body_hex": body.hex(), "tags": list(TAG)},
        {"results": [{"tag": k, "bytes_hex": (TAG[k] + body).hex(), "sha3_256": sha3(TAG[k] + body)}
                     for k in TAG]}, "all_distinct")

    # --- book (items 14-17)
    C4 = ["app:ci:deploy", "iam:users:list", "app:ci:deploy", "net:egress:upload"]
    keys = []
    for k in (0, 1, 4):
        pref = C4[len(C4) - k:] if k else []
        b = bookkey_bytes("ops", "data:prod_db:read", pref)
        keys.append({"c_prefix": pref, "bytes_hex": b.hex(), "sha3_256": sha3(b)})
    add("V14", 14, "book_key",
        "book_key for c_prefix length 0, 1 and W = 4 (suffixes of C).",
        {"actor_class": "ops", "move": "data:prod_db:read", "w": 4, "C": C4,
         "k_values": [0, 1, 4]}, {"keys": keys}, "all_distinct")

    entry = {"id": "bk_0042", "actor_class": "ops", "move": "data:prod_db:read",
             "c_prefix": ["app:ci:deploy"], "r_require": ["app:git:read"],
             "r_forbid": ["iam:users:list"]}

    def match_vec(vid, item, desc, R, C):
        s = Session("ops", {"ttl_r_ms": 10 ** 12, "w": 4, "max_r": 64, "deny_limit": 3,
                            "novelty_budget": 5, "novelty_window_ms": 86400000}, [entry])
        for m in R:
            s.R[m] = 0
        s.C = list(C)
        lookups = []
        for k in range(0, min(4, len(C)) + 1):
            pref = C[len(C) - k:] if k else []
            lookups.append(sha3(bookkey_bytes("ops", "data:prod_db:read", pref)))
        add(vid, item, "book_match", desc,
            {"book": [entry], "actor_class": "ops", "w": 4, "R": R, "C": C,
             "move": "data:prod_db:read"},
            {"lookup_keys": lookups, "match": s.lookup("data:prod_db:read")})

    match_vec("V15a", 15, "Control: all conditions hold, entry bk_0042 matches.",
              ["app:git:read"], ["app:ci:deploy"])
    match_vec("V15", 15, "r_require not satisfied (app:git:read absent): no match.",
              ["app:wiki:read"], ["app:ci:deploy"])
    match_vec("V16", 16, "r_forbid violated (iam:users:list in R): no match.",
              ["app:git:read", "iam:users:list"], ["app:ci:deploy"])

    move_tiers = {"data:prod_db:read": "T1", "wallet:signing:sign": "T2"}
    book17 = {"version": 3, "entries": [
        dict(entry, support={"distinct_users": 7, "distinct_days": 19},
             added_by="sec_lead_01", added_at="2026-12-01T10:00:00Z"),
        {"id": "bk_0043", "actor_class": "svc_workload", "move": "wallet:signing:sign",
         "c_prefix": [], "r_require": [], "r_forbid": [],
         "support": {"distinct_users": 3, "distinct_days": 5},
         "added_by": "sec_lead_01", "added_at": "2026-12-01T10:00:00Z"}]}
    add("V17", 17, "book_load",
        "A book with one T2 entry is rejected as a whole (no entry is loaded).",
        {"book": book17, "move_tiers": move_tiers, "w": 4},
        err(lambda: load_book(book17, move_tiers, 4)))
    book17a = dict(book17, entries=book17["entries"][:1])
    add("V17a", 17, "book_load", "Control: the same book without the T2 entry loads.",
        {"book": book17a, "move_tiers": move_tiers, "w": 4},
        {"loaded_ids": [e["id"] for e in load_book(book17a, move_tiers, 4)]})

    # --- action digest (items 18-21)
    def act(method, template, refs, target, ctype, body_text):
        path, q = split_target(target)
        segs = path_segments(path)
        params, _ = template_match(template, segs)
        body_b = body_text.encode("utf-8")
        obj = action_object(refs, params, parse_query(q), ctype, body_b)
        b = action_bytes(method, template, obj)
        return {"input": {"method": method, "path_template": template, "action_params": refs,
                          "target": target, "content_type": ctype, "body_hex": body_b.hex()},
                "expected": {"params_jcs": jcs(obj), "bytes_hex": b.hex(), "sha3_256": sha3(b)}}

    def act_vec(vid, item, desc, cases, relation=None):
        add(vid, item, "action_digest", desc, {"variants": [c["input"] for c in cases]},
            {"variants": [c["expected"] for c in cases]}, relation)

    refs = ["body./amount", "body./to", "body./chain"]
    act_vec("V18", 18, "Different key order and whitespace in the body give one digest.",
            [act("POST", "/api/v1/wallet/sign", refs, "/api/v1/wallet/sign", "application/json",
                 '{"chain":"eth","to":"0xabc","amount":100}'),
             act("POST", "/api/v1/wallet/sign", refs, "/api/v1/wallet/sign", "application/json",
                 '{ "amount": 100, "chain": "eth", "to": "0xabc" }')], "all_equal")
    act_vec("V19", 19, "Number normalisation (1.0 == 1 == 1e0) and Unicode escapes (\\u00e9 == literal).",
            [act("POST", "/api/v1/wallet/sign", ["body./amount", "body./memo"], "/api/v1/wallet/sign",
                 "application/json", '{"amount":1.0,"memo":"caf\\u00e9"}'),
             act("POST", "/api/v1/wallet/sign", ["body./amount", "body./memo"], "/api/v1/wallet/sign",
                 "application/json", '{"amount":1,"memo":"café"}'),
             act("POST", "/api/v1/wallet/sign", ["body./amount", "body./memo"], "/api/v1/wallet/sign",
                 "application/json", '{"amount":1e0,"memo":"caf\\u00E9"}')], "all_equal")
    act_vec("V19b", 19, "RFC 8785 number serialisation edge cases (ECMAScript form).",
            [act("POST", "/api/v1/x", ["body./n"], "/api/v1/x", "application/json",
                 '{"n":[1e21,1e20,1e-7,0.000001,-0.0,123.456e2,0.1,1.5e300,9007199254740993,'
                 '"\\u001f\\b"]}')])
    act_vec("V20", 20, "Absent field (null) and empty string give different digests.",
            [act("POST", "/api/v1/db/{db}/export", ["path.db", "query.format", "body./where"],
                 "/api/v1/db/prod/export", "application/json", '{"where":"x"}'),
             act("POST", "/api/v1/db/{db}/export", ["path.db", "query.format", "body./where"],
                 "/api/v1/db/prod/export?format=", "application/json", '{"where":"x"}')],
            "all_distinct")
    act_vec("V20b", 20, "Repeated query key becomes an array; '+' decodes to space; path param is decoded.",
            [act("GET", "/api/v1/repos/{repo}/files", ["path.repo", "query.ref"],
                 "/api/v1/repos/my%20repo/files?ref=a+b&ref=c%26d", None, "")])
    act_vec("V21", 21, "Non-JSON body: _body_sha3 and _ctype are added; body.* references are null.",
            [act("POST", "/api/v1/egress/uploads", ["body./destination", "body./size"],
                 "/api/v1/egress/uploads", "text/csv; charset=utf-8", "id,amount\n1,100\n")])

    def act_err(vid, item, desc, ctype, body_text):
        def f():
            action_object(["body./to"], {}, [], ctype, body_text.encode("utf-8"))
        add(vid, item, "action_digest_error", desc,
            {"action_params": ["body./to"], "content_type": ctype,
             "body_hex": body_text.encode("utf-8").hex()}, err(f))
    act_err("V21b", 21, "body declared JSON but not valid JSON -> DROP.",
            "application/json", '{"to": "0xabc",}')
    act_err("V21c", 21, "duplicate object key is not I-JSON -> DROP.",
            "application/json", '{"to":"a","to":"b"}')
    act_err("V21d", 21, "lone surrogate escape is not I-JSON -> DROP.",
            "application/json", '{"to":"\\ud800"}')

    # --- token (items 22-23)
    tok = {"ver": 1, "alg": "UNSAFE_TEST_HMAC", "kid": "TEST_ONLY_approver#2026-12",
           "cid": hashlib.sha3_256(b"TEST_ONLY cid 1").hexdigest()[:32],
           "sid": sha3(sid_bytes("https://idp.example.test", "TEST_ONLY_session_1")),
           "state_digest": sha3(state_bytes("ops", ["app:git:read"], ["app:ci:deploy"])),
           "move": "data:db:export",
           "action_digest": hashlib.sha3_256(b"TEST_ONLY action").hexdigest(),
           "nonce": hashlib.sha3_256(b"TEST_ONLY nonce 1").hexdigest()[:32],
           "iat": 1796500000, "exp": 1796500120, "approver": "sec_lead_01"}
    key = b"TEST_ONLY_hmac_key_for_shaf1_vectors"
    tb = token_bytes(tok)
    add("V22", 22, "token",
        "Canonical token bytes (signing input) and the UNSAFE_TEST_HMAC signature "
        "(HMAC-SHA3-256 with a TEST_ONLY key). Integers are encoded as decimal strings.",
        {"token": tok, "TEST_ONLY_hmac_key_hex": key.hex(), "max_token_lifetime_s": 120},
        {"bytes_hex": tb.hex(), "sha3_256": sha3(tb),
         "hmac_sha3_256": hmac.new(key, tb, hashlib.sha3_256).hexdigest(), "valid_lifetime": True})
    tok23 = dict(tok, exp=tok["iat"] + 121)
    add("V23", 23, "token_lifetime",
        "exp - iat = 121 > MAX_TOKEN_LIFETIME (120 s) -> DROP.",
        {"token": tok23, "max_token_lifetime_s": 120}, {"error": "E_TOKEN_LIFETIME"})
    tok23b = dict(tok, exp=tok["iat"])
    add("V23b", 23, "token_lifetime",
        "exp <= iat -> DROP.", {"token": tok23b, "max_token_lifetime_s": 120},
        {"error": "E_TOKEN_LIFETIME"})

    # --- decision scenarios (items 24-25)
    P = {"ttl_r_ms": 1800000, "w": 4, "max_r": 64, "deny_limit": 3,
         "novelty_budget": 5, "novelty_window_ms": 86400000}
    book = [{"id": "bk_0042", "actor_class": "ops", "move": "data:prod_db:read",
             "c_prefix": ["app:ci:deploy"], "r_require": ["app:git:read"], "r_forbid": []}]
    sc24 = {"actor_class": "ops", "params": P, "book": book, "events": [
        {"t": 1000, "type": "request", "move": "app:git:read", "tier": "T0"},
        {"t": 2000, "type": "request", "move": "app:ci:deploy", "tier": "T1"},
        {"t": 3000, "type": "request", "move": "app:wiki:read", "tier": "T0"},
        {"t": 4000, "type": "release", "challenge": "c1"},
        {"t": 5000, "type": "request", "move": "data:prod_db:read", "tier": "T1"},
        {"t": 6000, "type": "request", "move": "data:db:export", "tier": "T2"}]}
    add("V24", 24, "scenario",
        "T1 book miss -> HOLD with frozen S_before; a T0 move arrives while held; the approved "
        "move is applied to the current state, so the T0 move is kept. Then a book hit "
        "(bk_0042) passes and a T2 move is held regardless of the book.",
        sc24, run_scenario(sc24))
    sc25 = {"actor_class": "dev", "params": P, "book": [], "events": [
        {"t": 1000, "type": "request", "move": "app:git:read", "tier": "T0"},
        {"t": 1100, "type": "request", "move": "App:git:read", "tier": "T0"},
        {"t": 1200, "type": "request", "move": "app:git:read:x", "tier": "T0"},
        {"t": 1300, "type": "request", "move": "app:wiki:read", "tier": "T0"},
        {"t": 1400, "type": "request", "move": "app:git|x:read", "tier": "T0"},
        {"t": 1500, "type": "request", "move": "app:wiki:read", "tier": "T0"}]}
    add("V25", 25, "scenario",
        "DROP leaves the state unchanged and increments denied_count. The third DROP "
        "(DENY_LIMIT = 3) terminates the session; later requests get DROP.",
        sc25, run_scenario(sc25))
    P26 = dict(P, novelty_budget=2)
    sc26 = {"actor_class": "dev", "params": P26, "book": [], "events": [
        {"t": 1000 + 1000 * i, "type": "request", "move": m, "tier": "T1"}
        for i, m in enumerate(["iam:users:list", "data:prod_db:read", "net:egress:upload"])]}
    add("V26", "5.6", "scenario",
        "Novelty Budget (NOVELTY_BUDGET = 2): two book-miss T1 attempts are held; the third "
        "within 24 h is dropped.", sc26, run_scenario(sc26))

    # --- SID
    sb = sid_bytes("https://idp.example.test", "TEST_ONLY_session_1")
    add("V27", "sid", "sid", "sid = SHA3-256(tag || lp(issuer) || lp(session_id)).",
        {"variants": [{"issuer": "https://idp.example.test", "session_id": "TEST_ONLY_session_1"}]},
        {"variants": [{"bytes_hex": sb.hex(), "sha3_256": sha3(sb)}]})
    v28 = [{"issuer": "ab", "session_id": "c"}, {"issuer": "a", "session_id": "bc"}]
    add("V28", "sid", "sid",
        "Length prefixes keep (issuer, session_id) boundaries: ('ab','c') != ('a','bc').",
        {"variants": v28},
        {"variants": [{"bytes_hex": sid_bytes(x["issuer"], x["session_id"]).hex(),
                       "sha3_256": sha3(sid_bytes(x["issuer"], x["session_id"]))} for x in v28]},
        "all_distinct")

    # --- path hygiene
    def path_vec(vid, desc, path):
        try:
            exp = {"segments": path_segments(path)}
        except ShafError as e:
            exp = {"error": e.code}
        add(vid, "path_hygiene", "path_hygiene", desc, {"path": path}, exp)
    path_vec("V29", "Dot-dot segment -> DROP.", "/api/v1/repos/../iam/users")
    path_vec("V30", "Single-dot segment -> DROP.", "/api/v1/./health")
    path_vec("V31", "Empty segment (//) -> DROP.", "/api/v1//health")
    path_vec("V32", "Encoded '/' (%2f, lower case) -> DROP.", "/api/v1/repos/a%2fb/files")
    path_vec("V33", "Encoded '.' (%2E) -> DROP.", "/api/v1/repos/%2E%2E/files")
    path_vec("V34", "Encoded '\\' (%5C) -> DROP.", "/api/v1/repos/a%5Cb/files")
    path_vec("V35", "Encoded NUL (%00) -> DROP.", "/api/v1/repos/a%00/files")
    path_vec("V36", "Invalid UTF-8 after decoding (%C3%28) -> DROP.", "/api/v1/repos/%C3%28/files")
    path_vec("V37", "Malformed escape (%G1) -> DROP.", "/api/v1/repos/%G1/files")
    path_vec("V38", "Valid: one trailing '/' removed; %20 and %C3%A9 decoded after splitting.",
             "/api/v1/repos/my%20caf%C3%A9/files/")

    # --- routing (event_model §4.3)
    routes_path = Path(__file__).resolve().parent.parent / "adapters" / "routes.example.json"
    routes = json.loads(routes_path.read_text())
    reqs = [("POST", "/api/v1/deploy/signing"), ("POST", "/api/v1/deploy/staging"),
            ("GET", "/api/v1/unknown"), ("HEAD", "/api/v1/health"),
            ("GET", "/api/v1/repos/x%2Fy/files")]
    out = []
    for m, t in reqs:
        try:
            r = route_request(routes, m, t)
            r.pop("path_params", None)
            out.append(r)
        except ShafError as e:
            out.append({"error": e.code})
    add("V39", "4.3", "route_match",
        "Precedence and unmatched policy against adapters/routes.example.json: T2 beats T1; "
        "unknown route -> unmatched:route:unknown / HOLD; HEAD does not match GET; "
        "path hygiene runs before matching.",
        {"routes_file": "adapters/routes.example.json",
         "routes_sha3_256": sha3(routes_path.read_bytes()),
         "requests": [{"method": m, "target": t} for m, t in reqs]}, {"results": out})

    # --- signed configuration
    for vid, tag, fname in (("V40", "BOOKSIG", "opening_book.json"),
                            ("V41", "ROUTESSIG", "routes.json"),
                            ("V42", "APPROVERSSIG", "approvers.json")):
        content = json.dumps({"version": 1, "TEST_ONLY": True}, sort_keys=True).encode()
        b = TAG[tag] + hashlib.sha3_256(content).digest()
        add(vid, "config_signing", "config_signing_input",
            "Signing input for %s: tag || SHA3-256(exact file bytes)." % fname,
            {"tag": tag, "file_hex": content.hex()},
            {"bytes_hex": b.hex(), "sha3_256": sha3(b)})

    return {
        "spec": "SHAF-1 v0.1 (spec/SHAF-1-v0.1.md)",
        "generator": "tools/gen_vectors.py",
        "notes": [
            "All hex is lower case. Logical timestamps are integer milliseconds.",
            "Values marked TEST_ONLY are fixed test material and MUST NOT be used in production.",
            "relation: all_equal / all_distinct is asserted over the variants' sha3_256 values.",
        ],
        "vectors": V,
    }


def main():
    doc = build()
    text = json.dumps(doc, indent=2, ensure_ascii=True) + "\n"
    if "--check" in sys.argv:
        same = OUT.exists() and OUT.read_text() == text
        print("gen_vectors --check:", "identical" if same else "DIFFERS")
        sys.exit(0 if same else 1)
    OUT.write_text(text)
    print("wrote %s: %d vectors" % (OUT.relative_to(OUT.parent.parent), len(V)))


if __name__ == "__main__":
    main()
