#!/usr/bin/env python3
"""Independent verifier for spec/test_vectors.json.

Written from spec/SHAF-1-v0.1.md only. It does NOT import `core/` or
tools/gen_vectors.py, and it uses deliberately different code paths
(byte-level JSON reader, struct packing, digit-search number formatting).
Standard library only.

Usage: python3 -I tools/verify_vectors_independent.py [path/to/test_vectors.json]
Exit status 0 only if every vector passes.
"""
import hashlib
import hmac
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Reject(Exception):
    """A spec-defined rejection; .args[0] is the error code."""


def H(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def tag(name: str) -> bytes:
    return ("SHAF-1:%s:v1" % name).encode("ascii") + b"\x00"   # §16.1


# ---------------------------------------------------------------- §9.1 primitives
def LP(s) -> bytes:
    raw = s if isinstance(s, (bytes, bytearray)) else s.encode("utf-8")
    if len(raw) > 65535:
        raise Reject("E_ENCODING_LENGTH")
    return struct.pack(">H", len(raw)) + bytes(raw)


def LIST(items) -> bytes:
    if len(items) > 65535:
        raise Reject("E_ENCODING_LENGTH")
    return struct.pack(">H", len(items)) + b"".join(LP(i) for i in items)


# ---------------------------------------------------------------- §4.1 grammar
ALLOWED = set(b"abcdefghijklmnopqrstuvwxyz0123456789_-")


def component_ok(c: str) -> bool:
    b = c.encode("utf-8", "surrogatepass")
    return 1 <= len(b) <= 32 and all(x in ALLOWED for x in b) and len(b) == len(c)


def move_ok(m: str) -> bool:
    if m.count(":") != 2:
        return False
    return all(component_ok(p) for p in m.split(":"))


# ---------------------------------------------------------------- encodings
def enc_state(ac, r_moves, c):                         # §9.2
    rs = sorted(r_moves, key=lambda s: list(s.encode("utf-8")))
    return tag("STATE") + LP(ac) + LIST(rs) + LIST(c)


def enc_bookkey(ac, mv, prefix):                       # §9.3
    return tag("BOOKKEY") + LP(ac) + LP(mv) + LIST(prefix)


def enc_sid(issuer, session_id):                       # §9.7
    return tag("SID") + LP(issuer) + LP(session_id)


def enc_token(t):                                      # §9.5
    order = ("ver alg kid cid sid state_digest move action_digest "
             "nonce iat exp approver").split()
    out = bytearray(tag("TOKEN"))
    for f in order:
        v = t[f]
        out += LP("%d" % v if type(v) is int else v)
    return bytes(out)


# ---------------------------------------------------------------- strict JSON reader (I-JSON, §5.6)
class Reader:
    WS = b" \t\n\r"

    def __init__(self, raw: bytes):
        try:
            raw.decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise Reject("E_JSON_INVALID")
        self.s = raw
        self.i = 0

    def fail(self):
        raise Reject("E_JSON_INVALID")

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] in self.WS:
            self.i += 1

    def document(self):
        self.ws()
        v = self.value()
        self.ws()
        if self.i != len(self.s):
            self.fail()
        return v

    def value(self):
        if self.i >= len(self.s):
            self.fail()
        c = self.s[self.i:self.i + 1]
        if c == b"{":
            return self.obj()
        if c == b"[":
            return self.arr()
        if c == b'"':
            return self.string()
        for lit, val in ((b"true", True), (b"false", False), (b"null", None)):
            if self.s.startswith(lit, self.i):
                self.i += len(lit)
                return val
        return self.number()

    def obj(self):
        self.i += 1
        out = {}
        self.ws()
        if self.s[self.i:self.i + 1] == b"}":
            self.i += 1
            return out
        while True:
            self.ws()
            if self.s[self.i:self.i + 1] != b'"':
                self.fail()
            k = self.string()
            if k in out:
                self.fail()                              # duplicate member
            self.ws()
            if self.s[self.i:self.i + 1] != b":":
                self.fail()
            self.i += 1
            self.ws()
            out[k] = self.value()
            self.ws()
            c = self.s[self.i:self.i + 1]
            self.i += 1
            if c == b"}":
                return out
            if c != b",":
                self.fail()

    def arr(self):
        self.i += 1
        out = []
        self.ws()
        if self.s[self.i:self.i + 1] == b"]":
            self.i += 1
            return out
        while True:
            self.ws()
            out.append(self.value())
            self.ws()
            c = self.s[self.i:self.i + 1]
            self.i += 1
            if c == b"]":
                return out
            if c != b",":
                self.fail()

    def string(self):
        self.i += 1
        units = []          # UTF-16 code units
        while True:
            if self.i >= len(self.s):
                self.fail()
            b = self.s[self.i]
            if b == 0x22:
                self.i += 1
                break
            if b < 0x20:
                self.fail()
            if b == 0x5C:
                e = self.s[self.i + 1:self.i + 2]
                simple = {b'"': 0x22, b"\\": 0x5C, b"/": 0x2F, b"b": 8, b"f": 12,
                          b"n": 10, b"r": 13, b"t": 9}
                if e in simple:
                    units.append(simple[e])
                    self.i += 2
                elif e == b"u":
                    h = self.s[self.i + 2:self.i + 6]
                    try:
                        if len(h) != 4:
                            raise ValueError
                        units.append(int(h, 16))
                    except ValueError:
                        self.fail()
                    self.i += 6
                else:
                    self.fail()
            else:
                n = 1 if b < 0x80 else 2 if b < 0xE0 else 3 if b < 0xF0 else 4
                ch = self.s[self.i:self.i + n].decode("utf-8")
                units.extend(struct.unpack(">%dH" % (len(ch.encode("utf-16-be")) // 2),
                                           ch.encode("utf-16-be")))
                self.i += n
        try:
            return struct.pack(">%dH" % len(units), *units).decode("utf-16-be", "strict")
        except UnicodeDecodeError:
            self.fail()                                  # lone surrogate

    def number(self):
        start = self.i
        s = self.s
        if s[self.i:self.i + 1] == b"-":
            self.i += 1
        if s[self.i:self.i + 1] == b"0":
            self.i += 1
        elif s[self.i:self.i + 1] and s[self.i:self.i + 1] in b"123456789":
            while s[self.i:self.i + 1] and s[self.i:self.i + 1] in b"0123456789":
                self.i += 1
        else:
            self.fail()
        if s[self.i:self.i + 1] == b".":
            self.i += 1
            d0 = self.i
            while s[self.i:self.i + 1] and s[self.i:self.i + 1] in b"0123456789":
                self.i += 1
            if self.i == d0:
                self.fail()
        if s[self.i:self.i + 1] in (b"e", b"E"):
            self.i += 1
            if s[self.i:self.i + 1] in (b"+", b"-"):
                self.i += 1
            d0 = self.i
            while s[self.i:self.i + 1] and s[self.i:self.i + 1] in b"0123456789":
                self.i += 1
            if self.i == d0:
                self.fail()
        lit = s[start:self.i].decode("ascii")
        x = float(lit)
        if x in (float("inf"), float("-inf")):
            self.fail()
        # Integer literals stay int (exact, for counters and times in the vector file);
        # canon() converts every number to an IEEE 754 double anyway.
        return int(lit) if lit.lstrip("-").isdigit() else x


# ---------------------------------------------------------------- JCS (§9.4, RFC 8785)
def es_number(x: float) -> str:
    if x != x or x in (float("inf"), float("-inf")):
        raise Reject("E_JSON_INVALID")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    x = abs(x)
    for p in range(1, 18):                     # shortest digits that round-trip
        txt = "%.*e" % (p - 1, x)
        if float(txt) == x:
            break
    mant, ex = txt.split("e")
    digits = mant.replace(".", "").rstrip("0") or "0"
    n = int(ex) + 1                            # value = 0.digits * 10^n
    k = len(digits)
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * -n + digits
    else:
        body = digits[0] + ("." + digits[1:] if k > 1 else "") + \
            "e" + ("+" if n - 1 >= 0 else "-") + str(abs(n - 1))
    return sign + body


def es_string(s: str) -> str:
    esc = {0x22: '\\"', 0x5C: "\\\\", 8: "\\b", 12: "\\f", 10: "\\n", 13: "\\r", 9: "\\t"}
    parts = []
    for ch in s:
        o = ord(ch)
        parts.append(esc[o] if o in esc else ("\\u%04x" % o if o < 0x20 else ch))
    return '"' + "".join(parts) + '"'


def canon(v) -> str:
    if v is None:
        return "null"
    if v is True or v is False:
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return es_number(float(v))
    if isinstance(v, str):
        return es_string(v)
    if isinstance(v, list):
        return "[%s]" % ",".join(canon(x) for x in v)
    if isinstance(v, dict):
        def utf16_units(k):
            b = k.encode("utf-16-be")
            return [b[i] << 8 | b[i + 1] for i in range(0, len(b), 2)]
        items = sorted(v.items(), key=lambda kv: utf16_units(kv[0]))
        return "{%s}" % ",".join(es_string(k) + ":" + canon(x) for k, x in items)
    raise Reject("E_JSON_INVALID")


# ---------------------------------------------------------------- §5.3 path, §5.6 query/body
HEXD = set("0123456789abcdefABCDEF")


def unescape(s: str, code: str) -> bytes:
    out, i = bytearray(), 0
    while i < len(s):
        if s[i] != "%":
            out += s[i].encode("utf-8")
            i += 1
            continue
        h = s[i + 1:i + 3]
        if len(h) < 2 or not set(h) <= HEXD:
            raise Reject(code)
        out.append(int(h, 16))
        i += 3
    return bytes(out)


def hygiene(path: str):
    if path[:1] != "/" or any(ord(c) < 0x21 or ord(c) > 0x7E for c in path):
        raise Reject("E_PATH_INVALID")
    pos = 0
    while True:
        pos = path.find("%", pos)
        if pos < 0:
            break
        h = path[pos + 1:pos + 3]
        if len(h) < 2 or not set(h) <= HEXD:
            raise Reject("E_PATH_BAD_ESCAPE")
        if int(h, 16) in (0x2F, 0x5C, 0x2E, 0x00):
            raise Reject("E_PATH_ENCODED_FORBIDDEN")
        pos += 3
    if path == "/":
        return []
    p = path[:-1] if path.endswith("/") else path
    raw = p.split("/")[1:]
    if "" in raw:
        raise Reject("E_PATH_EMPTY_SEGMENT")
    if "." in raw or ".." in raw:
        raise Reject("E_PATH_DOT_SEGMENT")
    out = []
    for seg in raw:
        try:
            out.append(unescape(seg, "E_PATH_BAD_ESCAPE").decode("utf-8", "strict"))
        except UnicodeDecodeError:
            raise Reject("E_PATH_INVALID_UTF8")
    return out


def query_pairs(q: str):
    pairs = []
    for part in (q.split("&") if q else []):
        if not part:
            continue
        k, v = (part.split("=", 1) + [""])[:2] if "=" in part else (part, "")
        dec = []
        for x in (k, v):
            try:
                dec.append(unescape(x.replace("+", " "), "E_QUERY_BAD_ESCAPE")
                           .decode("utf-8", "strict"))
            except UnicodeDecodeError:
                raise Reject("E_QUERY_INVALID_UTF8")
        pairs.append(tuple(dec))
    return pairs


def match_template(tpl: str, segs):
    t = tpl.split("/")[1:] if tpl != "/" else []
    if len(t) != len(segs):
        return None
    params, lit = {}, 0
    for a, b in zip(t, segs):
        if a[:1] == "{" and a[-1:] == "}":
            params[a[1:-1]] = b
        elif a == b:
            lit += 1
        else:
            return None
    return params, lit


def json_media(ct):
    if ct is None:
        return False
    mt = ct.split(";")[0].strip().lower()
    return mt == "application/json" or mt.endswith("+json")


ABSENT = object()


def pointer(doc, ptr):
    cur = doc
    for raw in ptr.split("/")[1:]:
        tok = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            cur = cur.get(tok, ABSENT)
        elif isinstance(cur, list):
            ok = tok.isdigit() and (tok == "0" or tok[0] != "0") and int(tok) < len(cur)
            cur = cur[int(tok)] if ok else ABSENT
        else:
            cur = ABSENT
        if cur is ABSENT:
            return None
    return cur


def params_object(refs, path_params, pairs, ctype, body: bytes):
    is_json = json_media(ctype)
    doc = Reader(body).document() if (is_json and body) else None
    obj = {}
    for ref in refs:
        if ref.startswith("path."):
            obj[ref] = path_params.get(ref[5:])
        elif ref.startswith("query."):
            vals = [v for k, v in pairs if k == ref[6:]]
            obj[ref] = vals[0] if len(vals) == 1 else (vals or None)
        elif ref.startswith("body."):
            obj[ref] = pointer(doc, ref[5:]) if (is_json and body) else None
    if not is_json and any(r.startswith("body.") for r in refs):
        obj["_body_sha3"] = H(body)
        obj["_ctype"] = ctype
    return obj


def enc_action(method, tpl, obj):                     # §9.4
    return tag("ACTION") + LP(method) + LP(tpl) + LP(canon(obj))


# ---------------------------------------------------------------- §7/§8 engine model
class Sess:
    def __init__(self, ac, P, book):
        self.ac, self.P = ac, P
        self.index = {}
        for e in book:
            self.index.setdefault(H(enc_bookkey(e["actor_class"], e["move"], e["c_prefix"])),
                                  []).append(e)
        self.R, self.C = {}, []
        self.denied, self.dead = 0, False
        self.misses = []
        self.pending, self.counter = {}, 0

    def tick(self, t):
        self.R = {m: ls for m, ls in self.R.items() if t - ls < self.P["ttl_r_ms"]}

    def digest(self):
        return H(enc_state(self.ac, self.R.keys(), self.C))

    def accept(self, mv, tier, t):
        if tier == "T0":
            self.R[mv] = t
            while len(self.R) > self.P["max_r"]:
                old = sorted(self.R.items(), key=lambda kv: (kv[1], kv[0].encode()))[0][0]
                self.R.pop(old)
        else:
            self.C.append(mv)
            self.C = self.C[max(0, len(self.C) - self.P["w"]):]

    def book_hit(self, mv):
        for k in range(min(self.P["w"], len(self.C)) + 1):
            prefix = self.C[len(self.C) - k:]
            for e in self.index.get(H(enc_bookkey(self.ac, mv, prefix)), []):
                if set(e["r_require"]) <= set(self.R) and not set(e["r_forbid"]) & set(self.R):
                    return e["id"]
        return None

    def drop(self, code):
        self.denied += 1
        self.dead = self.denied >= self.P["deny_limit"]
        return {"decision": "DROP", "error": code}

    def handle(self, ev):
        t = ev["t"]
        self.tick(t)
        if self.dead:
            return {"decision": "DROP", "error": "E_SESSION_TERMINATED"}
        if ev["type"] == "release":
            ch = self.pending.pop(ev["challenge"])
            self.accept(ch[0], ch[1], t)
            return {"decision": "PASS", "challenge": ev["challenge"]}
        mv, tier = ev["move"], ev["tier"]
        if not move_ok(mv):
            return self.drop("E_GRAMMAR")
        s_before = self.digest()
        if tier == "T0":
            self.accept(mv, tier, t)
            return {"decision": "PASS"}
        if tier == "T1":
            hit = self.book_hit(mv)
            if hit is not None:
                self.accept(mv, tier, t)
                return {"decision": "PASS", "book_entry_id": hit}
            prior = [x for x in self.misses if x > t - self.P["novelty_window_ms"]]
            self.misses = prior + [t]
            if len(prior) >= self.P["novelty_budget"]:
                return self.drop("E_NOVELTY_EXCEEDED")
        self.counter += 1
        cid = "c%d" % self.counter
        self.pending[cid] = (mv, tier)
        return {"decision": "HOLD", "challenge": cid, "challenge_state_digest": s_before}


# ---------------------------------------------------------------- checks per vector type
def chk_move_grammar(i, e):
    if move_ok(i["move"]):
        return {"valid": True, "bytes_hex": i["move"].encode().hex()}
    return {"valid": False, "error": "E_GRAMMAR"}


def chk_state_digest(i, e):
    res = []
    for v in i["variants"]:
        s = Sess(v["actor_class"], {"ttl_r_ms": v["ttl_r_ms"], "w": v["w"],
                                    "max_r": v["max_r"]}, [])
        for op in v["ops"]:
            s.tick(op["t"])
            assert move_ok(op["move"])
            s.accept(op["move"], op["tier"], op["t"])
        s.tick(v["t_eval"])
        b = enc_state(s.ac, s.R.keys(), s.C)
        res.append({"R_sorted": sorted(s.R, key=lambda m: m.encode()), "C": s.C,
                    "bytes_hex": b.hex(), "sha3_256": H(b)})
    return {"variants": res}


def chk_domain_separation(i, e):
    body = bytes.fromhex(i["body_hex"])
    return {"results": [{"tag": n, "bytes_hex": (tag(n) + body).hex(), "sha3_256": H(tag(n) + body)}
                        for n in i["tags"]]}


def chk_book_key(i, e):
    keys = []
    for k in i["k_values"]:
        pre = i["C"][len(i["C"]) - k:] if k else []
        b = enc_bookkey(i["actor_class"], i["move"], pre)
        keys.append({"c_prefix": pre, "bytes_hex": b.hex(), "sha3_256": H(b)})
    return {"keys": keys}


def chk_book_match(i, e):
    s = Sess(i["actor_class"], {"w": i["w"]}, i["book"])
    s.R = {m: 0 for m in i["R"]}
    s.C = list(i["C"])
    keys = [H(enc_bookkey(i["actor_class"], i["move"], i["C"][len(i["C"]) - k:] if k else []))
            for k in range(min(i["w"], len(i["C"])) + 1)]
    return {"lookup_keys": keys, "match": s.book_hit(i["move"])}


def chk_book_load(i, e):                              # §10.2
    book, tiers, w = i["book"], i["move_tiers"], i["w"]
    need = {"id", "actor_class", "move", "c_prefix", "r_require", "r_forbid",
            "support", "added_by", "added_at"}
    try:
        if sorted(book) != ["entries", "version"]:
            raise Reject("E_BOOK_INVALID")
        seen = set()
        for ent in book["entries"]:
            if set(ent) != need or ent["id"] in seen:
                raise Reject("E_BOOK_INVALID")
            seen.add(ent["id"])
            if not component_ok(ent["actor_class"]):
                raise Reject("E_GRAMMAR")
            if not all(move_ok(m) for m in [ent["move"], *ent["c_prefix"],
                                             *ent["r_require"], *ent["r_forbid"]]):
                raise Reject("E_GRAMMAR")
            if tiers.get(ent["move"]) == "T2":
                raise Reject("E_BOOK_T2_ENTRY")
            if tiers.get(ent["move"]) != "T1" or len(ent["c_prefix"]) > w:
                raise Reject("E_BOOK_INVALID")
    except Reject as r:
        return {"error": r.args[0]}
    return {"loaded_ids": [x["id"] for x in book["entries"]]}


def chk_action_digest(i, e):
    out = []
    for v in i["variants"]:
        path, _, q = v["target"].partition("?")
        params, _ = match_template(v["path_template"], hygiene(path))
        obj = params_object(v["action_params"], params, query_pairs(q), v["content_type"],
                            bytes.fromhex(v["body_hex"]))
        b = enc_action(v["method"], v["path_template"], obj)
        out.append({"params_jcs": canon(obj), "bytes_hex": b.hex(), "sha3_256": H(b)})
    return {"variants": out}


def chk_action_digest_error(i, e):
    try:
        params_object(i["action_params"], {}, [], i["content_type"], bytes.fromhex(i["body_hex"]))
    except Reject as r:
        return {"error": r.args[0]}
    return {"error": None}


def lifetime_ok(tok, max_s):
    return 0 < tok["exp"] - tok["iat"] <= max_s


def chk_token(i, e):
    tok = i["token"]
    b = enc_token(tok)
    key = bytes.fromhex(i["TEST_ONLY_hmac_key_hex"])
    return {"bytes_hex": b.hex(), "sha3_256": H(b),
            "hmac_sha3_256": hmac.new(key, b, "sha3_256").hexdigest(),
            "valid_lifetime": lifetime_ok(tok, i["max_token_lifetime_s"])}


def chk_token_lifetime(i, e):
    return {} if lifetime_ok(i["token"], i["max_token_lifetime_s"]) else {"error": "E_TOKEN_LIFETIME"}


def chk_scenario(i, e):
    s = Sess(i["actor_class"], i["params"], i["book"])
    steps = []
    for ev in i["events"]:
        s.tick(ev["t"])
        before = s.digest()
        r = s.handle(ev)
        r.update({"state_digest_before": before, "state_digest_after": s.digest(),
                  "denied_count": s.denied, "terminated": s.dead})
        steps.append(r)
    b = enc_state(s.ac, s.R.keys(), s.C)
    return {"steps": steps, "final": {"R_sorted": sorted(s.R, key=lambda m: m.encode()),
                                      "C": s.C, "state_bytes_hex": b.hex(), "state_digest": H(b)}}


def chk_sid(i, e):
    return {"variants": [{"bytes_hex": enc_sid(v["issuer"], v["session_id"]).hex(),
                          "sha3_256": H(enc_sid(v["issuer"], v["session_id"]))}
                         for v in i["variants"]]}


def chk_path_hygiene(i, e):
    try:
        return {"segments": hygiene(i["path"])}
    except Reject as r:
        return {"error": r.args[0]}


def chk_route_match(i, e):
    fpath = ROOT / i["routes_file"]
    raw = fpath.read_bytes()
    if H(raw) != i["routes_sha3_256"]:
        return {"error": "routes file changed since generation"}
    cfg = Reader(raw).document()
    rank = {"T0": 0, "T1": 1, "T2": 2}
    out = []
    for rq in i["requests"]:
        try:
            segs = hygiene(rq["target"].partition("?")[0])
        except Reject as r:
            out.append({"error": r.args[0]})
            continue
        cands = []
        for r in cfg["routes"]:
            if r["method"] == rq["method"]:
                m = match_template(r["path_template"], segs)
                if m:
                    cands.append(((rank[r["tier"]], m[1]), r))
        if not cands:
            out.append({"route_id": None, "move": "unmatched:route:unknown", "tier": "T1",
                        "decision": cfg["unmatched_route_policy"]})
            continue
        cands.sort(key=lambda c: c[0], reverse=True)
        if len(cands) > 1 and cands[0][0] == cands[1][0]:
            out.append({"error": "ambiguous"})
            continue
        r = cands[0][1]
        out.append({"route_id": r["id"], "move": r["move"], "tier": r["tier"]})
    return {"results": out}


def chk_config_signing_input(i, e):
    b = tag(i["tag"]) + hashlib.sha3_256(bytes.fromhex(i["file_hex"])).digest()
    return {"bytes_hex": b.hex(), "sha3_256": H(b)}


def digests_of(expected):
    for key in ("variants", "keys", "results"):
        if key in expected:
            return [x["sha3_256"] for x in expected[key]]
    return []


def norm(x):
    """Compare numbers by value (JSON ints vs floats) and everything else exactly."""
    if isinstance(x, dict):
        return {k: norm(v) for k, v in x.items()}
    if isinstance(x, list):
        return [norm(v) for v in x]
    return x


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "spec" / "test_vectors.json"
    doc = Reader(path.read_bytes()).document()
    checks = {n[4:]: f for n, f in globals().items() if n.startswith("chk_")}
    ok = bad = 0
    by_type = {}
    for v in doc["vectors"]:
        fn = checks.get(v["type"])
        try:
            got = fn(v["input"], v["expected"]) if fn else {"error": "no checker for type"}
            passed = norm(got) == norm(v["expected"])
            rel = v.get("relation")
            if passed and rel:
                d = digests_of(v["expected"])
                passed = (len(set(d)) == 1) if rel == "all_equal" else (len(set(d)) == len(d))
        except Exception as ex:  # a crash is a failure, never a pass
            got, passed = {"exception": repr(ex)}, False
        by_type[v["type"]] = by_type.get(v["type"], 0) + 1
        if passed:
            ok += 1
            print("OK    %-5s %-22s %s" % (v["id"], v["type"], v["description"][:60]))
        else:
            bad += 1
            print("FAIL  %-5s %-22s got=%s" % (v["id"], v["type"], str(got)[:300]))
    print("-" * 72)
    print("types: " + ", ".join("%s=%d" % kv for kv in sorted(by_type.items())))
    print("RESULT: %d/%d OK, %d FAIL" % (ok, ok + bad, bad))
    sys.exit(0 if bad == 0 else 1)


if __name__ == "__main__":
    main()
