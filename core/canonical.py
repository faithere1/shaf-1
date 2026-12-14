"""SHAF-1 v0.1 canonical encodings and request canonicalisation.

Implements, from spec/SHAF-1-v0.1.md:
  - move / actor_class grammar (§4.1)
  - path hygiene and template matching (§5.3)
  - query parsing, I-JSON body parsing, JSON Pointer, action_params (§5.6)
  - primitives u16 / lp / list (§9.1)
  - STATE, BOOKKEY, ACTION, TOKEN, SID, config signing input (§9.2–§9.8)
  - JCS, RFC 8785 (§9.4)

Standard library only. No I/O. Every failure raises ShafError with a §13.2 code;
callers map any exception to DROP (§13.1).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, Iterable, Mapping

__all__ = [
    "ShafError", "TAGS", "TIERS", "UNMATCHED_MOVE",
    "is_component", "check_component", "check_actor_class", "check_move", "check_tier",
    "utf8", "u16", "lp", "lst", "sha3",
    "state_bytes", "state_digest", "book_key_bytes", "book_key",
    "action_bytes", "action_digest", "token_bytes", "sid_bytes", "sid",
    "config_signing_input", "tagged",
    "jcs", "es_number",
    "parse_ijson", "split_target", "parse_path", "parse_query",
    "parse_template", "match_template", "parse_pointer", "resolve_pointer",
    "is_json_media_type", "action_params_object", "request_action",
]


class ShafError(Exception):
    """An error with a spec §13.2 code. The engine turns every one into DROP/HOLD."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


# §16.1 domain separation tags
TAGS: dict[str, bytes] = {
    "STATE": b"SHAF-1:STATE:v1\x00",
    "BOOKKEY": b"SHAF-1:BOOKKEY:v1\x00",
    "ACTION": b"SHAF-1:ACTION:v1\x00",
    "TOKEN": b"SHAF-1:TOKEN:v1\x00",
    "SID": b"SHAF-1:SID:v1\x00",
    "BOOKSIG": b"SHAF-1:BOOKSIG:v1\x00",
    "ROUTESSIG": b"SHAF-1:ROUTESSIG:v1\x00",
    "APPROVERSSIG": b"SHAF-1:APPROVERSSIG:v1\x00",
}

TIERS = ("T0", "T1", "T2")
UNMATCHED_MOVE = "unmatched:route:unknown"  # §5.5, §9.6

# ---------------------------------------------------------------------------
# §4.1 grammar. No normalisation of any kind is applied.
# ---------------------------------------------------------------------------

_COMPONENT_RE = re.compile(r"[a-z0-9_-]{1,32}")


def is_component(s: object) -> bool:
    return isinstance(s, str) and _COMPONENT_RE.fullmatch(s) is not None


def check_component(s: object) -> str:
    if not is_component(s):
        raise ShafError("E_GRAMMAR", "component")
    return s  # type: ignore[return-value]


def check_actor_class(s: object) -> str:
    return check_component(s)


def check_move(s: object) -> str:
    if not isinstance(s, str):
        raise ShafError("E_GRAMMAR", "move is not a string")
    parts = s.split(":")
    if len(parts) != 3 or not all(is_component(p) for p in parts):
        raise ShafError("E_GRAMMAR", "move")
    return s


def check_tier(t: object) -> str:
    if t not in TIERS:
        raise ShafError("E_GRAMMAR", "tier")
    return t  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# §9.1 primitives
# ---------------------------------------------------------------------------

def utf8(s: str) -> bytes:
    """UTF-8 of a Unicode scalar sequence. Lone surrogates are refused (§9.1)."""
    if not isinstance(s, str):
        raise ShafError("E_INTERNAL", "expected a string")
    try:
        return s.encode("utf-8", "strict")
    except UnicodeEncodeError:
        # §9.1 requires valid scalar sequences but names no code; E_INTERNAL -> DROP.
        raise ShafError("E_INTERNAL", "string is not a Unicode scalar sequence") from None


def u16(n: int) -> bytes:
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        raise ShafError("E_INTERNAL", "u16 of a non-natural")
    if n > 0xFFFF:
        raise ShafError("E_ENCODING_LENGTH")
    return n.to_bytes(2, "big")


def lp(x: str) -> bytes:
    b = utf8(x)
    return u16(len(b)) + b


def lst(xs: Iterable[str]) -> bytes:
    xs = list(xs)
    return u16(len(xs)) + b"".join(lp(x) for x in xs)


def sha3(b: bytes) -> bytes:
    return hashlib.sha3_256(b).digest()


def tagged(tag_name: str, body: bytes) -> bytes:
    return TAGS[tag_name] + body


# ---------------------------------------------------------------------------
# §9.2 – §9.8 structures
# ---------------------------------------------------------------------------

def state_bytes(actor_class: str, r_moves: Iterable[str], c: Iterable[str]) -> bytes:
    """`r_moves` are the *active* R moves (any order); they are sorted by UTF-8 bytes."""
    r_sorted = sorted(set(r_moves), key=utf8)
    return TAGS["STATE"] + lp(actor_class) + lst(r_sorted) + lst(c)


def state_digest(actor_class: str, r_moves: Iterable[str], c: Iterable[str]) -> bytes:
    return sha3(state_bytes(actor_class, r_moves, c))


def book_key_bytes(actor_class: str, move: str, c_prefix: Iterable[str]) -> bytes:
    return TAGS["BOOKKEY"] + lp(actor_class) + lp(move) + lst(c_prefix)


def book_key(actor_class: str, move: str, c_prefix: Iterable[str]) -> bytes:
    return sha3(book_key_bytes(actor_class, move, c_prefix))


def action_bytes(method: str, path_template: str, params: Mapping[str, Any]) -> bytes:
    # lp(JCS(...)): JCS output is already UTF-8, so it is length-prefixed as bytes.
    j = jcs(params)
    return TAGS["ACTION"] + lp(method) + lp(path_template) + u16(len(j)) + j


def action_digest(method: str, path_template: str, params: Mapping[str, Any]) -> bytes:
    return sha3(action_bytes(method, path_template, params))


_TOKEN_FIELDS = ("ver", "alg", "kid", "cid", "sid", "state_digest", "move",
                 "action_digest", "nonce", "iat", "exp", "approver")
_TOKEN_INT_FIELDS = frozenset({"ver", "iat", "exp"})


def token_bytes(token: Mapping[str, Any]) -> bytes:
    """§9.5 signing input. Only encodes; full validation is §11.4 (challenge/oob)."""
    out = [TAGS["TOKEN"]]
    for name in _TOKEN_FIELDS:
        if name not in token:
            raise ShafError("E_TOKEN_FORMAT", f"missing {name}")
        v = token[name]
        if name in _TOKEN_INT_FIELDS:
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise ShafError("E_TOKEN_FORMAT", f"{name} is not a non-negative integer")
            out.append(lp(str(v)))  # shortest decimal ASCII
        else:
            if not isinstance(v, str):
                raise ShafError("E_TOKEN_FORMAT", f"{name} is not a string")
            out.append(lp(v))
    return b"".join(out)


def sid_bytes(issuer: str, session_id: str) -> bytes:
    return TAGS["SID"] + lp(issuer) + lp(session_id)


def sid(issuer: str, session_id: str) -> bytes:
    return sha3(sid_bytes(issuer, session_id))


_CONFIG_TAGS = {"BOOKSIG", "ROUTESSIG", "APPROVERSSIG"}


def config_signing_input(tag_name: str, file_bytes: bytes) -> bytes:
    """§9.8: tag || SHA3-256(exact file bytes). No JSON canonicalisation."""
    if tag_name not in _CONFIG_TAGS:
        raise ShafError("E_INTERNAL", "not a configuration tag")
    if not isinstance(file_bytes, (bytes, bytearray)):
        raise ShafError("E_INTERNAL", "file bytes expected")
    return TAGS[tag_name] + sha3(bytes(file_bytes))


# ---------------------------------------------------------------------------
# JCS (RFC 8785)
# ---------------------------------------------------------------------------

def es_number(x: float) -> str:
    """ECMAScript Number::toString for a finite double (RFC 8785 §3.2.2.3)."""
    if isinstance(x, bool):
        raise ShafError("E_INTERNAL", "bool is not a number")
    if isinstance(x, int):
        x = float(x)  # numbers are IEEE 754 doubles (§5.6)
    if not isinstance(x, float) or not math.isfinite(x):
        raise ShafError("E_JSON_INVALID", "non-finite number")
    if x == 0.0:
        return "0"  # also -0
    sign = "-" if x < 0 else ""
    r = repr(abs(x))  # shortest round-trip digits (correctly rounded)
    mant, _, exp_s = r.partition("e")
    exp = int(exp_s) if exp_s else 0
    int_part, _, frac_part = mant.partition(".")
    digits = int_part + frac_part
    point = len(int_part) + exp  # value = 0.<digits> * 10^point
    stripped = digits.lstrip("0")
    point -= len(digits) - len(stripped)
    digits = stripped.rstrip("0")
    k, n = len(digits), point
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        es = ("+" if e >= 0 else "-") + str(abs(e))
        s = digits + "e" + es if k == 1 else digits[0] + "." + digits[1:] + "e" + es
    return sign + s


_ESC = {0x22: '\\"', 0x5C: "\\\\", 0x08: "\\b", 0x0C: "\\f", 0x0A: "\\n", 0x0D: "\\r", 0x09: "\\t"}


def _jcs_string(s: str) -> str:
    out = []
    for ch in s:
        o = ord(ch)
        if o in _ESC:
            out.append(_ESC[o])
        elif o < 0x20:
            out.append("\\u%04x" % o)
        elif 0xD800 <= o <= 0xDFFF:
            raise ShafError("E_JSON_INVALID", "lone surrogate")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _jcs(v: Any, out: list) -> None:
    if v is None:
        out.append("null")
    elif v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif isinstance(v, (int, float)):
        out.append(es_number(v))
    elif isinstance(v, str):
        out.append(_jcs_string(v))
    elif isinstance(v, (list, tuple)):
        out.append("[")
        for i, e in enumerate(v):
            if i:
                out.append(",")
            _jcs(e, out)
        out.append("]")
    elif isinstance(v, Mapping):
        for k in v:
            if not isinstance(k, str):
                raise ShafError("E_INTERNAL", "object key is not a string")
            _jcs_string(k)  # surrogate check before sorting
        out.append("{")
        for i, k in enumerate(sorted(v, key=lambda s: s.encode("utf-16-be"))):
            if i:
                out.append(",")
            out.append(_jcs_string(k))
            out.append(":")
            _jcs(v[k], out)
        out.append("}")
    else:
        raise ShafError("E_INTERNAL", f"type {type(v).__name__} is not JSON")


def jcs(v: Any) -> bytes:
    """RFC 8785 canonical UTF-8 bytes. UTF-16 code-unit key order = UTF-16BE byte order."""
    out: list = []
    _jcs(v, out)
    return utf8("".join(out))


# ---------------------------------------------------------------------------
# I-JSON parsing (RFC 7493, §5.6)
# ---------------------------------------------------------------------------

def _no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ShafError("E_JSON_INVALID", "duplicate member name")
        d[k] = v
    return d


def _reject_constant(_s):
    raise ShafError("E_JSON_INVALID", "NaN/Infinity")


def _parse_int(s: str) -> float:
    f = float(int(s))  # OverflowError if beyond double range
    return f


def _parse_float(s: str) -> float:
    f = float(s)
    if not math.isfinite(f):
        raise ShafError("E_JSON_INVALID", "number overflows a double")
    return f


def _check_scalars(v: Any) -> None:
    stack = [v]
    while stack:
        x = stack.pop()
        if isinstance(x, str):
            _jcs_string(x)
        elif isinstance(x, list):
            stack.extend(x)
        elif isinstance(x, dict):
            for k, e in x.items():
                _jcs_string(k)
                stack.append(e)


def parse_ijson(raw: bytes) -> Any:
    """Parse a JSON body as I-JSON. Any violation raises E_JSON_INVALID. Numbers -> float."""
    try:
        text = bytes(raw).decode("utf-8", "strict")
        value = json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_reject_constant,
                           parse_int=_parse_int, parse_float=_parse_float)
        _check_scalars(value)
    except ShafError as e:
        raise ShafError("E_JSON_INVALID", e.detail) from None
    except (ValueError, OverflowError, RecursionError, TypeError) as e:
        raise ShafError("E_JSON_INVALID", type(e).__name__) from None
    return value


# ---------------------------------------------------------------------------
# §5.3 path hygiene, §5.6 query parsing
# ---------------------------------------------------------------------------

_HEX = frozenset(b"0123456789abcdefABCDEF")
_FORBIDDEN_ESCAPES = {0x2F, 0x5C, 0x2E, 0x00}


def split_target(target: str) -> tuple[str, str | None]:
    if not isinstance(target, str):
        raise ShafError("E_PATH_INVALID", "target is not a string")
    path, sep, query = target.partition("?")
    return path, (query if sep else None)


def _pct_decode(raw: bytes, bad_escape_code: str) -> bytes:
    out = bytearray()
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c == 0x25:  # '%'
            h = raw[i + 1:i + 3]
            if len(h) != 2 or h[0] not in _HEX or h[1] not in _HEX:
                raise ShafError(bad_escape_code)
            out.append(int(h, 16))
            i += 3
        else:
            out.append(c)
            i += 1
    return bytes(out)


def parse_path(path: str) -> list[str]:
    """§5.3 steps 2–8. Returns the decoded segments."""
    if not isinstance(path, str) or not path.startswith("/") or \
            any(not (0x21 <= ord(ch) <= 0x7E) for ch in path):
        raise ShafError("E_PATH_INVALID")
    raw = path.encode("ascii")
    i = 0
    while i < len(raw):  # step 3 and 4 over the whole path
        if raw[i] == 0x25:
            h = raw[i + 1:i + 3]
            if len(h) != 2 or h[0] not in _HEX or h[1] not in _HEX:
                raise ShafError("E_PATH_BAD_ESCAPE")
            i += 3
        else:
            i += 1
    i = 0
    while i < len(raw):
        if raw[i] == 0x25:
            if int(raw[i + 1:i + 3], 16) in _FORBIDDEN_ESCAPES:
                raise ShafError("E_PATH_ENCODED_FORBIDDEN")
            i += 3
        else:
            i += 1
    if path == "/":
        return []
    rest = path[1:]
    if rest.endswith("/"):
        rest = rest[:-1]
    segs = rest.split("/")
    for s in segs:
        if s == "":
            raise ShafError("E_PATH_EMPTY_SEGMENT")
    for s in segs:
        if s in (".", ".."):
            raise ShafError("E_PATH_DOT_SEGMENT")
    out = []
    for s in segs:
        b = _pct_decode(s.encode("ascii"), "E_PATH_BAD_ESCAPE")
        try:
            out.append(b.decode("utf-8", "strict"))
        except UnicodeDecodeError:
            raise ShafError("E_PATH_INVALID_UTF8") from None
    return out


def parse_query(query: str | None) -> list[tuple[str, str]]:
    """§5.6 query parsing. Returns (key, value) pairs in request order."""
    if query is None:
        return []
    out = []
    for part in query.split("&"):
        if part == "":
            continue
        k, _, v = part.partition("=")
        dec = []
        for x in (k, v):
            b = _pct_decode(utf8(x.replace("+", " ")), "E_QUERY_BAD_ESCAPE")
            try:
                dec.append(b.decode("utf-8", "strict"))
            except UnicodeDecodeError:
                raise ShafError("E_QUERY_INVALID_UTF8") from None
        out.append((dec[0], dec[1]))
    return out


# ---------------------------------------------------------------------------
# §5.3 templates
# ---------------------------------------------------------------------------

_PARAM_RE = re.compile(r"\{([a-z_][a-z0-9_]{0,31})\}")


def parse_template(template: str) -> tuple[tuple[str, str], ...]:
    """Returns (("lit", text) | ("param", name), ...). Raises ValueError if invalid."""
    if not isinstance(template, str) or not template.startswith("/"):
        raise ValueError("template must start with '/'")
    if template == "/":
        return ()
    out, names = [], set()
    for seg in template[1:].split("/"):
        if seg == "":
            raise ValueError("empty template segment")
        m = _PARAM_RE.fullmatch(seg)
        if m:
            if m.group(1) in names:
                raise ValueError("duplicate parameter")
            names.add(m.group(1))
            out.append(("param", m.group(1)))
        elif "{" in seg or "}" in seg:
            raise ValueError("bad parameter segment")
        else:
            out.append(("lit", seg))
    return tuple(out)


def match_template(tpl: tuple[tuple[str, str], ...], segments: list[str]) -> dict[str, str] | None:
    if len(tpl) != len(segments):
        return None
    params = {}
    for (kind, text), seg in zip(tpl, segments):
        if kind == "lit":
            if text != seg:
                return None
        else:
            params[text] = seg
    return params


# ---------------------------------------------------------------------------
# RFC 6901 JSON Pointer
# ---------------------------------------------------------------------------

_INDEX_RE = re.compile(r"0|[1-9][0-9]*")


def parse_pointer(p: str) -> tuple[str, ...]:
    """Non-empty pointer starting with '/'. Raises ValueError if invalid."""
    if not isinstance(p, str) or not p.startswith("/"):
        raise ValueError("pointer must start with '/'")
    toks = []
    for t in p[1:].split("/"):
        if re.search(r"~(?![01])", t):
            raise ValueError("bad '~' escape")
        toks.append(t.replace("~1", "/").replace("~0", "~"))
    return tuple(toks)


def resolve_pointer(doc: Any, toks: tuple[str, ...]) -> tuple[bool, Any]:
    cur = doc
    for t in toks:
        if isinstance(cur, dict):
            if t not in cur:
                return False, None
            cur = cur[t]
        elif isinstance(cur, list):
            if _INDEX_RE.fullmatch(t) is None:
                return False, None
            i = int(t)
            if i >= len(cur):
                return False, None
            cur = cur[i]
        else:
            return False, None
    return True, cur


# ---------------------------------------------------------------------------
# §5.6 action_params extraction
# ---------------------------------------------------------------------------

def is_json_media_type(content_type: str | None) -> bool:
    if content_type is None or not isinstance(content_type, str) or not content_type.isascii():
        return False
    mt = content_type.split(";", 1)[0].strip(" \t").lower()
    return mt == "application/json" or mt.endswith("+json")


def action_params_object(refs: Iterable[str], path_params: Mapping[str, str],
                         query_pairs: list[tuple[str, str]], content_type: str | None,
                         body: bytes) -> dict[str, Any]:
    refs = list(refs)
    body = bytes(body or b"")
    json_ct = is_json_media_type(content_type)
    doc_present, doc = False, None
    if json_ct and len(body) > 0:  # parsed even if no body.* is referenced (§5.6)
        doc, doc_present = parse_ijson(body), True
    qmap: dict[str, list[str]] = {}
    for k, v in query_pairs:
        qmap.setdefault(k, []).append(v)
    obj: dict[str, Any] = {}
    has_body_ref = False
    for ref in refs:
        if not isinstance(ref, str):
            raise ShafError("E_INTERNAL", "reference is not a string")
        if ref.startswith("path."):
            name = ref[5:]
            if name not in path_params:
                raise ShafError("E_INTERNAL", "path reference not in template")
            obj[ref] = path_params[name]
        elif ref.startswith("query.") and len(ref) > 6:
            vals = qmap.get(ref[6:])
            obj[ref] = None if vals is None else (vals[0] if len(vals) == 1 else list(vals))
        elif ref.startswith("body.") and len(ref) > 5:
            has_body_ref = True
            try:
                toks = parse_pointer(ref[5:])
            except ValueError:
                raise ShafError("E_INTERNAL", "bad pointer") from None
            found, v = resolve_pointer(doc, toks) if doc_present else (False, None)
            obj[ref] = v if found else None
        else:
            raise ShafError("E_INTERNAL", "unknown reference kind")
    if has_body_ref and not json_ct:
        obj["_body_sha3"] = sha3(body).hex()
        obj["_ctype"] = content_type
    return obj


def request_action(method: str, target: str, path_template: str, refs: Iterable[str],
                   content_type: str | None, body: bytes) -> tuple[dict[str, Any], bytes]:
    """Canonicalise one request against one known route template.

    Returns (action_params_object, action_digest). Path, query and JSON errors raise.
    Route selection and precedence (§5.4) are not done here.
    """
    path, query = split_target(target)
    segments = parse_path(path)
    query_pairs = parse_query(query)
    try:
        tpl = parse_template(path_template)
    except ValueError:
        raise ShafError("E_INTERNAL", "bad template") from None
    params = match_template(tpl, segments)
    if params is None:
        raise ShafError("E_INTERNAL", "template does not match")
    obj = action_params_object(refs, params, query_pairs, content_type, body)
    return obj, action_digest(method, path_template, obj)
