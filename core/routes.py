"""SHAF-1 v0.1 request mapping: routes.json loading and matching (spec §5.1–§5.6).

Also holds the configuration-signature check shared by routes.json and the
opening book (§9.8). The signature algorithm itself is not implemented here:
the caller injects a verifier callable (real profiles: core/oob.py).

Standard library only. No I/O: the caller passes file bytes.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from core.canonical import (TIERS, UNMATCHED_MOVE, ShafError, action_digest,
                            action_params_object, check_move, config_signing_input,
                            match_template, parse_ijson, parse_path, parse_pointer,
                            parse_query, parse_template, split_target)

__all__ = ["ConfigVerifier", "verify_config", "Route", "RouteTable", "Mapped",
           "parse_routes", "load_routes", "map_request", "unmatched_mapped",
           "E_ROUTES_INVALID"]

# Spec gap: §13.2 has no code for a rejected (signed but invalid)
# routes.json. This provisional log code mirrors E_BOOK_INVALID.
E_ROUTES_INVALID = "E_ROUTES_INVALID"

# verifier(signing_input, alg, kid, sig) -> True only if the signature verifies
# AND alg is the algorithm pinned for kid (§9.8). Anything else is a failure.
ConfigVerifier = Callable[[bytes, str, str, bytes], bool]

_SIG_MEMBERS = frozenset({"ver", "alg", "kid", "sig"})


def verify_config(tag_name: str, file_bytes: bytes, sig_file: bytes | None,
                  verifier: ConfigVerifier | None) -> None:
    """§9.8: raise E_CONFIG_UNVERIFIED unless `sig_file` verifies over `file_bytes`."""
    try:
        if verifier is None or sig_file is None:
            raise ValueError("no verifier or no signature file")
        doc = parse_ijson(bytes(sig_file))
        if not isinstance(doc, dict) or set(doc) != _SIG_MEMBERS:
            raise ValueError("signature file members")
        if not isinstance(doc["ver"], float) or doc["ver"] != 1.0 or \
                not isinstance(doc["alg"], str) or \
                not isinstance(doc["kid"], str) or not isinstance(doc["sig"], str):
            raise ValueError("signature file types")
        sig = base64.b64decode(doc["sig"].encode("ascii"), validate=True)
        signing_input = config_signing_input(tag_name, bytes(file_bytes))
        ok = verifier(signing_input, doc["alg"], doc["kid"], sig)
    except (ShafError, ValueError, TypeError, UnicodeError, binascii.Error):
        raise ShafError("E_CONFIG_UNVERIFIED") from None
    except Exception:  # a broken verifier must not load the file either
        raise ShafError("E_CONFIG_UNVERIFIED") from None
    if ok is not True:
        raise ShafError("E_CONFIG_UNVERIFIED")


# ---------------------------------------------------------------------------
# §5.1 file format
# ---------------------------------------------------------------------------

_TOP_MEMBERS = frozenset({"version", "unmatched_route_policy", "coalesce_ms", "routes"})
_ROUTE_REQUIRED = frozenset({"id", "method", "path_template", "move", "tier", "action_params"})
_ROUTE_ALLOWED = _ROUTE_REQUIRED | {"description"}
_METHOD_RE = re.compile(r"[A-Z]+")
_TIER_RANK = {"T0": 0, "T1": 1, "T2": 2}


@dataclass(frozen=True)
class Route:
    id: str
    method: str
    path_template: str
    tpl: tuple[tuple[str, str], ...]
    move: str
    tier: str
    action_params: tuple[str, ...]
    literal_count: int


@dataclass(frozen=True)
class Mapped:
    """Result of §8.1 step 2 for one request."""

    move: str
    tier: str
    route_id: str | None          # None for an unmatched request
    method: str
    path_template: str            # the request path for an unmatched request (choice, log §6)
    params: dict                  # action_params_object
    action_digest: bytes


@dataclass(frozen=True)
class RouteTable:
    version: int
    unmatched_route_policy: str   # "HOLD" or "DROP"
    coalesce_ms: int
    routes: tuple[Route, ...]

    def match(self, method: str, segments: list[str]) -> tuple[Route, dict[str, str]] | None:
        """§5.3 matching + §5.4 precedence (ambiguity was rejected at load time)."""
        best: tuple[Route, dict[str, str]] | None = None
        for r in self.routes:
            if r.method != method:
                continue
            params = match_template(r.tpl, segments)
            if params is None:
                continue
            if best is None or (_TIER_RANK[r.tier], r.literal_count) > \
                    (_TIER_RANK[best[0].tier], best[0].literal_count):
                best = (r, params)
        return best

    def move_tiers(self) -> dict[str, frozenset[str]]:
        out: dict[str, set[str]] = {}
        for r in self.routes:
            out.setdefault(r.move, set()).add(r.tier)
        return {m: frozenset(t) for m, t in out.items()}


def _invalid(detail: str) -> ShafError:
    return ShafError(E_ROUTES_INVALID, detail)


def _int_member(v: Any, minimum: int, name: str) -> int:
    # parse_ijson returns numbers as doubles; accept only integral values.
    if isinstance(v, bool) or not isinstance(v, float) or not v.is_integer() or v < minimum:
        raise _invalid(f"{name} must be an integer >= {minimum}")
    return int(v)


def _check_ref(ref: Any, param_names: set[str]) -> str:
    if not isinstance(ref, str):
        raise _invalid("action_params entry is not a string")
    if ref.startswith("path."):
        if ref[5:] not in param_names:
            raise _invalid("path reference not in template")
    elif ref.startswith("query."):
        if len(ref) == 6:
            raise _invalid("empty query name")
    elif ref.startswith("body."):
        try:
            parse_pointer(ref[5:])
        except ValueError:
            raise _invalid("bad body pointer") from None
    else:
        raise _invalid("unknown reference kind")
    return ref


def _overlap(a: Route, b: Route) -> bool:
    if len(a.tpl) != len(b.tpl):
        return False
    for (ka, ta), (kb, tb) in zip(a.tpl, b.tpl):
        if ka == "lit" and kb == "lit" and ta != tb:
            return False
    return True


def parse_routes(file_bytes: bytes) -> RouteTable:
    """Parse and validate routes.json (§5.1, §5.4). The whole file or nothing."""
    try:
        doc = parse_ijson(bytes(file_bytes))
    except ShafError:
        raise _invalid("not I-JSON") from None
    if not isinstance(doc, dict) or set(doc) != _TOP_MEMBERS:
        raise _invalid("top-level members")
    version = _int_member(doc["version"], 1, "version")
    policy = doc["unmatched_route_policy"]
    if policy not in ("HOLD", "DROP"):  # PASS (or anything else) is rejected
        raise _invalid("unmatched_route_policy")
    coalesce_ms = _int_member(doc["coalesce_ms"], 0, "coalesce_ms")
    if not isinstance(doc["routes"], list):
        raise _invalid("routes is not a list")
    routes: list[Route] = []
    ids: set[str] = set()
    for r in doc["routes"]:
        if not isinstance(r, dict) or not _ROUTE_REQUIRED <= set(r) <= _ROUTE_ALLOWED:
            raise _invalid("route members")
        rid = r["id"]
        if not isinstance(rid, str) or rid == "" or rid in ids:
            raise _invalid("route id missing or duplicate")
        ids.add(rid)
        if not isinstance(r["method"], str) or _METHOD_RE.fullmatch(r["method"]) is None:
            raise _invalid("method")
        try:
            tpl = parse_template(r["path_template"])
        except ValueError:
            raise _invalid("path_template") from None
        move = check_move(r["move"])  # E_GRAMMAR rejects the file
        if move == UNMATCHED_MOVE:
            raise _invalid("reserved move")
        if r["tier"] not in TIERS:
            raise _invalid("tier")
        if not isinstance(r["action_params"], list):
            raise _invalid("action_params is not a list")
        names = {t for k, t in tpl if k == "param"}
        refs = tuple(_check_ref(x, names) for x in r["action_params"])
        if len(set(refs)) != len(refs):
            raise _invalid("duplicate action_params entry")
        if "description" in r and not isinstance(r["description"], str):
            raise _invalid("description")
        routes.append(Route(rid, r["method"], r["path_template"], tpl, move, r["tier"], refs,
                            sum(1 for k, _ in tpl if k == "lit")))
    for i, a in enumerate(routes):  # §5.4 step 3: static ambiguity detection
        for b in routes[i + 1:]:
            if a.method == b.method and a.tier == b.tier and \
                    a.literal_count == b.literal_count and _overlap(a, b):
                raise _invalid(f"ambiguous routes {a.id} / {b.id}")
    return RouteTable(version, policy, coalesce_ms, tuple(routes))


def load_routes(file_bytes: bytes, sig_file: bytes | None,
                verifier: ConfigVerifier | None) -> RouteTable:
    """§5.2: verify first (E_CONFIG_UNVERIFIED), then parse (E_ROUTES_INVALID / E_GRAMMAR)."""
    verify_config("ROUTESSIG", file_bytes, sig_file, verifier)
    return parse_routes(file_bytes)


# ---------------------------------------------------------------------------
# §8.1 step 2: mapping one request
# ---------------------------------------------------------------------------

def unmatched_mapped(method: str, path: str, params: Mapping[str, Any]) -> Mapped:
    """§5.5: move unmatched:route:unknown, tier T1, bound to the request path."""
    params = dict(params)
    return Mapped(UNMATCHED_MOVE, "T1", None, method, path, params,
                  action_digest(method, path, params))


def map_request(table: RouteTable | None, method: str, target: str,
                content_type: str | None, body: bytes) -> Mapped:
    """§5.3–§5.6. Path, query and JSON errors raise ShafError (-> DROP).

    `table is None` means no routes file is loaded (invalid file): every
    request is unmatched (§5.2). The JSON check of §5.6 runs for unmatched
    requests too.
    """
    if not isinstance(method, str) or method == "":
        raise ShafError("E_INTERNAL", "method")
    path, query = split_target(target)
    segments = parse_path(path)
    query_pairs = parse_query(query)
    hit = table.match(method, segments) if table is not None else None
    if hit is None:
        action_params_object((), {}, query_pairs, content_type, body)  # §5.6 JSON check
        return unmatched_mapped(method, path, {})
    route, path_params = hit
    obj = action_params_object(route.action_params, path_params, query_pairs, content_type, body)
    return Mapped(route.move, route.tier, route.id, method, route.path_template, obj,
                  action_digest(method, route.path_template, obj))
