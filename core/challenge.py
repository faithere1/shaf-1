"""SHAF-1 v0.1 challenge record, nonce cache and approval-token validation
(spec §9.5, §11.1, §11.3, §11.4).

Two clocks meet here and are never mixed:
  - `t`: the engine's monotonic milliseconds (challenge `created` / `exp`);
  - `now`: wall-clock Unix seconds (token `iat` / `exp`, nonce retention).

Every §11.4 failure raises `ShafError` with the step's code; the caller turns
it into a rejected token. Nothing here can approve a challenge except a token
that passed all eight steps.

Standard library only (signature backends are reached through core.oob).
"""

from __future__ import annotations

import base64
import binascii
import heapq
import hmac
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from core.canonical import ShafError, check_move, token_bytes, utf8
from core.oob import ApproverRegistry, SignatureVerifier

__all__ = ["Challenge", "NonceCache", "TOKEN_MEMBERS", "parse_token", "check_token_format",
           "check_lifetime", "TokenValidator", "Approval", "zone_of"]

TOKEN_MEMBERS = frozenset({"ver", "alg", "kid", "cid", "sid", "state_digest", "move",
                           "action_digest", "nonce", "iat", "exp", "approver", "sig"})
_HEX_LEN = {"cid": 32, "sid": 64, "state_digest": 64, "action_digest": 64, "nonce": 32}
_HEX_LOWER = frozenset("0123456789abcdef")
_STR_FIELDS = ("alg", "kid", "move", "approver")
_INT_FIELDS = ("ver", "iat", "exp")
_MAX_INT = 2**63 - 1
_MAX_TOKEN_BYTES = 16384


def zone_of(move: str) -> str:
    return move.split(":", 1)[0]


# ---------------------------------------------------------------------------
# §11.1 challenge record
# ---------------------------------------------------------------------------

@dataclass
class Challenge:
    """§11.1. `principals` are the identities that may not approve (§11.4 step 8):
    the held actor and, for a delegated request, the represented user. An
    empty set means the gateway supplied no identity: then no token can pass
    step 8 (fail-closed)."""

    cid: str
    sid: bytes
    actor_class: str
    state_digest: bytes
    user_sid: bytes | None
    user_state_digest: bytes | None
    move: str
    tier: str
    method: str
    path_template: str
    action_params_object: dict
    action_digest: bytes
    display: dict
    created: int
    exp: int
    principals: frozenset = frozenset()
    approvals: list = field(default_factory=list)   # approver names, in order
    status: str = "open"                            # open | approved | consumed


# ---------------------------------------------------------------------------
# §11.4 step 6 nonce cache
# ---------------------------------------------------------------------------

class NonceCache:
    """Seen nonces, each kept until its `keep_until` (Unix seconds) has passed."""

    __slots__ = ("_until", "_heap")

    def __init__(self) -> None:
        self._until: dict[str, int] = {}
        self._heap: list[tuple[int, str]] = []

    def purge(self, now: int) -> None:
        h = self._heap
        while h and h[0][0] < now:
            until, n = heapq.heappop(h)
            if self._until.get(n) == until:
                del self._until[n]

    def check_and_add(self, nonce: str, keep_until: int, now: int) -> bool:
        """False if `nonce` was seen (replay). Otherwise remember it and return True."""
        self.purge(now)
        if nonce in self._until:
            return False
        self._until[nonce] = keep_until
        heapq.heappush(self._heap, (keep_until, nonce))
        return True

    def __len__(self) -> int:
        return len(self._until)


# ---------------------------------------------------------------------------
# §11.4 steps 1 and 3
# ---------------------------------------------------------------------------

def _no_dupes(pairs: list) -> dict:
    d: dict = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate member")
        d[k] = v
    return d


def _reject(_s: str) -> Any:
    raise ValueError("non-integer number")


def parse_token(raw: bytes) -> dict:
    """Token JSON as received at the approval endpoint. Numbers must be integers."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > _MAX_TOKEN_BYTES:
        raise ShafError("E_TOKEN_FORMAT", "token bytes")
    try:
        doc = json.loads(bytes(raw).decode("utf-8", "strict"), object_pairs_hook=_no_dupes,
                         parse_float=_reject, parse_constant=_reject)
    except (ValueError, RecursionError, UnicodeError):
        raise ShafError("E_TOKEN_FORMAT", "not a JSON token") from None
    return check_token_format(doc)


def check_token_format(tok: Any) -> dict:
    """§11.4 step 1. Returns the token with `sig` decoded to bytes under `sig_bytes`."""
    if not isinstance(tok, dict) or set(tok) != TOKEN_MEMBERS:
        raise ShafError("E_TOKEN_FORMAT", "members")
    for name in _INT_FIELDS:
        v = tok[name]
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= _MAX_INT:
            raise ShafError("E_TOKEN_FORMAT", name)
    if tok["ver"] != 1:
        raise ShafError("E_TOKEN_FORMAT", "ver")
    for name, n in _HEX_LEN.items():
        v = tok[name]
        if not isinstance(v, str) or len(v) != n or not set(v) <= _HEX_LOWER:
            raise ShafError("E_TOKEN_FORMAT", name)
    for name in _STR_FIELDS:
        if not isinstance(tok[name], str) or not tok[name]:
            raise ShafError("E_TOKEN_FORMAT", name)
    try:
        check_move(tok["move"])
        tb = token_bytes(tok)          # also checks Unicode and the 65535-octet limit
        sig_s = tok["sig"]
        if not isinstance(sig_s, str):
            raise ValueError("sig")
        sig = base64.b64decode(sig_s.encode("ascii"), validate=True)
        if not sig or base64.b64encode(sig).decode("ascii") != sig_s:  # canonical, padded
            raise ValueError("sig encoding")
    except (ShafError, ValueError, UnicodeError, binascii.Error):
        raise ShafError("E_TOKEN_FORMAT", "fields") from None
    out = dict(tok)
    out["sig_bytes"] = sig
    out["token_bytes"] = tb
    return out


def check_lifetime(iat: int, exp: int, max_lifetime_s: int) -> None:
    """§11.4 step 3: 0 < exp - iat <= MAX_TOKEN_LIFETIME."""
    if not 0 < exp - iat <= max_lifetime_s:
        raise ShafError("E_TOKEN_LIFETIME")


# ---------------------------------------------------------------------------
# §11.4 full validation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Approval:
    """Result of one token submission (for logs; never contains the token)."""

    accepted: bool
    error: str | None
    cid: str | None = None
    approver: str | None = None
    status: str | None = None      # challenge status after this token, if accepted


def _ct_eq_hex(hex_text: str, value: bytes) -> bool:
    return hmac.compare_digest(bytes.fromhex(hex_text), value)


class TokenValidator:
    """§11.4 steps 1-8 in order. `registry is None` (not loaded) -> no token passes."""

    def __init__(self, registry: ApproverRegistry | None, verifier: SignatureVerifier, *,
                 max_lifetime_s: int = 120, max_clock_skew_s: int = 30,
                 nonces: NonceCache | None = None) -> None:
        for name, v in (("max_lifetime_s", max_lifetime_s), ("max_clock_skew_s", max_clock_skew_s)):
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise ValueError(name)
        if registry is not None and not isinstance(registry, ApproverRegistry):
            raise ValueError("registry")
        if not isinstance(verifier, SignatureVerifier):
            raise ValueError("verifier")
        self.registry = registry
        self.verifier = verifier
        self.max_lifetime_s = max_lifetime_s
        self.max_clock_skew_s = max_clock_skew_s
        self.nonces = nonces if nonces is not None else NonceCache()

    def validate(self, token: bytes | Mapping[str, Any], now: int,
                 challenge_for: Callable[[str], Challenge | None], t: int,
                 approvals_required: Mapping[str, int]) -> Approval:
        """Run §11.4 and, on success, record the approval in the challenge.

        Raises ShafError(E_TOKEN_*) on the first failing step.
        """
        if isinstance(now, bool) or not isinstance(now, int) or now < 0:
            raise ShafError("E_INTERNAL", "now")
        # 1. format
        tok = parse_token(token) if isinstance(token, (bytes, bytearray)) \
            else check_token_format(dict(token))
        # 2. kid, pinned alg, approver
        entry = self.registry.get(tok["kid"]) if self.registry is not None else None
        if entry is None or tok["alg"] != entry.alg or tok["approver"] != entry.approver:
            raise ShafError("E_TOKEN_KEY")
        # 3. lifetime
        check_lifetime(tok["iat"], tok["exp"], self.max_lifetime_s)
        # 4. expiry and clock skew
        if not (now < tok["exp"] and tok["iat"] <= now + self.max_clock_skew_s):
            raise ShafError("E_TOKEN_EXPIRED")
        # 5. signature over token_bytes, with the registry's (pinned) alg and key
        if not self.verifier.verify(entry.alg, entry.public_key, tok["token_bytes"],
                                    tok["sig_bytes"]):
            raise ShafError("E_TOKEN_SIG")
        # 6. replay
        if not self.nonces.check_and_add(tok["nonce"], tok["exp"] + self.max_clock_skew_s, now):
            raise ShafError("E_TOKEN_REPLAY")
        # 7. binding to an open, unexpired challenge
        ch = challenge_for(tok["cid"])
        if ch is None or ch.status != "open" or not t < ch.exp:
            raise ShafError("E_TOKEN_BINDING")
        same = [hmac.compare_digest(utf8(tok["cid"]), utf8(ch.cid)),
                _ct_eq_hex(tok["sid"], ch.sid),
                _ct_eq_hex(tok["state_digest"], ch.state_digest),
                hmac.compare_digest(utf8(tok["move"]), utf8(ch.move)),
                _ct_eq_hex(tok["action_digest"], ch.action_digest)]
        if ch.user_sid is not None:   # §8.6: delegated challenge holds both digests
            same.append(isinstance(ch.user_state_digest, bytes)
                        and len(ch.user_state_digest) == 32)
        if not all(same):
            raise ShafError("E_TOKEN_BINDING")
        # 8. authorisation, self-approval ban, distinct approvers
        if ch.tier not in entry.allowed_tiers or zone_of(ch.move) not in entry.allowed_zones:
            raise ShafError("E_TOKEN_AUTHZ", "tier/zone")
        if not ch.principals or entry.approver in ch.principals:
            raise ShafError("E_TOKEN_AUTHZ", "self-approval or unknown actor")
        if entry.approver in ch.approvals:
            raise ShafError("E_TOKEN_AUTHZ", "approver already counted")
        need = approvals_required.get(ch.tier, 1)
        ch.approvals.append(entry.approver)
        if len(ch.approvals) >= need:
            ch.status = "approved"
        return Approval(True, None, ch.cid, entry.approver, ch.status)
