"""TEST_ONLY helpers: approver registries and UNSAFE_TEST_HMAC approval tokens.

Not a test module (no `test_` prefix). Every key here is a fixed TEST_ONLY
value and must never be used outside tests.
"""

from __future__ import annotations

import base64
import json
import secrets

from core.canonical import TIERS, token_bytes
from core.oob import UNSAFE_TEST_HMAC, Approver, ApproverRegistry, test_hmac_sign

TEST_ONLY_APPROVER_KEY = b"TEST_ONLY approver key, never use in production"
TEST_ONLY_KID = "TEST_ONLY_sec_lead#2026-12"
TEST_ONLY_APPROVER = "TEST_ONLY_sec_lead"
NOW = 1_796_500_000  # TEST_ONLY wall-clock Unix seconds
ALL_ZONES = ("app", "data", "iam", "infra", "wallet", "ai", "net", "unmatched")


def approver(kid=TEST_ONLY_KID, name=TEST_ONLY_APPROVER, key=TEST_ONLY_APPROVER_KEY,
             tiers=TIERS, zones=ALL_ZONES, alg=UNSAFE_TEST_HMAC):
    return Approver(kid, name, alg, key, frozenset(tiers), frozenset(zones))


def registry(*approvers):
    return ApproverRegistry(approvers or (approver(),))


def sign_token(fields, key=TEST_ONLY_APPROVER_KEY):
    tok = dict(fields)
    tok.pop("sig", None)
    tok["sig"] = base64.b64encode(test_hmac_sign(key, token_bytes(tok))).decode("ascii")
    return tok


def make_token(ch, *, now=NOW, lifetime=60, kid=TEST_ONLY_KID, name=TEST_ONLY_APPROVER,
               key=TEST_ONLY_APPROVER_KEY, alg=UNSAFE_TEST_HMAC, nonce=None, **override):
    """A token for challenge `ch`, signed after `override` is applied."""
    fields = {"ver": 1, "alg": alg, "kid": kid, "cid": ch.cid, "sid": ch.sid.hex(),
              "state_digest": ch.state_digest.hex(), "move": ch.move,
              "action_digest": ch.action_digest.hex(),
              "nonce": nonce or secrets.token_hex(16),
              "iat": now, "exp": now + lifetime, "approver": name}
    fields.update(override)
    return sign_token(fields, key)


def wire(tok):
    return json.dumps(tok).encode("utf-8")


def approve(eng, cid, t, *, now=NOW, **kw):
    """Submit a valid TEST_ONLY token for `cid`. Returns the engine's Approval."""
    ch = eng.challenge(cid)
    if ch is None:
        from core.challenge import Challenge
        ch = Challenge(cid if isinstance(cid, str) and len(cid) == 32 else "0" * 32,
                       bytes(32), "ops", bytes(32), None, None, "app:x:y", "T1", "GET", "/",
                       {}, bytes(32), {}, 0, 0)
    return eng.submit_approval(wire(make_token(ch, now=now, **kw)), t, now)
