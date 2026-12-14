"""SHAF-1 out-of-band approver console.

The console fetches a challenge from the sentry's approval endpoint (the
approver channel), shows `display`, and, only if the approver says yes, signs
an approval token and sends it **directly to the sentry** (never through the
client).

WYSIWYS (§11.1, §14 "Display integrity"): before offering to sign, the console
recomputes `action_digest` from the displayed `method`, `path_template` and
`action_params_object` and checks that `display.move` / `display.tier` equal
the bound values. On any mismatch it refuses to sign.

Signing: ML-DSA-65 by default (the profile pinned for the approver's key);
Ed25519 only if the key file says so. Keys come from adapters/signing.py
generators, never fixed values. Rejecting means not signing: SHAF-1 v0.1 has
no deny token, the challenge simply expires (§11.4).

Usage:
  python -m adapters.cli_approver --demo DIR                # interactive review
  python -m adapters.cli_approver --demo DIR list
  python -m adapters.cli_approver --demo DIR approve <cid> [--yes]
  python -m adapters.cli_approver --demo DIR deny <cid>
  (instead of --demo: --endpoint URL --channel-key FILE --key FILE)
"""

from __future__ import annotations

import argparse
import hmac
import http.client
import json
import os
import secrets
import sys
import time
import urllib.parse
from typing import Any, Callable

from adapters.signing import KeyPair, b64, read_private, sign
from core.canonical import ShafError, action_digest, parse_ijson, token_bytes

__all__ = ["ApproverClient", "WysiwysError", "check_wysiwys", "build_token", "render",
           "TOKEN_LIFETIME_S"]

TOKEN_LIFETIME_S = 60   # <= MAX_TOKEN_LIFETIME (120 s, spec §17)


class WysiwysError(Exception):
    """The displayed action does not match what the token would bind."""


def _num(v: Any) -> Any:
    """Convert parse_ijson floats back to ints where exact, for display only."""
    if isinstance(v, float) and v.is_integer() and abs(v) < 2**53:
        return int(v)
    if isinstance(v, list):
        return [_num(x) for x in v]
    if isinstance(v, dict):
        return {k: _num(x) for k, x in v.items()}
    return v


def check_wysiwys(ch: dict[str, Any]) -> None:
    """Raise WysiwysError unless `display` determines the bound move and digest."""
    disp = ch.get("display")
    if not isinstance(disp, dict):
        raise WysiwysError("no display")
    for k in ("move", "tier"):
        if disp.get(k) != ch.get(k):
            raise WysiwysError(f"display.{k} differs from the bound {k}")
    method, tpl, params = disp.get("method"), disp.get("path_template"), \
        disp.get("action_params_object")
    if not isinstance(method, str) or not isinstance(tpl, str) or not isinstance(params, dict):
        raise WysiwysError("display incomplete")
    try:
        bound = bytes.fromhex(ch["action_digest"])
        mine = action_digest(method, tpl, params)
    except (ShafError, ValueError, KeyError, TypeError) as e:
        raise WysiwysError(f"cannot recompute action_digest: {e}") from None
    if not hmac.compare_digest(mine, bound):
        raise WysiwysError("action_digest recomputed from display does not match")


def build_token(ch: dict[str, Any], kp: KeyPair, approver: str, *, now: int | None = None,
                lifetime: int = TOKEN_LIFETIME_S) -> dict[str, Any]:
    """§11.3 token over the challenge's bound values, signed over token_bytes (§9.5)."""
    now = int(time.time()) if now is None else now
    tok: dict[str, Any] = {
        "ver": 1, "alg": kp.alg, "kid": kp.kid, "cid": ch["cid"], "sid": ch["sid"],
        "state_digest": ch["state_digest"], "move": ch["move"],
        "action_digest": ch["action_digest"], "nonce": secrets.token_hex(16),
        "iat": now, "exp": now + lifetime, "approver": approver}
    tok["sig"] = b64(sign(kp, token_bytes(tok)))
    return tok


def render(ch: dict[str, Any]) -> str:
    d = ch["display"]
    lines = [f"challenge {ch['cid']}  (expires in {_num(ch.get('expires_in_s', '?'))} s,"
             f" status {ch.get('status')}, approvals {ch.get('approvals', [])})",
             f"  actor_class : {d.get('actor_class')}",
             f"  move        : {d.get('move')}   tier {d.get('tier')}",
             f"  request     : {d.get('method')} {d.get('path_template')}",
             f"  last W critical moves (C): {d.get('C') or '[]'}",
             "  action_params:"]
    params = _num(d.get("action_params_object") or {})
    for k in sorted(params):
        lines.append(f"    {k} = {json.dumps(params[k], ensure_ascii=False)}")
    lines.append(f"  action_digest {ch['action_digest'][:16]}…  (recomputed from display: OK)")
    return "\n".join(lines)


class ApproverClient:
    """HTTP client for the approver channel (`GET /challenges[/cid]`, `POST /approvals`)."""

    def __init__(self, endpoint: str, channel_key: str, timeout: float = 10.0) -> None:
        u = urllib.parse.urlsplit(endpoint)
        if u.scheme != "http" or not u.hostname:
            raise ValueError("endpoint must be http://host:port (demo; use TLS in deployment)")
        self.host, self.port = u.hostname, u.port or 80
        self._auth = {"Authorization": f"Bearer {channel_key}"}
        self.timeout = timeout

    def _call(self, method: str, path: str, body: bytes | None = None) -> tuple[int, Any]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            hdr = dict(self._auth)
            if body is not None:
                hdr["Content-Type"] = "application/json"
            conn.request(method, path, body=body, headers=hdr)
            r = conn.getresponse()
            data = r.read()
        finally:
            conn.close()
        try:
            return r.status, parse_ijson(data) if data else None
        except ShafError:
            return r.status, None

    def list(self) -> list[dict[str, Any]]:
        st, doc = self._call("GET", "/challenges")
        if st != 200 or not isinstance(doc, dict):
            raise RuntimeError(f"listing failed: HTTP {st}")
        return list(doc["challenges"])

    def fetch(self, cid: str) -> dict[str, Any] | None:
        st, doc = self._call("GET", f"/challenges/{cid}")
        if st == 404:
            return None
        if st != 200 or not isinstance(doc, dict):
            raise RuntimeError(f"fetch failed: HTTP {st}")
        return doc

    def submit(self, token: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(token, separators=(",", ":")).encode("ascii")
        _, doc = self._call("POST", "/approvals", body)
        return doc if isinstance(doc, dict) else {"accepted": False, "error": "no response"}


def approve(client: ApproverClient, kp: KeyPair, approver: str, cid: str,
            confirm: Callable[[str], bool]) -> dict[str, Any]:
    """Fetch, verify WYSIWYS, show, ask, sign, submit. Returns the sentry's answer
    or {"accepted": False, "error": ...} without sending anything."""
    ch = client.fetch(cid)
    if ch is None:
        return {"accepted": False, "error": "challenge not found or expired"}
    try:
        check_wysiwys(ch)
    except WysiwysError as e:
        return {"accepted": False, "error": f"WYSIWYS check failed, not signed: {e}"}
    if not confirm(render(ch)):
        return {"accepted": False, "error": "rejected by approver, not signed"}
    return client.submit(build_token(ch, kp, approver))


def _from_args(args: argparse.Namespace) -> tuple[ApproverClient, KeyPair, str]:
    if args.demo:
        with open(os.path.join(args.demo, "gateway.json"), "rb") as f:
            cfg = json.loads(f.read())
        endpoint = args.endpoint or "http://{}".format(cfg.get("approval_listen",
                                                                "127.0.0.1:8081"))
        chan = args.channel_key or os.path.join(args.demo, "approver_channel.key")
        key = args.key or os.path.join(args.demo, "approver_sec_lead_01.key")
    else:
        endpoint, chan, key = args.endpoint, args.channel_key, args.key
        if not (endpoint and chan and key):
            raise SystemExit("need --demo DIR or --endpoint, --channel-key and --key")
    with open(chan, encoding="ascii") as f:
        channel_key = f.read().strip()
    kp, doc = read_private(key)
    return ApproverClient(endpoint, channel_key), kp, doc["approver"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SHAF-1 OOB approver console (WYSIWYS)")
    ap.add_argument("--demo", help="demo directory created by `python -m adapters.demo up`")
    ap.add_argument("--endpoint")
    ap.add_argument("--channel-key", help="file with the approver channel key")
    ap.add_argument("--key", help="approver private key file (0600)")
    ap.add_argument("cmd", nargs="?", default="review", choices=("review", "list", "approve",
                                                                  "deny"))
    ap.add_argument("cid", nargs="?")
    ap.add_argument("--yes", action="store_true", help="approve without the y/N prompt")
    args = ap.parse_args(argv)
    client, kp, approver = _from_args(args)
    print(f"approver {approver}, key {kp.kid} ({kp.alg})")

    def ask(text: str) -> bool:
        print(text)
        if args.yes:
            return True
        return input("  sign and send approval? [y/N] ").strip().lower() in ("y", "yes")

    if args.cmd == "list":
        for c in client.list():
            print(f"{c['cid']}  {c['tier']}  {c['move']}  {c['actor_class']}"
                  f"  ({_num(c['expires_in_s'])} s left)")
        return 0
    if args.cmd in ("approve", "deny"):
        if not args.cid:
            raise SystemExit("cid required")
        if args.cmd == "deny":
            ch = client.fetch(args.cid)
            print(render(ch) if ch else "challenge not found or expired")
            print("rejected: no token signed; the challenge expires unapproved (§11.4)")
            return 0
        res = approve(client, kp, approver, args.cid, ask)
        print(json.dumps(res))
        return 0 if res.get("accepted") else 1
    pending = client.list()
    if not pending:
        print("no open challenges")
        return 0
    for c in pending:
        res = approve(client, kp, approver, c["cid"], ask)
        print("  ->", json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
