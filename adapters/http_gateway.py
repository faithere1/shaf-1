"""SHAF-1 HTTP sentry: a drop-in gateway adapter.

Stdlib only (http.server, http.client); the signature profiles come from the
optional `oqs` / `cryptography` libraries through core.oob.

Two listeners, on separate ports:

* Client listener. Two ways to put the sentry in front of a service:
  - proxy mode (`upstream` set): the sentry is the gateway. It sees the whole
    request (method, raw target, Content-Type, body), decides, and forwards only
    on PASS. PASS -> upstream response + `X-SHAF-Decision: PASS`; HOLD -> 428 +
    `X-SHAF-Decision: HOLD` + `X-SHAF-Challenge`; DROP -> 403 +
    `X-SHAF-Decision: DROP` (§3.3, §11.2).
  - check mode (`GET|POST /shaf/check`, nginx `auth_request` convention): the
    front proxy sends the original method and target in `X-Original-Method` /
    `X-Original-URI`. PASS -> 200, HOLD -> 401, DROP -> 403, each with the same
    `X-SHAF-*` headers; the front proxy turns 401 into 428 (nginx.example.conf).
    nginx auth_request cannot forward the request body. If the original request
    carries a body the sentry did not receive, the answer is DROP (fail-closed;
    otherwise body parameters would be approved as `null`, §5.6).
* Approval listener (approver channel, §11.3): `GET /challenges`,
  `GET /challenges/<cid>`, `POST /approvals`. Every call needs the approver
  channel key (bearer). In the demo both listeners run on loopback; the
  separate port only *simulates* an independent channel.

Authentication (§4.3): `actor_class`, principal and the IdP session come from an
identity table keyed by SHA3-256 of a bearer credential (`identities.json`).
Nothing in the request headers or body can set them. A real deployment replaces
`BearerIdentities` with its IdP token validation; the rest stays the same.

Privacy (§15): logs carry `sid` (hex), `actor_class`, moves,
tiers, decisions, error codes and route ids, the engine time `t` (ms) and a
pseudonymous `user` (SHA3-256 of a tag and the principal; pseudonymous, not
anonymous: a known principal can be hashed and compared). A delegated request
also carries `obo_sid`, `obo_actor_class`, `obo_user` (tools/book_build.py
input). Never the bearer credential, the IdP session id, the raw target
or the body.

Proxy mode keeps idle upstream connections in a small pool. A request
is retried once on a fresh connection only if a reused connection failed and
the method is idempotent (RFC 9110 §9.2.2); otherwise the answer is 502.

Degraded mode (§3.4) is gateway configuration: see nginx.example.conf.
"""

from __future__ import annotations

import argparse
import base64
import hmac
import http.client
import json
import logging
import os
import re
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping

from core.canonical import ShafError, check_actor_class, sha3, sid as compute_sid
from core.engine import Decision, Delegation, Engine, Request
from core.routes import map_request
from core.oob import Keyring, SignatureVerifier, StartupError
from core.state import MonotonicClock

__all__ = ["Identity", "BearerIdentities", "GatewayConfig", "Sentry", "Gateway",
           "load_gateway", "MAX_BODY", "MAX_APPROVAL_BODY", "E_GATEWAY_BODY",
           "E_GATEWAY_AUTH", "UpstreamPool", "log_user"]

log = logging.getLogger("shaf.gateway")

MAX_BODY = 1 << 20            # client request body limit (bytes)
MAX_APPROVAL_BODY = 16 << 10  # approval token limit (core.challenge.parse_token: 16 KiB)
CHECK_PATH = "/shaf/check"
CID_RE = re.compile(r"[0-9a-f]{32}")

# Gateway-level log codes (not engine codes, spec §13.2 has none for these):
E_GATEWAY_AUTH = "E_ACTOR"               # no trusted identity -> DROP (§4.3)
E_GATEWAY_BODY = "E_GATEWAY_BODY"        # body unseen / too large / unreadable -> DROP
E_GATEWAY_INTERNAL = "E_INTERNAL"        # adapter exception -> DROP (§13.1)

USER_TAG = b"SHAF-1 log user\x00"
UPSTREAM_POOL_MAX = 32           # idle upstream connections kept (proxy mode)
_IDEMPOTENT = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE", "TRACE"})


def log_user(principal: str | None) -> str | None:
    """Pseudonymous user label for logs: SHA3-256(tag || principal), hex."""
    return sha3(USER_TAG + principal.encode("utf-8")).hex() if principal else None


_HOP_BY_HOP = frozenset({"connection", "keep-alive", "proxy-authenticate",
                         "proxy-authorization", "te", "trailer", "transfer-encoding",
                         "upgrade", "host", "content-length"})


# ---------------------------------------------------------------------------
# Identities (§4.3, §4.4, §4.5)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Identity:
    name: str                       # label for logs (not a secret)
    sid: bytes                      # §4.4, computed at load; the session id is not kept
    actor_class: str
    principal: str | None
    delegation: Delegation | None


class BearerIdentities:
    """`Authorization: Bearer <credential>` -> Identity, keyed by SHA3-256(credential).

    File format (`identities.json`):
    {"version": 1, "identities": [{"name", "credential_sha3", "issuer", "session_id",
      "actor_class", "principal", "on_behalf_of": null | {"issuer", "session_id"|null,
      "actor_class", "principal", "depth"}}]}
    """

    def __init__(self, doc: Mapping[str, Any]) -> None:
        if not isinstance(doc, dict) or doc.get("version") != 1:
            raise StartupError("identities: version")
        table: dict[bytes, Identity] = {}
        for e in doc.get("identities", []):
            h = bytes.fromhex(e["credential_sha3"])
            if len(h) != 32 or h in table:
                raise StartupError("identities: credential_sha3")
            check_actor_class(e["actor_class"])
            obo = e.get("on_behalf_of")
            deleg = None
            if obo is not None:
                user_sid = (compute_sid(obo["issuer"], obo["session_id"])
                            if obo.get("session_id") is not None else None)
                deleg = Delegation(user_sid, obo.get("actor_class"), int(obo.get("depth", 1)),
                                   obo.get("principal"))
            table[h] = Identity(e["name"], compute_sid(e["issuer"], e["session_id"]),
                                e["actor_class"], e.get("principal"), deleg)
        self._table = table

    @classmethod
    def load(cls, path: str) -> "BearerIdentities":
        with open(path, "rb") as f:
            return cls(json.loads(f.read()))

    def authenticate(self, headers: Mapping[str, str]) -> Identity | None:
        auth = headers.get("Authorization") or ""
        scheme, _, cred = auth.partition(" ")
        if scheme.lower() != "bearer" or not cred.strip():
            return None
        # Lookup by hash: the timing of the dict lookup reveals nothing about the credential.
        return self._table.get(sha3(cred.strip().encode("utf-8")))


# ---------------------------------------------------------------------------
# Sentry: engine + clock + lock + privacy-safe log
# ---------------------------------------------------------------------------

class Sentry:
    """Serialises engine calls (the engine is not thread-safe) and logs decisions."""

    def __init__(self, engine: Engine, clock: Callable[[], int] | None = None,
                 wall: Callable[[], float] = time.time) -> None:
        self.engine = engine
        self._clock = clock or MonotonicClock().now_ms
        self._wall = wall
        self._lock = threading.Lock()
        self._issued: dict[str, None] = {}   # cids issued, for the approver listing

    def now(self) -> int:
        return self._clock()

    def decide(self, ident: Identity, method: str, target: str, content_type: str | None,
               body: bytes, cid: str | None) -> Decision:
        req = Request(ident.sid, ident.actor_class, method, target, content_type, body,
                      ident.delegation, ident.principal)
        with self._lock:
            t = self._clock()
            d = self.engine.release(req, cid, t) if cid is not None else self.engine.decide(req, t)
            if d.cid and d.decision == "HOLD":
                self._issued[d.cid] = None
        mapped = None
        if d.move is None:   # early return (e.g. terminated session): map for the log only
            mapped = self._map_for_log(method, target, content_type, body)
        self.log_decision(ident, d, release=cid is not None, t=t, mapped=mapped)
        return d

    def _map_for_log(self, method: str, target: str, content_type: str | None,
                     body: bytes) -> tuple[str, str, str] | None:
        routes = self.engine.routes
        if routes is None:
            return None
        try:
            m = map_request(routes, method, target, content_type, body)
        except Exception:     # unmappable request: the log keeps move/tier null
            return None
        return m.move, m.tier, m.route_id

    def log_decision(self, ident: Identity | None, d: Decision | None, *, release: bool = False,
                     error: str | None = None, t: int | None = None,
                     mapped: tuple[str, str, str] | None = None) -> None:
        if t is None:
            t = self._clock()
        move, tier, route_id = ((d.move, d.tier, d.route_id) if d and d.move is not None
                                else mapped or (None, None, d.route_id if d else None))
        rec = {"ev": "release" if release else "decision", "t": t,
               "sid": ident.sid.hex() if ident else None,
               "actor_class": ident.actor_class if ident else None,
               "user": log_user(ident.principal) if ident else None,
               "decision": d.decision if d else "DROP", "gateway": d.gateway if d else "DROP",
               "error": error or (d.error if d else None),
               "move": move, "tier": tier, "route_id": route_id,
               "book_entry_id": d.book_entry_id if d else None,
               "cid": d.cid if d else None, "alarm": d.alarm if d else False,
               "terminate_session": d.terminate_session if d else False}
        deleg = ident.delegation if ident else None
        if deleg is not None:
            rec["obo_sid"] = deleg.user_sid.hex() if deleg.user_sid else None
            rec["obo_actor_class"] = deleg.user_actor_class
            rec["obo_user"] = log_user(deleg.user_principal)
        log.info(json.dumps(rec, sort_keys=True))

    # -- approver channel -------------------------------------------------------
    def open_challenges(self) -> list[dict[str, Any]]:
        with self._lock:
            t = self._clock()
            out = []
            for cid in list(self._issued):
                ch = self.engine.challenge(cid)
                if ch is None or ch.exp <= t or ch.status == "consumed":
                    del self._issued[cid]
                    continue
                if ch.status == "open":
                    out.append({"cid": cid, "move": ch.move, "tier": ch.tier,
                                "actor_class": ch.actor_class,
                                "expires_in_s": (ch.exp - t) // 1000})
            return out

    def challenge_view(self, cid: str) -> dict[str, Any] | None:
        """What the approver needs to review and sign (§11.1, §11.3)."""
        with self._lock:
            t = self._clock()
            ch = self.engine.challenge(cid)
            if ch is None or ch.exp <= t:
                return None
            return {"cid": ch.cid, "sid": ch.sid.hex(), "state_digest": ch.state_digest.hex(),
                    "move": ch.move, "tier": ch.tier, "action_digest": ch.action_digest.hex(),
                    "display": ch.display, "status": ch.status,
                    "approvals": list(ch.approvals), "expires_in_s": (ch.exp - t) // 1000}

    def submit_approval(self, token: bytes) -> dict[str, Any]:
        with self._lock:
            a = self.engine.submit_approval(token, self._clock(), int(self._wall()))
        log.info(json.dumps({"ev": "approval", "accepted": a.accepted, "error": a.error,
                             "cid": a.cid, "approver": a.approver, "status": a.status},
                            sort_keys=True))
        return {"accepted": a.accepted, "error": a.error, "cid": a.cid, "status": a.status}


# ---------------------------------------------------------------------------
# HTTP handlers
# ---------------------------------------------------------------------------

def _send(h: BaseHTTPRequestHandler, status: int, headers: Mapping[str, str] = {},
          body: bytes = b"", content_type: str = "text/plain; charset=utf-8") -> None:
    h.send_response(status)
    for k, v in headers.items():
        h.send_header(k, v)
    h.send_header("Content-Type", content_type)
    h.send_header("Content-Length", str(len(body)))
    h.send_header("Cache-Control", "no-store")
    h.end_headers()
    if h.command != "HEAD":
        h.wfile.write(body)


def _read_body(h: BaseHTTPRequestHandler, limit: int) -> bytes | None:
    """Exact body, or None if it cannot be read safely (chunked, too large, bad length)."""
    if h.headers.get("Transfer-Encoding"):
        return None   # http.server does not de-chunk; never guess the body
    raw = h.headers.get("Content-Length")
    if raw is None:
        return b""
    if not raw.isdigit():
        return None
    n = int(raw)
    if n > limit:
        return None
    data = h.rfile.read(n)
    return data if len(data) == n else None


class _QuietHandler(BaseHTTPRequestHandler):
    server_version = "SHAF-1"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # no raw targets in logs (§15)
        pass


class ClientHandler(_QuietHandler):
    gw: "Gateway"

    def _handle(self) -> None:
        gw = self.gw
        try:
            ident = gw.identities.authenticate(self.headers)
            check = urllib.parse.urlsplit(self.path).path == CHECK_PATH
            if check:
                method = self.headers.get("X-Original-Method") or ""
                target = self.headers.get("X-Original-URI") or ""
                body = _read_body(self, MAX_BODY)
                if body is not None and not self._check_body_complete(body):
                    body = None
            else:
                method, target = self.command, self.path
                body = _read_body(self, MAX_BODY)
            if ident is None:
                return self._deny(None, E_GATEWAY_AUTH, check)
            if body is None or not method or not target:
                return self._deny(ident, E_GATEWAY_BODY, check)
            cid = self.headers.get("X-SHAF-Challenge")
            if cid is not None and not CID_RE.fullmatch(cid):
                cid = "invalid"   # the engine rejects it: DROP (E_RELEASE)
            d = gw.sentry.decide(ident, method, target, self.headers.get("Content-Type"),
                                 body, cid)
            self._respond(d, check, method, target, body)
        except Exception:
            log.exception("gateway error")
            try:
                self._deny(None, E_GATEWAY_INTERNAL, False)
            except Exception:
                pass

    def _check_body_complete(self, received: bytes) -> bool:
        """Check mode: did the front proxy forward the whole original body?

        The front proxy MUST send `X-Original-Content-Length` (decimal; "0" for no
        body). A missing or non-decimal value (e.g. a chunked original) -> DROP.
        """
        if self.headers.get("X-Original-Transfer-Encoding"):
            return False
        cl = self.headers.get("X-Original-Content-Length")
        return cl is not None and cl.isdigit() and int(cl) == len(received)

    def _deny(self, ident: Identity | None, code: str, check: bool) -> None:
        self.gw.sentry.log_decision(ident, None, error=code)
        self.close_connection = True
        _send(self, 403, {"X-SHAF-Decision": "DROP"}, b"SHAF-1: DROP\n")

    def _respond(self, d: Decision, check: bool, method: str, target: str, body: bytes) -> None:
        g = d.gateway
        if g == "PASS":
            if check:
                return _send(self, 200, {"X-SHAF-Decision": "PASS"})
            return self._forward(method, target, body)
        if g == "HOLD":
            hdr = {"X-SHAF-Decision": "HOLD"}
            if d.cid:
                hdr["X-SHAF-Challenge"] = d.cid
            return _send(self, 401 if check else 428, hdr, b"SHAF-1: HOLD\n")
        self.close_connection = True
        _send(self, 403, {"X-SHAF-Decision": "DROP"}, b"SHAF-1: DROP\n")

    def _forward(self, method: str, target: str, body: bytes) -> None:
        up = self.gw.upstream
        if up is None:   # no upstream configured: nothing to forward to
            return _send(self, 502, {"X-SHAF-Decision": "PASS"}, b"no upstream\n")
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in _HOP_BY_HOP and not k.lower().startswith("x-shaf-")}
        headers["Host"] = up.netloc
        headers["Content-Length"] = str(len(body))
        pool = self.gw.upstream_pool
        conn, reused = pool.get()
        while True:
            try:
                conn.request(method, target, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
            except (OSError, http.client.HTTPException):
                conn.close()
                if reused and method in _IDEMPOTENT:   # stale pooled connection: retry once
                    conn, reused = pool.new(), False
                    continue
                return _send(self, 502, {"X-SHAF-Decision": "PASS"}, b"upstream unreachable\n")
            break
        if resp.will_close:
            conn.close()
        else:
            pool.put(conn)
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() not in _HOP_BY_HOP and not k.lower().startswith("x-shaf-"):
                self.send_header(k, v)
        self.send_header("X-SHAF-Decision", "PASS")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle


class ApprovalHandler(_QuietHandler):
    gw: "Gateway"

    def _authorised(self) -> bool:
        auth = self.headers.get("Authorization") or ""
        scheme, _, cred = auth.partition(" ")
        ok = scheme.lower() == "bearer" and hmac.compare_digest(
            sha3(cred.strip().encode("utf-8")), self.gw.channel_key_sha3)
        if not ok:
            _send(self, 401, {"WWW-Authenticate": 'Bearer realm="shaf-approver"'}, b"")
        return ok

    def _json(self, status: int, obj: Any) -> None:
        _send(self, status, {}, json.dumps(obj, allow_nan=False, sort_keys=True).encode(),
              "application/json")

    def do_GET(self) -> None:
        try:
            if not self._authorised():
                return
            path = urllib.parse.urlsplit(self.path).path
            if path == "/challenges":
                return self._json(200, {"challenges": self.gw.sentry.open_challenges()})
            if path.startswith("/challenges/") and CID_RE.fullmatch(path[12:]):
                view = self.gw.sentry.challenge_view(path[12:])
                return self._json(200, view) if view else self._json(404, {"error": "not found"})
            self._json(404, {"error": "not found"})
        except Exception:
            log.exception("approval channel error")
            self._json(500, {"error": "internal"})

    def do_POST(self) -> None:
        try:
            if not self._authorised():
                return
            if urllib.parse.urlsplit(self.path).path != "/approvals":
                return self._json(404, {"error": "not found"})
            body = _read_body(self, MAX_APPROVAL_BODY)
            if body is None:
                return self._json(400, {"accepted": False, "error": "E_TOKEN_FORMAT"})
            res = self.gw.sentry.submit_approval(body)
            self._json(200 if res["accepted"] else 400, res)
        except Exception:
            log.exception("approval channel error")
            self._json(500, {"error": "internal"})


# ---------------------------------------------------------------------------
# Configuration and wiring
# ---------------------------------------------------------------------------

@dataclass
class GatewayConfig:
    engine: Engine
    identities: BearerIdentities
    channel_key_sha3: bytes
    listen: tuple[str, int]
    approval_listen: tuple[str, int]
    upstream: str | None


def _hostport(s: str) -> tuple[str, int]:
    host, _, port = s.rpartition(":")
    return host or "127.0.0.1", int(port)


def load_gateway(path: str, *, mode: str | None = None) -> GatewayConfig:
    """Read gateway.json (the sentry's own, local configuration: trust anchors,
    file locations, listeners). The signed files are verified by Engine.from_config."""
    base = os.path.dirname(os.path.abspath(path))
    with open(path, "rb") as f:
        cfg = json.loads(f.read())

    def rd(key: str) -> bytes | None:
        p = cfg.get(key)
        if p is None:
            return None
        with open(os.path.join(base, p), "rb") as f:
            return f.read()

    mode = mode or cfg.get("mode", "ENFORCE")
    verifier = SignatureVerifier()
    keyring = Keyring({k["kid"]: (k["alg"], base64.b64decode(k["public_key"], validate=True))
                       for k in cfg["config_keys"]}, verifier)
    engine = Engine.from_config(rd("routes"), rd("routes_sig"), rd("book"), rd("book_sig"),
                                keyring, approvers_bytes=rd("approvers"),
                                approvers_sig=rd("approvers_sig"), mode=mode, verifier=verifier)
    if engine.config_errors:
        log.warning(json.dumps({"ev": "config_errors", "errors": engine.config_errors}))
    idents = BearerIdentities.load(os.path.join(base, cfg["identities"]))
    return GatewayConfig(engine, idents, bytes.fromhex(cfg["approver_channel_key_sha3"]),
                         _hostport(cfg.get("listen", "127.0.0.1:8080")),
                         _hostport(cfg.get("approval_listen", "127.0.0.1:8081")),
                         cfg.get("upstream"))


class UpstreamPool:
    """Idle keep-alive connections to the upstream (proxy mode)."""

    def __init__(self, host: str, port: int, max_idle: int = UPSTREAM_POOL_MAX,
                 timeout: float = 30) -> None:
        self.host, self.port, self.max_idle, self.timeout = host, port, max_idle, timeout
        self._idle: list[http.client.HTTPConnection] = []
        self._lock = threading.Lock()
        self.created = 0

    def new(self) -> http.client.HTTPConnection:
        with self._lock:
            self.created += 1
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def get(self) -> tuple[http.client.HTTPConnection, bool]:
        """(connection, reused)."""
        with self._lock:
            if self._idle:
                return self._idle.pop(), True
        return self.new(), False

    def put(self, conn: http.client.HTTPConnection) -> None:
        with self._lock:
            if len(self._idle) < self.max_idle:
                self._idle.append(conn)
                return
        conn.close()

    def close(self) -> None:
        with self._lock:
            idle, self._idle = self._idle, []
        for c in idle:
            c.close()


class Gateway:
    """Both listeners, each on its own thread. `port 0` picks a free port (tests)."""

    def __init__(self, cfg: GatewayConfig, *, clock: Callable[[], int] | None = None,
                 wall: Callable[[], float] = time.time) -> None:
        self.sentry = Sentry(cfg.engine, clock, wall)
        self.identities = cfg.identities
        self.channel_key_sha3 = cfg.channel_key_sha3
        self.upstream = urllib.parse.urlsplit(cfg.upstream) if cfg.upstream else None
        self.upstream_pool = (UpstreamPool(self.upstream.hostname or "", self.upstream.port or 80)
                              if self.upstream else None)
        client_h = type("BoundClientHandler", (ClientHandler,), {"gw": self})
        appr_h = type("BoundApprovalHandler", (ApprovalHandler,), {"gw": self})
        self.client_server = ThreadingHTTPServer(cfg.listen, client_h)
        self.approval_server = ThreadingHTTPServer(cfg.approval_listen, appr_h)
        self.client_server.daemon_threads = self.approval_server.daemon_threads = True
        self._threads: list[threading.Thread] = []

    @property
    def client_address(self) -> tuple[str, int]:
        return self.client_server.server_address[:2]  # type: ignore[return-value]

    @property
    def approval_address(self) -> tuple[str, int]:
        return self.approval_server.server_address[:2]  # type: ignore[return-value]

    def start(self) -> "Gateway":
        for srv in (self.client_server, self.approval_server):
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05},
                                  daemon=True)
            th.start()
            self._threads.append(th)
        return self

    def stop(self) -> None:
        for srv in (self.client_server, self.approval_server):
            srv.shutdown()
            srv.server_close()
        if self.upstream_pool is not None:
            self.upstream_pool.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SHAF-1 HTTP sentry (proxy + auth_request check)")
    ap.add_argument("--config", required=True, help="gateway.json")
    ap.add_argument("--mode", choices=("SHADOW", "ENFORCE"), help="override gateway.json")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    try:
        gw = Gateway(load_gateway(args.config, mode=args.mode)).start()
    except (StartupError, ShafError, OSError, KeyError, ValueError) as e:
        print(f"sentry refused to start: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    ch, ah = gw.client_address, gw.approval_address
    print(f"SHAF-1 sentry: mode {gw.sentry.engine.mode}, "
          f"signature profiles {gw.sentry.engine.verifier.available()}", file=sys.stderr)
    up = gw.upstream.geturl() if gw.upstream else "none"
    print(f"  client listener   http://{ch[0]}:{ch[1]}  (proxy -> {up}; check {CHECK_PATH})",
          file=sys.stderr)
    print(f"  approver channel  http://{ah[0]}:{ah[1]}  (separate port: simulated independent channel)",
          file=sys.stderr)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        gw.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
