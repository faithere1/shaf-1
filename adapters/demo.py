"""SHAF-1 end-to-end demo. Not part of the sentry.

  python -m adapters.demo up       --dir DIR   # (1) create keys/config if missing, start
                                               #     stub backend + sentry (ENFORCE)
  python -m adapters.demo scenario --dir DIR   # (2) normal + abnormal requests; waits,
                                               #     then retries held requests
  python -m adapters.cli_approver  --demo DIR  # (3) approve or reject in the console

Everything secret is generated here with the libraries' CSPRNG-backed key
generators and `secrets`: the configuration-signing key, the
approver key, the approver channel key and the client bearer credentials.
Private files are written with mode 0600. The demo signs adapters/routes.example.json
byte for byte (vector V39 pins its hash).

The client and approver listeners both run on loopback; the separate port only
simulates an independent channel (stated in the README).
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from adapters import signing
from core.canonical import sha3

__all__ = ["init_demo", "Backend", "SCENARIO", "run_requests", "release_pending"]

HERE = os.path.dirname(os.path.abspath(__file__))
ISSUER = "https://idp.demo.invalid"

DEMO_BOOK = {
    "version": 1,
    "entries": [{
        "id": "bk_demo_0001", "actor_class": "ops", "move": "data:prod_db:read",
        "c_prefix": [], "r_require": ["app:git:read"], "r_forbid": [],
        "support": {"distinct_users": 3, "distinct_days": 5},
        "added_by": "sec_lead_01", "added_at": "2026-12-11T00:00:00Z"}],
}

# name, actor_class, principal, on_behalf_of (name of a represented user) or None
DEMO_IDENTITIES = [
    ("alice", "ops", "alice", None),
    ("bob", "ops", "bob", None),
    ("deployer", "svc_workload", "svc_deployer", None),
    ("ai_for_alice", "svc_ai_assist", "svc_ai_assist", "alice"),
    ("sec_lead", "secops", "sec_lead_01", None),
]


def _write(path: str, data: bytes, private: bool = False) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600 if private else 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _jdump(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2) + "\n").encode("utf-8")


def init_demo(d: str, *, listen: str = "127.0.0.1:8080", approval_listen: str = "127.0.0.1:8081",
              upstream: str = "http://127.0.0.1:8090", alg: str | None = None) -> dict[str, Any]:
    """Create a fresh demo directory. Refuses to overwrite an existing gateway.json."""
    os.makedirs(d, exist_ok=True)
    if os.path.exists(os.path.join(d, "gateway.json")):
        raise FileExistsError(f"{d}/gateway.json exists")
    alg = alg or signing.preferred_profile()
    month = "2026-12"
    cfg_kp = signing.generate(f"config_signer#{month}", alg)
    appr_kp = signing.generate(f"sec_lead_01#{month}", alg)
    signing.write_private(os.path.join(d, "config_signing.key"), cfg_kp)
    signing.write_private(os.path.join(d, "approver_sec_lead_01.key"), appr_kp,
                          approver="sec_lead_01")

    routes = open(os.path.join(HERE, "routes.example.json"), "rb").read()
    book = _jdump(DEMO_BOOK)
    approvers = _jdump({"version": 1, "approvers": [{
        "kid": appr_kp.kid, "approver": "sec_lead_01", "alg": appr_kp.alg,
        "public_key": signing.b64(appr_kp.public_key), "allowed_tiers": ["T1", "T2"],
        "allowed_zones": ["app", "data", "iam", "infra", "wallet", "ai", "net", "unmatched"]}]})
    for name, tag, data in (("routes", "ROUTESSIG", routes), ("opening_book", "BOOKSIG", book),
                            ("approvers", "APPROVERSSIG", approvers)):
        _write(os.path.join(d, f"{name}.json"), data)
        _write(os.path.join(d, f"{name}.sig"), signing.sign_config(cfg_kp, tag, data))

    sessions = {n: secrets.token_hex(16) for n, *_ in DEMO_IDENTITIES}
    creds = {n: secrets.token_urlsafe(32) for n, *_ in DEMO_IDENTITIES}
    principals = {n: p for n, _, p, _ in DEMO_IDENTITIES}
    classes = {n: c for n, c, _, _ in DEMO_IDENTITIES}
    idents = []
    for n, cls, principal, obo in DEMO_IDENTITIES:
        idents.append({
            "name": n, "credential_sha3": sha3(creds[n].encode()).hex(), "issuer": ISSUER,
            "session_id": sessions[n], "actor_class": cls, "principal": principal,
            "on_behalf_of": None if obo is None else {
                "issuer": ISSUER, "session_id": sessions[obo], "actor_class": classes[obo],
                "principal": principals[obo], "depth": 1}})
    # identities.json holds IdP session ids (a stand-in for the IdP) and credential
    # hashes; it is the sentry's private configuration.
    _write(os.path.join(d, "identities.json"),
           _jdump({"version": 1, "identities": idents}), private=True)
    _write(os.path.join(d, "client_credentials.json"), _jdump(creds), private=True)
    chan = secrets.token_urlsafe(32)
    _write(os.path.join(d, "approver_channel.key"), (chan + "\n").encode(), private=True)
    cfg = {
        "mode": "ENFORCE",
        "routes": "routes.json", "routes_sig": "routes.sig",
        "book": "opening_book.json", "book_sig": "opening_book.sig",
        "approvers": "approvers.json", "approvers_sig": "approvers.sig",
        "config_keys": [{"kid": cfg_kp.kid, "alg": cfg_kp.alg,
                         "public_key": signing.b64(cfg_kp.public_key)}],
        "identities": "identities.json",
        "approver_channel_key_sha3": sha3(chan.encode()).hex(),
        "listen": listen, "approval_listen": approval_listen, "upstream": upstream,
    }
    _write(os.path.join(d, "gateway.json"), _jdump(cfg))
    return cfg


# ---------------------------------------------------------------------------
# Stub backend: records what reaches it
# ---------------------------------------------------------------------------

class Backend:
    def __init__(self, addr: tuple[str, int]) -> None:
        self.received: list[tuple[str, str, bytes]] = []
        backend = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a: Any) -> None:
                pass

            def _h(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n)
                backend.received.append((self.command, self.path, body))
                out = json.dumps({"backend": "ok", "method": self.command}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_POST = do_PUT = do_DELETE = _h

        self.server = ThreadingHTTPServer(addr, H)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True).start()

    @property
    def address(self) -> tuple[str, int]:
        return self.server.server_address[:2]  # type: ignore[return-value]

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


# ---------------------------------------------------------------------------
# Scenario
# ---------------------------------------------------------------------------

# (label, identity, method, target, json body or None, expected X-SHAF-Decision)
SCENARIO: list[tuple[str, str, str, str, Any, str]] = [
    ("normal: liveness (T0)", "alice", "GET", "/api/v1/health", None, "PASS"),
    ("normal: read repo files (T0)", "alice", "GET", "/api/v1/repos/core/files", None, "PASS"),
    ("normal: prod DB read after repo read (T1, book bk_demo_0001)", "alice", "GET",
     "/api/v1/db/prod/rows?table=orders&limit=10", None, "PASS"),
    ("abnormal: prod DB read without the book context (T1 miss)", "bob", "GET",
     "/api/v1/db/prod/rows?table=users&limit=100000", None, "HOLD"),
    ("abnormal: workload deploys to the signing service (T2)", "deployer", "POST",
     "/api/v1/deploy/signing", {"image": "signer:1.9.3", "digest": "sha256:" + "ab" * 32},
     "HOLD"),
    ("abnormal: AI tool opens a session on another user's device (T1, delegated)",
     "ai_for_alice", "POST", "/api/v1/ai/assist/devices/carol/sessions",
     {"purpose": "troubleshooting"}, "HOLD"),
    ("abnormal: wallet signing request (T2)", "alice", "POST", "/api/v1/wallet/sign",
     {"chain": "eth", "from": "hot_1", "to": "0xdead", "amount": "1500", "nonce": 7,
      "tx_type": "transfer"}, "HOLD"),
    ("abnormal: encoded dot segment in path", "bob", "GET", "/api/v1/repos/%2e%2e/files", None,
     "DROP"),
    ("abnormal: no credential, forged actor header", None, "GET", "/api/v1/health", None,
     "DROP"),
]


def _request(addr: tuple[str, int], cred: str | None, method: str, target: str, body: Any,
             cid: str | None = None) -> tuple[int, dict[str, str]]:
    conn = http.client.HTTPConnection(addr[0], addr[1], timeout=10)
    hdr = {}
    if cred:
        hdr["Authorization"] = f"Bearer {cred}"
    else:
        hdr["X-SHAF-Actor-Class"] = "secops"   # client-controlled: must be ignored (§4.3)
    raw = None
    if body is not None:
        raw = json.dumps(body).encode()
        hdr["Content-Type"] = "application/json"
    if cid:
        hdr["X-SHAF-Challenge"] = cid
    try:
        conn.request(method, target, body=raw, headers=hdr)
        r = conn.getresponse()
        r.read()
        return r.status, {k: v for k, v in r.getheaders() if k.lower().startswith("x-shaf-")}
    finally:
        conn.close()


def run_requests(addr: tuple[str, int], creds: dict[str, str],
                 steps: list[tuple[str, str | None, str, str, Any, str]] = SCENARIO,
                 out: Any = sys.stdout) -> tuple[list[dict[str, Any]], int]:
    """Send the steps; return (held requests, number of unexpected results)."""
    held, bad = [], 0
    for label, who, method, target, body, expect in steps:
        st, h = _request(addr, creds.get(who) if who else None, method, target, body)
        got = h.get("X-SHAF-Decision", "-")
        ok = got == expect
        bad += not ok
        print(f"[{'OK' if ok else 'UNEXPECTED'}] {label}\n      {who or '(none)'}: {method} "
              f"{target} -> HTTP {st}, X-SHAF-Decision {got}"
              + (f", X-SHAF-Challenge {h['X-SHAF-Challenge']}" if "X-SHAF-Challenge" in h else ""),
              file=out)
        if got == "HOLD" and "X-SHAF-Challenge" in h:
            held.append({"label": label, "who": who, "method": method, "target": target,
                         "body": body, "cid": h["X-SHAF-Challenge"]})
    return held, bad


def release_pending(addr: tuple[str, int], creds: dict[str, str], held: list[dict[str, Any]],
                    out: Any = sys.stdout) -> list[tuple[str, int, str]]:
    """Repeat each held request with X-SHAF-Challenge (§11.5)."""
    res = []
    for p in held:
        st, h = _request(addr, creds[p["who"]], p["method"], p["target"], p["body"], p["cid"])
        got = h.get("X-SHAF-Decision", "-")
        verdict = "released (approved)" if got == "PASS" else "not released"
        print(f"  retry {p['cid']}  {p['label']}\n      -> HTTP {st}, X-SHAF-Decision {got}:"
              f" {verdict}", file=out)
        res.append((p["cid"], st, got))
    return res


def _load(d: str) -> tuple[dict[str, Any], dict[str, str]]:
    with open(os.path.join(d, "gateway.json"), "rb") as f:
        cfg = json.loads(f.read())
    with open(os.path.join(d, "client_credentials.json"), "rb") as f:
        creds = json.loads(f.read())
    return cfg, creds


def _addr(s: str) -> tuple[str, int]:
    h, _, p = s.rpartition(":")
    return h, int(p)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SHAF-1 end-to-end demo")
    ap.add_argument("cmd", choices=("up", "scenario", "release"))
    ap.add_argument("--dir", required=True)
    ap.add_argument("--no-wait", action="store_true",
                    help="scenario: do not wait; retry later with `release`")
    args = ap.parse_args(argv)
    d = args.dir
    if args.cmd == "up":
        import logging

        from adapters.http_gateway import Gateway, load_gateway
        if not os.path.exists(os.path.join(d, "gateway.json")):
            cfg = init_demo(d)
            print(f"created demo configuration in {d} (profile {cfg['config_keys'][0]['alg']})",
                  flush=True)
        cfg, _ = _load(d)
        logging.basicConfig(level=logging.INFO, format="sentry %(message)s", stream=sys.stderr)
        up = cfg["upstream"].split("//", 1)[1]
        backend = Backend(_addr(up))
        gw = Gateway(load_gateway(os.path.join(d, "gateway.json"))).start()
        eng = gw.sentry.engine
        print(f"stub backend  http://{up}\nsentry        http://{cfg['listen']}  mode {eng.mode},"
              f" profiles {eng.verifier.available()}, config errors {eng.config_errors or 'none'}"
              f"\napprover port http://{cfg['approval_listen']}  (separate port = simulated"
              f" independent channel)\nnext: python -m adapters.demo scenario --dir {d}", flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            gw.stop()
            backend.stop()
        return 0
    cfg, creds = _load(d)
    addr = _addr(cfg["listen"])
    pending_path = os.path.join(d, "pending.json")
    if args.cmd == "release":
        with open(pending_path, "rb") as f:
            held = json.loads(f.read())
        release_pending(addr, creds, held)
        os.remove(pending_path)
        return 0
    held, bad = run_requests(addr, creds)
    with open(pending_path, "w", encoding="utf-8") as f:
        json.dump(held, f, indent=2)
    print(f"\n{len(held)} request(s) held, {bad} unexpected result(s).")
    if args.no_wait or not sys.stdin.isatty():
        print(f"approve or reject: python -m adapters.cli_approver --demo {d}\n"
              f"then retry:        python -m adapters.demo release --dir {d}")
        return 1 if bad else 0
    print(f"Now approve or reject in another terminal:\n"
          f"  python -m adapters.cli_approver --demo {d}")
    try:
        input("Press Enter here when done to retry the held requests... ")
    except EOFError:
        print(f"\nno input; retry later: python -m adapters.demo release --dir {d}")
        return 1 if bad else 0
    release_pending(addr, creds, held)
    os.remove(pending_path)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
