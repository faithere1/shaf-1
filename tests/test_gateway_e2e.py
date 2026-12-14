"""End-to-end tests for the HTTP gateway.

Each test starts a fresh stub backend, a fresh demo configuration (keys generated
with the real ML-DSA-65 / Ed25519 generators, never fixed values), and a sentry in
ENFORCE mode on loopback ports chosen by the OS. Requests go over real HTTP.
The engine clock is a LogicalClock so expiry can be tested without sleeping.

Skipped only if no secure signature profile is installed (ENFORCE cannot start).
"""

from __future__ import annotations

import http.client
import io
import json
import logging
import os
import shutil
import tempfile
import threading
import unittest
from typing import Any

from adapters import cli_approver, demo, signing
from adapters.http_gateway import MAX_BODY, Gateway, load_gateway
from core.oob import ED25519, ML_DSA_65
from core.state import LogicalClock

PROFILES = signing.available_profiles()
SKIP = "no secure signature profile (oqs / cryptography) installed"

DEPLOY_BODY = {"image": "signer:1.9.3", "digest": "sha256:" + "ab" * 32}
WALLET_BODY = {"chain": "eth", "from": "hot_1", "to": "0xdead", "amount": "1500", "nonce": 7,
               "tx_type": "transfer"}


def _addr(a: tuple[str, int]) -> str:
    return f"{a[0]}:{a[1]}"


@unittest.skipUnless(PROFILES, SKIP)
class GatewayCase(unittest.TestCase):
    alg: str | None = None   # None: preferred profile (ML-DSA-65 if installed)
    mode: str | None = None

    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="shaf-e2e-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.backend = demo.Backend(("127.0.0.1", 0))
        self.addCleanup(self.backend.stop)
        demo.init_demo(self.dir, listen="127.0.0.1:0", approval_listen="127.0.0.1:0",
                       upstream=f"http://{_addr(self.backend.address)}", alg=self.alg)
        self.clock = LogicalClock(1_000_000)
        self.start_gateway()
        with open(os.path.join(self.dir, "client_credentials.json"), "rb") as f:
            self.creds: dict[str, str] = json.loads(f.read())
        with open(os.path.join(self.dir, "approver_channel.key"), encoding="ascii") as f:
            self.channel_key = f.read().strip()
        self.approver = cli_approver.ApproverClient(
            f"http://{_addr(self.gw.approval_address)}", self.channel_key)
        self.kp, doc = signing.read_private(os.path.join(self.dir, "approver_sec_lead_01.key"))
        self.approver_name = doc["approver"]

    def start_gateway(self) -> None:
        cfg = load_gateway(os.path.join(self.dir, "gateway.json"), mode=self.mode)
        self.gw = Gateway(cfg, clock=self.clock.now_ms).start()
        self.addCleanup(self.gw.stop)

    # -- helpers ---------------------------------------------------------------
    def req(self, who: str | None, method: str, target: str, body: Any = None, *,
            cid: str | None = None, raw: bytes | None = None, ctype: str | None = None,
            headers: dict[str, str] | None = None, port: tuple[str, int] | None = None
            ) -> tuple[int, dict[str, str], bytes]:
        host, p = port or self.gw.client_address
        conn = http.client.HTTPConnection(host, p, timeout=10)
        hdr = dict(headers or {})
        if who:
            hdr["Authorization"] = f"Bearer {self.creds[who]}"
        if body is not None:
            raw = json.dumps(body).encode()
            ctype = ctype or "application/json"
        if ctype:
            hdr["Content-Type"] = ctype
        if cid:
            hdr["X-SHAF-Challenge"] = cid
        try:
            conn.request(method, target, body=raw, headers=hdr)
            r = conn.getresponse()
            data = r.read()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, data
        finally:
            conn.close()

    def hold(self, who: str, method: str, target: str, body: Any = None) -> str:
        st, h, _ = self.req(who, method, target, body)
        self.assertEqual((st, h.get("x-shaf-decision")), (428, "HOLD"))
        cid = h["x-shaf-challenge"]
        self.assertRegex(cid, r"^[0-9a-f]{32}$")
        return cid

    def approve(self, cid: str, confirm: bool = True) -> dict[str, Any]:
        return cli_approver.approve(self.approver, self.kp, self.approver_name, cid,
                                    lambda _text: confirm)

    def status(self, cid: str) -> str | None:
        ch = self.gw.sentry.engine.challenge(cid)
        return ch.status if ch else None


class TestClientDecisions(GatewayCase):
    def test_t0_pass_is_forwarded_unchanged(self) -> None:
        st, h, body = self.req("alice", "GET", "/api/v1/repos/core/files")
        self.assertEqual((st, h["x-shaf-decision"]), (200, "PASS"))
        self.assertEqual(json.loads(body)["backend"], "ok")
        self.assertEqual(self.backend.received, [("GET", "/api/v1/repos/core/files", b"")])

    def test_book_match_needs_its_context(self) -> None:
        target = "/api/v1/db/prod/rows?table=orders&limit=10"
        self.hold("bob", "GET", target)                 # no app:git:read in R -> book miss
        self.assertEqual(self.req("alice", "GET", "/api/v1/repos/core/files")[0], 200)
        st, h, _ = self.req("alice", "GET", target)     # bk_demo_0001 matches
        self.assertEqual((st, h["x-shaf-decision"]), (200, "PASS"))
        self.assertEqual([r[1] for r in self.backend.received],
                         ["/api/v1/repos/core/files", target])

    def test_t2_hold_is_428_and_reveals_no_binding(self) -> None:
        st, h, body = self.req("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        self.assertEqual((st, h["x-shaf-decision"]), (428, "HOLD"))
        view = self.approver.fetch(h["x-shaf-challenge"])
        blob = json.dumps(h).encode() + body
        for secret in (view["sid"], view["state_digest"], view["action_digest"]):
            self.assertNotIn(secret.encode(), blob)     # §11.1: not sent to the client
        self.assertEqual(self.backend.received, [])

    def test_encoded_dot_segment_dropped(self) -> None:
        st, h, _ = self.req("bob", "GET", "/api/v1/repos/%2e%2e/files")
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))
        self.assertEqual(self.backend.received, [])

    def test_no_or_wrong_credential_dropped_and_headers_ignored(self) -> None:
        forged = {"X-SHAF-Actor-Class": "secops", "X-SHAF-Principal": "sec_lead_01"}
        for hdr in (forged, {**forged, "Authorization": "Bearer not-a-credential"},
                    {"Authorization": "Basic " + self.creds["alice"]}):
            st, h, _ = self.req(None, "GET", "/api/v1/health", headers=hdr)
            self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))
        self.assertEqual(self.backend.received, [])

    def test_identity_headers_cannot_change_actor_class(self) -> None:
        # §4.3: actor_class comes from the authenticated identity only. A forged
        # header on a valid session must not change it: the ops book entry still
        # matches, and a held request still shows actor_class "ops".
        forged = {"X-SHAF-Actor-Class": "secops", "X-SHAF-Principal": "sec_lead_01"}
        self.assertEqual(self.req("alice", "GET", "/api/v1/repos/core/files",
                                  headers=forged)[0], 200)
        st, h, _ = self.req("alice", "GET", "/api/v1/db/prod/rows?table=t", headers=forged)
        self.assertEqual((st, h["x-shaf-decision"]), (200, "PASS"))
        st, h, _ = self.req("alice", "POST", "/api/v1/wallet/sign", WALLET_BODY, headers=forged)
        view = self.approver.fetch(h["x-shaf-challenge"])
        self.assertEqual(view["display"]["actor_class"], "ops")

    def test_invalid_json_body_dropped(self) -> None:
        st, h, _ = self.req("deployer", "POST", "/api/v1/deploy/signing",
                            raw=b'{"image":"a","image":"b"}', ctype="application/json")
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))
        self.assertEqual(self.backend.received, [])

    def test_oversized_body_dropped(self) -> None:
        # Rejected on Content-Length alone, before any body byte is read.
        host, port = self.gw.client_address
        conn = http.client.HTTPConnection(host, port, timeout=10)
        conn.putrequest("POST", "/api/v1/deploy/signing")
        conn.putheader("Authorization", f"Bearer {self.creds['deployer']}")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(MAX_BODY + 1))
        conn.endheaders()
        r = conn.getresponse()
        r.read()
        conn.close()
        self.assertEqual((r.status, r.getheader("X-SHAF-Decision")), (403, "DROP"))
        self.assertEqual(self.backend.received, [])

    def test_chunked_body_dropped(self) -> None:
        host, port = self.gw.client_address
        conn = http.client.HTTPConnection(host, port, timeout=10)
        conn.putrequest("POST", "/api/v1/deploy/signing")
        conn.putheader("Authorization", f"Bearer {self.creds['deployer']}")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        conn.send(b"2\r\n{}\r\n0\r\n\r\n")
        r = conn.getresponse()
        r.read()
        conn.close()
        self.assertEqual((r.status, r.getheader("X-SHAF-Decision")), (403, "DROP"))
        self.assertEqual(self.backend.received, [])

    def test_unexpected_exception_fails_closed(self) -> None:
        def boom(*a: Any, **k: Any) -> Any:
            raise RuntimeError("injected")
        for target, attr in ((self.gw.sentry.engine, "decide"),
                             (self.gw.identities, "authenticate")):
            orig = getattr(target, attr)
            setattr(target, attr, boom)
            try:
                st, h, _ = self.req("alice", "GET", "/api/v1/health")
            finally:
                setattr(target, attr, orig)
            self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))
        self.assertEqual(self.backend.received, [])

    def test_concurrent_requests_serialised(self) -> None:
        results: list[int] = []

        def one(i: int) -> None:
            results.append(self.req("alice", "GET", f"/api/v1/repos/r{i}/files")[0])
        ts = [threading.Thread(target=one, args=(i,)) for i in range(20)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(results, [200] * 20)
        self.assertEqual(len(self.backend.received), 20)


class TestApprovalFlow(GatewayCase):
    def test_approve_then_release_exactly_once(self) -> None:
        cid = self.hold("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        res = self.approve(cid)
        self.assertEqual((res["accepted"], res["status"]), (True, "approved"))
        st, h, _ = self.req("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY, cid=cid)
        self.assertEqual((st, h["x-shaf-decision"]), (200, "PASS"))
        self.assertEqual(self.backend.received,
                         [("POST", "/api/v1/deploy/signing", json.dumps(DEPLOY_BODY).encode())])
        st, h, _ = self.req("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY, cid=cid)
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))   # single use
        self.assertEqual(len(self.backend.received), 1)

    def test_reject_sends_nothing_and_release_is_dropped(self) -> None:
        cid = self.hold("alice", "POST", "/api/v1/wallet/sign", WALLET_BODY)
        res = self.approve(cid, confirm=False)
        self.assertFalse(res["accepted"])
        self.assertEqual(self.status(cid), "open")
        self.assertEqual(self.gw.sentry.engine.challenge(cid).approvals, [])
        st, h, _ = self.req("alice", "POST", "/api/v1/wallet/sign", WALLET_BODY, cid=cid)
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))
        self.assertEqual(self.backend.received, [])

    def test_release_with_other_parameters_dropped(self) -> None:
        cid = self.hold("alice", "POST", "/api/v1/wallet/sign", WALLET_BODY)
        self.assertTrue(self.approve(cid)["accepted"])
        changed = dict(WALLET_BODY, to="0xattacker")
        st, h, _ = self.req("alice", "POST", "/api/v1/wallet/sign", changed, cid=cid)
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))
        self.assertEqual(self.backend.received, [])

    def test_release_from_other_session_dropped(self) -> None:
        cid = self.hold("alice", "POST", "/api/v1/wallet/sign", WALLET_BODY)
        self.assertTrue(self.approve(cid)["accepted"])
        st, h, _ = self.req("bob", "POST", "/api/v1/wallet/sign", WALLET_BODY, cid=cid)
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))
        self.assertEqual(self.backend.received, [])
        self.assertEqual(self.status(cid), "approved")   # still usable by alice only

    def test_malformed_challenge_header_dropped(self) -> None:
        st, h, _ = self.req("alice", "GET", "/api/v1/health", cid="NOT-A-CID")
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))

    def test_expired_challenge_cannot_be_approved_or_released(self) -> None:
        cid = self.hold("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        self.clock.advance(300_000)   # CHALLENGE_TTL
        res = self.approve(cid)
        self.assertFalse(res["accepted"])
        st, _, _ = self.req("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY, cid=cid)
        self.assertEqual(st, 403)

    def test_token_replay_rejected(self) -> None:
        cid = self.hold("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        tok = cli_approver.build_token(self.approver.fetch(cid), self.kp, self.approver_name)
        self.assertTrue(self.approver.submit(tok)["accepted"])
        again = self.approver.submit(tok)
        self.assertEqual((again["accepted"], again["error"]), (False, "E_TOKEN_REPLAY"))

    def test_tampered_token_rejected(self) -> None:
        cid = self.hold("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        tok = cli_approver.build_token(self.approver.fetch(cid), self.kp, self.approver_name)
        tok["move"] = "app:health:read"
        res = self.approver.submit(tok)
        self.assertEqual((res["accepted"], res["error"]), (False, "E_TOKEN_SIG"))
        self.assertEqual(self.status(cid), "open")

    def test_self_approval_rejected(self) -> None:
        cid = self.hold("sec_lead", "POST", "/api/v1/wallet/sign", WALLET_BODY)
        res = self.approve(cid)
        self.assertEqual((res["accepted"], res["error"]), (False, "E_TOKEN_AUTHZ"))
        self.assertEqual(self.status(cid), "open")

    def test_delegated_request_dual_hold_and_release(self) -> None:
        body = {"purpose": "troubleshooting"}
        target = "/api/v1/ai/assist/devices/carol/sessions"
        cid = self.hold("ai_for_alice", "POST", target, body)
        view = self.approver.fetch(cid)
        self.assertEqual(view["display"]["actor_class"], "svc_ai_assist")
        self.assertTrue(self.approve(cid)["accepted"])
        st, h, _ = self.req("ai_for_alice", "POST", target, body, cid=cid)
        self.assertEqual((st, h["x-shaf-decision"]), (200, "PASS"))

    def test_token_posted_to_client_port_is_not_an_approval(self) -> None:
        cid = self.hold("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        tok = cli_approver.build_token(self.approver.fetch(cid), self.kp, self.approver_name)
        st, h, _ = self.req("deployer", "POST", "/approvals", tok)
        self.assertNotEqual(h.get("x-shaf-decision"), "PASS")   # unmatched route: HOLD
        self.assertEqual(self.status(cid), "open")
        self.assertEqual(self.backend.received, [])

    def test_approver_channel_requires_channel_key(self) -> None:
        host, port = self.gw.approval_address
        for auth in (None, "Bearer wrong", f"Basic {self.channel_key}"):
            conn = http.client.HTTPConnection(host, port, timeout=10)
            conn.request("GET", "/challenges", headers={"Authorization": auth} if auth else {})
            r = conn.getresponse()
            r.read()
            conn.close()
            self.assertEqual(r.status, 401)
        self.assertEqual(self.approver.list(), [])

    def test_listing_shows_open_challenges_only(self) -> None:
        a = self.hold("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        b = self.hold("alice", "POST", "/api/v1/wallet/sign", WALLET_BODY)
        self.assertEqual({c["cid"] for c in self.approver.list()}, {a, b})
        self.assertTrue(self.approve(a)["accepted"])
        self.assertEqual([c["cid"] for c in self.approver.list()], [b])


class TestWysiwys(GatewayCase):
    def test_tampered_display_is_not_signed(self) -> None:
        cid = self.hold("alice", "POST", "/api/v1/wallet/sign", WALLET_BODY)
        good = self.approver.fetch(cid)
        cli_approver.check_wysiwys(good)
        mutations = [
            lambda v: v["display"]["action_params_object"].__setitem__("body./to", "0xsafe"),
            lambda v: v["display"].__setitem__("move", "app:health:read"),
            lambda v: v["display"].__setitem__("tier", "T1"),
            lambda v: v["display"].__setitem__("path_template", "/api/v1/health"),
            lambda v: v["display"].__setitem__("method", "GET"),
            lambda v: v.__setitem__("action_digest", "00" * 32),
            lambda v: v.pop("display"),
        ]
        for mutate in mutations:
            view = json.loads(json.dumps(good))
            mutate(view)
            with self.assertRaises(cli_approver.WysiwysError):
                cli_approver.check_wysiwys(view)

            class Fake:
                submitted: list = []

                def fetch(self, _cid: str) -> dict:
                    return view

                def submit(self, tok: dict) -> dict:
                    self.submitted.append(tok)
                    return {"accepted": True}
            fake = Fake()
            res = cli_approver.approve(fake, self.kp, self.approver_name, cid,  # type: ignore[arg-type]
                                       lambda _t: True)
            self.assertFalse(res["accepted"])
            self.assertEqual(fake.submitted, [])
        self.assertEqual(self.status(cid), "open")

    def test_cli_main_approve_and_deny(self) -> None:
        a = self.hold("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        b = self.hold("alice", "POST", "/api/v1/wallet/sign", WALLET_BODY)
        common = ["--endpoint", f"http://{_addr(self.gw.approval_address)}",
                  "--channel-key", os.path.join(self.dir, "approver_channel.key"),
                  "--key", os.path.join(self.dir, "approver_sec_lead_01.key")]
        out = io.StringIO()
        from contextlib import redirect_stdout
        with redirect_stdout(out):
            self.assertEqual(cli_approver.main(common + ["approve", a, "--yes"]), 0)
            self.assertEqual(cli_approver.main(common + ["deny", b]), 0)
        self.assertIn("infra:signing_svc:deploy", out.getvalue())
        self.assertEqual((self.status(a), self.status(b)), ("approved", "open"))

    def test_private_key_file_must_be_0600(self) -> None:
        path = os.path.join(self.dir, "approver_sec_lead_01.key")
        os.chmod(path, 0o644)
        with self.assertRaises(signing.StartupError):
            signing.read_private(path)


class TestCheckMode(GatewayCase):
    """nginx auth_request convention: PASS 200, HOLD 401, DROP 403; nothing is forwarded."""

    def check(self, who: str | None, method: str, uri: str, *, body: bytes = b"",
              length: str | None = "0", ctype: str | None = None,
              extra: dict[str, str] | None = None) -> tuple[int, dict[str, str]]:
        hdr = {"X-Original-Method": method, "X-Original-URI": uri, **(extra or {})}
        if length is not None:
            hdr["X-Original-Content-Length"] = length
        st, h, _ = self.req(who, "GET", "/shaf/check", raw=body or None, ctype=ctype,
                            headers=hdr)
        return st, h

    def test_check_statuses(self) -> None:
        st, h = self.check("alice", "GET", "/api/v1/health")
        self.assertEqual((st, h["x-shaf-decision"]), (200, "PASS"))
        st, h = self.check("bob", "GET", "/api/v1/db/prod/rows?table=x")
        self.assertEqual((st, h["x-shaf-decision"]), (401, "HOLD"))
        self.assertRegex(h["x-shaf-challenge"], r"^[0-9a-f]{32}$")
        st, h = self.check("bob", "GET", "/api/v1/repos/%2e%2e/files")
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))
        self.assertEqual(self.backend.received, [])

    def test_body_not_seen_is_dropped(self) -> None:
        # nginx auth_request cannot forward the body: the original had 40 bytes.
        st, h = self.check("deployer", "POST", "/api/v1/deploy/signing", length="40",
                           ctype="application/json")
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))
        st, h = self.check("alice", "GET", "/api/v1/health", length=None)   # header missing
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))
        st, h = self.check("alice", "GET", "/api/v1/health",
                           extra={"X-Original-Transfer-Encoding": "chunked"})
        self.assertEqual((st, h["x-shaf-decision"]), (403, "DROP"))

    def test_forwarded_body_is_evaluated(self) -> None:
        raw = json.dumps(DEPLOY_BODY).encode()
        st, h = self.check("deployer", "POST", "/api/v1/deploy/signing", body=raw,
                           length=str(len(raw)), ctype="application/json")
        self.assertEqual((st, h["x-shaf-decision"]), (401, "HOLD"))
        view = self.approver.fetch(h["x-shaf-challenge"])
        self.assertEqual(view["display"]["action_params_object"]["body./image"], "signer:1.9.3")


class TestConfigAndModes(GatewayCase):
    def test_tampered_routes_file_holds_everything(self) -> None:
        self.gw.stop()
        p = os.path.join(self.dir, "routes.json")
        data = open(p, "rb").read()
        with open(p, "wb") as f:
            f.write(data.replace(b'"tier": "T2"', b'"tier": "T0"', 1))
        self.start_gateway()
        self.assertEqual(self.gw.sentry.engine.config_errors.get("routes"), "E_CONFIG_UNVERIFIED")
        st, h, _ = self.req("alice", "GET", "/api/v1/health")
        self.assertEqual((st, h["x-shaf-decision"]), (428, "HOLD"))
        self.assertEqual(self.backend.received, [])

    def test_logs_carry_no_credentials_bodies_or_raw_targets(self) -> None:
        buf = io.StringIO()
        handler = logging.StreamHandler(buf)
        lg = logging.getLogger("shaf.gateway")
        lg.addHandler(handler)
        old = lg.level
        lg.setLevel(logging.INFO)
        try:
            self.req("alice", "GET", "/api/v1/repos/core/files")
            self.req("alice", "GET", "/api/v1/db/prod/rows?table=orders&limit=10")
            cid = self.hold("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
            self.approve(cid)
            self.req("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY, cid=cid)
            self.req(None, "GET", "/api/v1/health")
        finally:
            lg.removeHandler(handler)
            lg.setLevel(old)
        text = buf.getvalue()
        self.assertIn('"decision": "PASS"', text)
        self.assertIn('"ev": "approval"', text)
        idents = json.loads(open(os.path.join(self.dir, "identities.json"), "rb").read())
        forbidden = list(self.creds.values()) + \
            [i["session_id"] for i in idents["identities"]] + \
            ["signer:1.9.3", "table=orders", self.channel_key]
        for s in forbidden:
            self.assertNotIn(s, text)


class TestLogFieldsAndPool(GatewayCase):
    """log records usable by tools/book_build.py; upstream pool."""

    def _logged(self, fn) -> list[dict[str, Any]]:
        buf = io.StringIO()
        handler = logging.StreamHandler(buf)
        lg = logging.getLogger("shaf.gateway")
        lg.addHandler(handler)
        old = lg.level
        lg.setLevel(logging.INFO)
        try:
            fn()
        finally:
            lg.removeHandler(handler)
            lg.setLevel(old)
        return [json.loads(x) for x in buf.getvalue().splitlines() if x.startswith("{")]

    def test_log_has_time_user_and_mapped_move_after_termination(self) -> None:
        from adapters.http_gateway import log_user
        ident = next(i for i in self.gw.identities._table.values() if i.name == "alice")

        def run() -> None:
            self.req("alice", "GET", "/api/v1/repos/core/files")
            self.gw.sentry.engine.store.get_session(ident.sid).state.terminated = True
            self.clock.advance(5)
            self.req("alice", "GET", "/api/v1/repos/core/files")
        recs = [r for r in self._logged(run) if r["ev"] == "decision"]
        self.assertEqual([r["decision"] for r in recs], ["PASS", "DROP"])
        self.assertEqual(recs[1]["error"], "E_SESSION_TERMINATED")
        for r in recs:
            self.assertEqual((r["move"], r["tier"]), (recs[0]["move"], "T0"))
            self.assertEqual(r["user"], log_user("alice"))
            self.assertNotIn("alice", json.dumps(r))
        self.assertLess(recs[0]["t"], recs[1]["t"])

    def test_delegated_log_carries_obo_fields_and_feeds_book_builder(self) -> None:
        from adapters.http_gateway import log_user
        from tools.book_build import BookBuilder
        alice = next(i for i in self.gw.identities._table.values() if i.name == "alice")

        def run() -> None:
            self.hold("ai_for_alice", "POST", "/api/v1/ai/assist/devices/carol/sessions",
                      {"purpose": "troubleshooting"})
        recs = [r for r in self._logged(run) if r["ev"] == "decision"]
        self.assertEqual(len(recs), 1)
        r = recs[0]
        self.assertEqual(r["obo_sid"], alice.sid.hex())
        self.assertEqual(r["obo_actor_class"], "ops")
        self.assertEqual(r["obo_user"], log_user("alice"))
        b = BookBuilder(prefix_len=0)
        b.feed(r)
        self.assertEqual(b.skipped, 0)     # both sessions fed (tool + represented user)

    def test_proxy_reuses_upstream_connections(self) -> None:
        for i in range(30):
            self.assertEqual(self.req("alice", "GET", f"/api/v1/repos/r{i}/files")[0], 200)
        self.assertLessEqual(self.gw.upstream_pool.created, 2)
        self.assertEqual(len(self.backend.received), 30)

    def test_stale_pooled_connection_post_is_not_retried(self) -> None:
        import http.client as hc
        pool = self.gw.upstream_pool

        class Stale(hc.HTTPConnection):
            def request(self, *a, **k):
                raise ConnectionResetError("stale")
        cid = self.hold("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        self.assertTrue(self.approve(cid)["accepted"])
        pool.put(Stale("127.0.0.1", 9))
        st, h, _ = self.req("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY, cid=cid)
        self.assertEqual((st, h["x-shaf-decision"]), (502, "PASS"))
        self.assertEqual(self.backend.received, [])     # non-idempotent: not resent
        pool.put(Stale("127.0.0.1", 9))
        st, _, _ = self.req("alice", "GET", "/api/v1/repos/core/files")
        self.assertEqual(st, 200)                       # idempotent: one retry, fresh conn
        self.assertEqual(len(self.backend.received), 1)


class TestShadowMode(GatewayCase):
    mode = "SHADOW"

    def test_shadow_forwards_and_logs_hold(self) -> None:
        st, h, _ = self.req("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        self.assertEqual((st, h["x-shaf-decision"]), (200, "PASS"))
        self.assertNotIn("x-shaf-challenge", h)
        self.assertEqual(len(self.backend.received), 1)


@unittest.skipUnless(ED25519 in PROFILES, "cryptography not installed")
class TestEd25519Profile(GatewayCase):
    alg = ED25519

    def test_end_to_end_with_ed25519(self) -> None:
        self.assertEqual(self.kp.alg, ED25519)
        cid = self.hold("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY)
        self.assertTrue(self.approve(cid)["accepted"])
        st, _, _ = self.req("deployer", "POST", "/api/v1/deploy/signing", DEPLOY_BODY, cid=cid)
        self.assertEqual(st, 200)


class TestDemoScenario(GatewayCase):
    def test_demo_scenario_and_release(self) -> None:
        out = io.StringIO()
        held, bad = demo.run_requests(self.gw.client_address, self.creds, out=out)
        self.assertEqual(bad, 0, out.getvalue())
        self.assertEqual(len(held), 4)
        deploy = next(p for p in held if p["who"] == "deployer")
        self.assertTrue(self.approve(deploy["cid"])["accepted"])
        res = demo.release_pending(self.gw.client_address, self.creds, held, out=out)
        got = {cid: dec for cid, _, dec in res}
        self.assertEqual(got.pop(deploy["cid"]), "PASS")
        self.assertEqual(set(got.values()), {"DROP"})

    def test_preferred_profile_is_ml_dsa_65_when_installed(self) -> None:
        if ML_DSA_65 not in PROFILES:
            self.skipTest("liboqs not installed")
        self.assertEqual(self.kp.alg, ML_DSA_65)
        self.assertEqual(self.gw.sentry.engine.mode, "ENFORCE")


if __name__ == "__main__":
    unittest.main()
