"""SHAF-1 v0.1 decision engine (spec §8, §5.5, §6, §11.5, §13.1).

Deterministic: mapping, state, book lookup and decision. No I/O. Time is
passed in as integer milliseconds of a monotonic clock (core.state clocks).

Every public entry point catches every exception and returns DROP
(`E_INTERNAL`); no error path yields PASS (§13.1). This holds
in SHADOW mode too: SHADOW reports PASS to the gateway only for decisions the
procedure actually reached, never for an internal error (log §6).

Approvals: the only way to approve a challenge is `submit_approval` with a
token that passes §11.4 (core/challenge.py, signature profiles in core/oob.py).
Sessions and challenges live in a `StateStore` (core/stores.py).

Modes: SHADOW and ENFORCE (§8.5), plus TEST: decisions identical to ENFORCE,
but the UNSAFE_TEST_HMAC profile may be loaded (§12). ENFORCE refuses to start
(`StartupError`) without a secure signature verifier, with any UNSAFE_TEST_HMAC
key, or with a configuration verifier that is not a secure `Keyring`.

Standard library only.
"""

from __future__ import annotations

import hmac
import secrets
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence

from core.book import Book, load_book
from core.canonical import (TIERS, UNMATCHED_MOVE, ShafError, action_digest, check_move,
                            check_tier, is_component, split_target, utf8)
from core.challenge import Approval, Challenge, TokenValidator
from core.oob import (ApproverRegistry, Keyring, SignatureVerifier, StartupError,
                      load_approvers)
from core.routes import (ConfigVerifier, Mapped, RouteTable, load_routes, map_request,
                         unmatched_mapped)
from core.state import FrozenState, SessionState, StateParams
from core.stores import MemoryStore, StateStore

__all__ = ["BurstLimit", "EngineParams", "Delegation", "Request", "Decision", "Challenge",
           "Approval", "Engine", "MODES", "E_UNMATCHED_ROUTE", "StartupError"]

MODES = ("SHADOW", "ENFORCE", "TEST")
_RANK = {"PASS": 0, "HOLD": 1, "DROP": 2}

# Spec gap: §13.2 has no code for DROP under unmatched_route_policy
# "DROP". Provisional log code.
E_UNMATCHED_ROUTE = "E_UNMATCHED_ROUTE"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BurstLimit:
    """One Burst Guard limit (§8.2): at most `max_events` events of `tiers` in `window_ms`."""

    window_ms: int
    max_events: int
    tiers: frozenset[str] = frozenset(TIERS)

    def __post_init__(self) -> None:
        for name in ("window_ms", "max_events"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise ValueError(f"{name} must be a positive integer")
        object.__setattr__(self, "tiers", frozenset(self.tiers))
        if not self.tiers or not self.tiers <= set(TIERS):
            raise ValueError("tiers")


@dataclass(frozen=True)
class EngineParams:
    """§17 defaults. Non-default values belong to signed configuration."""

    w: int = 4
    ttl_r_ms: int = 1_800_000
    max_r: int = 64
    deny_limit: int = 3
    novelty_budget: int = 5
    novelty_window_ms: int = 86_400_000
    challenge_ttl_ms: int = 300_000
    coalesce_ms: int = 2000          # used only when no routes.json supplies coalesce_ms
    strict_burst: bool = False       # §8.1 step 4: strict mode -> HOLD + alarm
    max_token_lifetime_s: int = 120
    max_clock_skew_s: int = 30
    approvals_required: Mapping[str, int] = field(
        default_factory=lambda: {"T0": 1, "T1": 1, "T2": 1})

    def __post_init__(self) -> None:
        for name in ("w", "ttl_r_ms", "max_r", "deny_limit", "novelty_window_ms",
                     "challenge_ttl_ms", "max_token_lifetime_s", "max_clock_skew_s"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise ValueError(f"{name} must be a positive integer")
        for name in ("novelty_budget", "coalesce_ms"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not isinstance(self.strict_burst, bool):
            raise ValueError("strict_burst")
        ar = dict(self.approvals_required)
        if set(ar) != set(TIERS) or any(isinstance(v, bool) or not isinstance(v, int) or v < 1
                                        for v in ar.values()):
            raise ValueError("approvals_required: a positive integer for each tier")
        object.__setattr__(self, "approvals_required", ar)

    def state_params(self) -> StateParams:
        return StateParams(w=self.w, ttl_r_ms=self.ttl_r_ms, max_r=self.max_r)


# ---------------------------------------------------------------------------
# Inputs and outputs
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Delegation:
    """§4.5, obtained by the gateway from the tool's token (never from the request).

    `user_sid` is None when the token names a represented user but carries no
    user session identifier (-> HOLD). `depth` is the `act` nesting depth.
    """

    user_sid: bytes | None
    user_actor_class: str | None
    depth: int = 1
    user_principal: str | None = None   # represented user's identity (self-approval ban)


@dataclass(frozen=True)
class Request:
    """One authenticated HTTP request as the gateway adapter sees it (§4.2)."""

    sid: bytes
    actor_class: str | None
    method: str
    target: str
    content_type: str | None = None
    body: bytes = b""
    delegation: Delegation | None = None
    principal: str | None = None   # authenticated identity, in the approver registry's namespace


@dataclass(frozen=True)
class Decision:
    """Outcome of one decide/release call.

    `decision` is the procedure's decision (logged). `gateway` is what the
    gateway enforces: equal to `decision` in ENFORCE; PASS in SHADOW except
    for internal errors. Digests here are for logs and tests only; the client
    receives only the decision header and, on HOLD, `cid` (§9.2, §11.1).
    """

    decision: str
    gateway: str
    error: str | None = None
    move: str | None = None
    tier: str | None = None
    route_id: str | None = None
    book_entry_id: str | None = None
    user_book_entry_id: str | None = None
    cid: str | None = None
    challenge_state_digest: bytes | None = None
    state_digest_before: bytes | None = None
    near_entries: tuple[str, ...] = ()
    coalesced: bool = False
    alarm: bool = False
    terminate_session: bool = False
    note: str | None = None


class _Session:
    __slots__ = ("state", "novelty", "burst", "last_nc")

    def __init__(self, actor_class: str, params: StateParams) -> None:
        self.state = SessionState(actor_class, params)
        self.novelty: deque[int] = deque()            # times of book-miss T1 attempts
        self.burst: deque[tuple[int, str]] = deque()  # (t, tier) of non-coalesced events
        self.last_nc: dict[str, int] = {}             # T0 move -> last non-coalesced t


@dataclass
class _Eval:
    decision: str
    error: str | None
    s_before: FrozenState
    book_entry_id: str | None = None
    near: tuple[str, ...] = ()
    alarm: bool = False
    coalesced: bool = False


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class Engine:
    def __init__(self, *, routes: RouteTable | None = None, routes_error: str | None = None,
                 book: Book | None = None, params: EngineParams = EngineParams(),
                 burst_profiles: Mapping[str, Sequence[BurstLimit]] | None = None,
                 mode: str = "ENFORCE",
                 cid_factory: Callable[[], str] | None = None,
                 approvers: ApproverRegistry | None = None,
                 verifier: SignatureVerifier | None = None,
                 store: StateStore | None = None) -> None:
        """`routes is None` with `routes_error == "E_CONFIG_UNVERIFIED"`: every request
        HOLD (§5.2). `routes is None` otherwise: no route matches (§5.2, last paragraph).
        `book is None`: every T1 book lookup misses (§10.2).
        `approvers is None` (registry not loaded): no token is accepted (§11.4).
        """
        if mode not in MODES:
            raise ValueError("mode must be SHADOW, ENFORCE or TEST")
        if not isinstance(params, EngineParams):
            raise ValueError("params")
        if verifier is None:
            verifier = SignatureVerifier(allow_unsafe_test=(mode == "TEST"))
        if not isinstance(verifier, SignatureVerifier):
            raise ValueError("verifier")
        if approvers is not None and not isinstance(approvers, ApproverRegistry):
            raise ValueError("approvers")
        if mode == "ENFORCE":   # §12: refuse to start
            if verifier.allow_unsafe_test or (approvers is not None and approvers.unsafe):
                raise StartupError("UNSAFE_TEST_HMAC must not be loaded in ENFORCE mode")
            if not verifier.secure():
                raise StartupError("ENFORCE needs ML-DSA-65 (oqs) or Ed25519 (cryptography)")
        self.verifier = verifier
        self.approvers = approvers
        self._validator = TokenValidator(approvers, verifier,
                                         max_lifetime_s=params.max_token_lifetime_s,
                                         max_clock_skew_s=params.max_clock_skew_s)
        self.store: StateStore = store if store is not None else MemoryStore()
        if not isinstance(self.store, StateStore):
            raise ValueError("store")
        self.mode = mode
        self.params = params
        self.routes = routes
        self.routes_error = routes_error if routes is None else None
        self.book = book
        self._sp = params.state_params()
        self._profiles = {k: tuple(v) for k, v in (burst_profiles or {}).items()}
        for k, limits in self._profiles.items():
            if not is_component(k) or not all(isinstance(x, BurstLimit) for x in limits):
                raise ValueError("burst profile")
        self._coalesce_ms = routes.coalesce_ms if routes is not None else params.coalesce_ms
        self._unmatched_policy = routes.unmatched_route_policy if routes is not None else "HOLD"
        self._cid_factory = cid_factory or (lambda: secrets.token_bytes(16).hex())
        self.config_errors: dict[str, str] = {}

    @classmethod
    def from_config(cls, routes_bytes: bytes, routes_sig: bytes | None,
                    book_bytes: bytes | None, book_sig: bytes | None,
                    config_verifier: ConfigVerifier | None, *,
                    approvers_bytes: bytes | None = None, approvers_sig: bytes | None = None,
                    **kw: Any) -> "Engine":
        """Load routes.json, the opening book and approvers.json, each atomically
        (§5.2, §10.2, §11.4, §13.3). `config_verifier` checks the configuration
        signatures (§9.8); `verifier` in `kw` is the token SignatureVerifier."""
        verifier = config_verifier
        params = kw.get("params", EngineParams())
        mode = kw.get("mode", "ENFORCE")
        if mode == "ENFORCE" and (not isinstance(verifier, Keyring) or verifier.unsafe):
            raise StartupError("ENFORCE needs a Keyring without UNSAFE_TEST_HMAC keys")
        sig_verifier = kw.get("verifier")
        if sig_verifier is None:
            sig_verifier = SignatureVerifier(allow_unsafe_test=(mode == "TEST"))
            kw["verifier"] = sig_verifier
        errors: dict[str, str] = {}
        if approvers_bytes is not None:
            try:
                kw["approvers"] = load_approvers(approvers_bytes, approvers_sig, verifier,
                                                 sig_verifier)
            except ShafError as e:
                errors["approvers"] = e.code
        routes: RouteTable | None = None
        try:
            routes = load_routes(routes_bytes, routes_sig, verifier)
        except ShafError as e:
            errors["routes"] = e.code
        book: Book | None = None
        if book_bytes is not None:
            try:
                book = load_book(book_bytes, book_sig, verifier, routes, params.w)
            except ShafError as e:
                errors["book"] = e.code
        eng = cls(routes=routes, routes_error=errors.get("routes"), book=book, **kw)
        eng.config_errors = errors
        return eng

    # -- public API -----------------------------------------------------------
    def decide(self, req: Request, t: int) -> Decision:
        """§8.1 for one HTTP request."""
        try:
            if self.routes is None and self.routes_error == "E_CONFIG_UNVERIFIED":
                # §5.2: unverified routes.json -> every request HOLD. The request
                # is bound as an unmatched request on its raw path.
                path, _ = split_target(req.target)

                def mapper() -> Mapped:
                    return unmatched_mapped(req.method, path, {})
                forced = "E_CONFIG_UNVERIFIED"
            else:
                def mapper() -> Mapped:
                    return map_request(self.routes, req.method, req.target,
                                       req.content_type, req.body)
                forced = None
            return self._finish(self._decide(req.sid, req.actor_class, req.delegation,
                                             mapper, t, forced, req.principal))
        except Exception:
            return self._internal(req, t)

    def decide_mapped(self, sid: bytes, actor_class: str | None, move: Any, tier: Any,
                      t: int, *, method: str = "", path_template: str = "",
                      params: Mapping[str, Any] | None = None, route_id: str | None = None,
                      delegation: Delegation | None = None,
                      principal: str | None = None) -> Decision:
        """§8.1 for an event whose route was mapped elsewhere (vectors, other EventSources).

        The move grammar (§4.1) is still checked in step 2.
        """
        try:
            mapper = self._event_mapper(move, tier, method, path_template, params, route_id)
            return self._finish(self._decide(sid, actor_class, delegation, mapper, t, None,
                                             principal))
        except Exception:
            return self._internal_sid(sid, t)

    def submit_approval(self, token: bytes | Mapping[str, Any], t: int, now: int) -> Approval:
        """§11.4: the approval endpoint. `token` is the JSON the approver sent.

        `t` is engine (monotonic) milliseconds for the challenge; `now` is wall-clock
        Unix seconds for the token. This is the only path that approves a challenge.
        Any failure rejects the token and leaves the challenge unchanged.
        """
        try:
            self.store.purge_challenges(t)
            return self._validator.validate(token, now, self.store.get_challenge, t,
                                            self.params.approvals_required)
        except ShafError as e:
            code = e.code if e.code.startswith("E_TOKEN_") else "E_INTERNAL"
            return Approval(False, code)
        except Exception:
            return Approval(False, "E_INTERNAL")

    def release(self, req: Request, cid: str, t: int) -> Decision:
        """§11.5 for a retried HTTP request carrying X-SHAF-Challenge."""
        try:
            def mapper() -> Mapped:
                if self.routes is None and self.routes_error == "E_CONFIG_UNVERIFIED":
                    return unmatched_mapped(req.method, split_target(req.target)[0], {})
                return map_request(self.routes, req.method, req.target, req.content_type,
                                   req.body)
            return self._finish(self._release(req.sid, req.actor_class, cid, mapper, t,
                                              req.delegation))
        except Exception:
            return self._internal(req, t)

    def release_mapped(self, sid: bytes, actor_class: str | None, cid: str, move: Any,
                       tier: Any, t: int, *, method: str = "", path_template: str = "",
                       params: Mapping[str, Any] | None = None,
                       route_id: str | None = None,
                       delegation: Delegation | None = None) -> Decision:
        try:
            mapper = self._event_mapper(move, tier, method, path_template, params, route_id)
            return self._finish(self._release(sid, actor_class, cid, mapper, t, delegation))
        except Exception:
            return self._internal_sid(sid, t)

    def peek(self, sid: bytes, t: int) -> FrozenState | None:
        """State of a session at `t` (expiry applied), or None. For logs and tests."""
        s = self.store.get_session(sid)
        return s.state.snapshot(t) if s is not None else None

    def session_counters(self, sid: bytes) -> tuple[int, bool] | None:
        s = self.store.get_session(sid)
        return (s.state.denied_count, s.state.terminated) if s is not None else None

    def challenge(self, cid: str) -> Challenge | None:
        return self.store.get_challenge(cid)

    # -- internals: mapping -----------------------------------------------------
    @staticmethod
    def _event_mapper(move: Any, tier: Any, method: str, path_template: str,
                      params: Mapping[str, Any] | None, route_id: str | None
                      ) -> Callable[[], Mapped]:
        def mapper() -> Mapped:
            check_move(move)
            check_tier(tier)
            obj = dict(params or {})
            return Mapped(move, tier, route_id, method, path_template, obj,
                          action_digest(method, path_template, obj))
        return mapper

    # -- internals: decision ----------------------------------------------------
    def _session_for(self, sid: Any, actor_class: Any) -> tuple[_Session | None, str | None]:
        """Return (session, error). Creates a session only for a valid actor_class."""
        if not isinstance(sid, bytes) or len(sid) != 32:
            raise ShafError("E_INTERNAL", "sid must be 32 bytes")
        sess = self.store.get_session(sid)
        if sess is None:
            if not is_component(actor_class):
                return None, "E_ACTOR"
            sess = _Session(actor_class, self._sp)
            self.store.put_session(sid, sess)
            return sess, None
        if actor_class != sess.state.actor_class:  # fixed for the session (§4.3)
            return sess, "E_ACTOR"
        return sess, None

    def _decide(self, sid: bytes, actor_class: Any, delegation: Delegation | None,
                mapper: Callable[[], Mapped], t: int, forced: str | None,
                principal: Any) -> Decision:
        self.store.purge_challenges(t)
        sess, err = self._session_for(sid, actor_class)
        if err is not None:
            return self._deny([sess] if sess else [], err, t)
        assert sess is not None
        # step 1
        if sess.state.terminated:
            return Decision("DROP", "DROP", "E_SESSION_TERMINATED")
        # step 2
        try:
            m = mapper()
        except ShafError as e:
            return self._deny([sess], e.code, t)
        if forced is not None:
            # §5.2: every request HOLD. No Burst / Novelty accounting, so that a
            # configuration failure cannot drop or terminate sessions (log §6).
            ev = _Eval("HOLD", forced, sess.state.snapshot(t))
            cid, digest = self._new_challenge(sid, sess, ev, None, None, delegation, m, t,
                                              principal)
            return Decision("HOLD", "HOLD", forced, m.move, m.tier, m.route_id, cid=cid,
                            challenge_state_digest=digest, state_digest_before=digest)
        # delegation (§4.5, §8.6)
        user: _Session | None = None
        note: str | None = None
        user_eval: _Eval | None = None
        if delegation is not None:
            user, note, user_err = self._delegation(sid, delegation)
            if user_err is not None:
                return self._deny([sess], user_err, t, m)
            if user is not None and user.state.terminated:
                return Decision("DROP", "DROP", "E_SESSION_TERMINATED", m.move, m.tier,
                                m.route_id, note="user session terminated")
        # steps 3-5
        tool_eval = self._evaluate(sess, m, t)
        if user is not None:
            user_eval = self._evaluate(user, m, t)
        evals = [(sess, tool_eval)] + ([(user, user_eval)] if user_eval else [])
        decision = max((e.decision for _, e in evals), key=_RANK.__getitem__)
        if note is not None:  # delegation without a usable user session -> HOLD (§4.5)
            decision = max(decision, "HOLD", key=_RANK.__getitem__)
        error = next((e.error for _, e in evals if e.decision == decision and e.error), None)
        common = dict(move=m.move, tier=m.tier, route_id=m.route_id,
                      book_entry_id=tool_eval.book_entry_id,
                      user_book_entry_id=user_eval.book_entry_id if user_eval else None,
                      state_digest_before=tool_eval.s_before.digest(),
                      near_entries=tool_eval.near, coalesced=tool_eval.coalesced,
                      alarm=any(e.alarm for _, e in evals), note=note)
        # step 6
        if decision == "PASS":
            for s, _ in evals:
                s.state.apply(m.move, m.tier, t)
            return Decision("PASS", "PASS", None, **common)
        if decision == "HOLD":
            cid, digest = self._new_challenge(sid, sess, tool_eval, user, user_eval,
                                              delegation, m, t, principal)
            return Decision("HOLD", "HOLD", error, cid=cid, challenge_state_digest=digest,
                            **common)
        terminate = False
        for s, e in evals:
            if e.decision == "DROP":
                terminate |= self._count_denial(s)
        return Decision("DROP", "DROP", error, terminate_session=terminate, **common)

    def _delegation(self, sid: bytes, d: Delegation
                    ) -> tuple[_Session | None, str | None, str | None]:
        """Return (user_session, hold_note, drop_error)."""
        if not isinstance(d, Delegation):
            raise ShafError("E_INTERNAL", "delegation")
        if isinstance(d.depth, bool) or not isinstance(d.depth, int) or d.depth < 1:
            raise ShafError("E_INTERNAL", "delegation depth")
        if d.depth > 1:
            return None, "delegation depth > 1", None          # §4.5 -> HOLD
        if d.user_sid is None:
            return None, "no represented-user session", None   # §4.5 -> HOLD
        if not isinstance(d.user_sid, bytes) or len(d.user_sid) != 32 or d.user_sid == sid:
            raise ShafError("E_INTERNAL", "delegation user_sid")
        user, err = self._session_for(d.user_sid, d.user_actor_class)
        if err is not None:
            return None, None, err
        return user, None, None

    def _evaluate(self, sess: _Session, m: Mapped, t: int) -> _Eval:
        """§8.1 steps 3-5 on one session. Records Burst and Novelty counters."""
        p = self.params
        s_before = sess.state.snapshot(t)  # step 3
        # step 4: coalescing (§8.4) and Burst Guard (§8.2)
        coalesced = False
        if m.tier == "T0":
            last = sess.last_nc.get(m.move)
            coalesced = last is not None and t - last < self._coalesce_ms
            if not coalesced:
                sess.last_nc[m.move] = t
        if not coalesced:
            limits = self._profiles.get(sess.state.actor_class, ())
            if limits:
                sess.burst.append((t, m.tier))
                horizon = max(x.window_ms for x in limits)
                while sess.burst and t - sess.burst[0][0] >= horizon:
                    sess.burst.popleft()
                for lim in limits:
                    n = sum(1 for (te, tr) in sess.burst
                            if t - te < lim.window_ms and tr in lim.tiers)
                    if n > lim.max_events:
                        if p.strict_burst:
                            return _Eval("HOLD", "E_BURST", s_before, alarm=True)
                        return _Eval("DROP", "E_BURST", s_before, alarm=True)
        # step 5
        if m.tier == "T0":
            return _Eval("PASS", None, s_before, coalesced=coalesced)
        if m.tier == "T2":
            return _Eval("HOLD", None, s_before)
        if m.tier != "T1":
            raise ShafError("E_INTERNAL", "tier")
        near: tuple[str, ...] = ()
        if m.move != UNMATCHED_MOVE and self.book is not None:
            res = self.book.lookup(sess.state.actor_class, m.move, s_before.r_sorted,
                                   s_before.c, p.w)
            if res.entry_id is not None:
                return _Eval("PASS", None, s_before, book_entry_id=res.entry_id)
            near = res.near
        # book miss (unmatched requests count too): Novelty Budget (§8.3)
        while sess.novelty and t - sess.novelty[0] >= p.novelty_window_ms:
            sess.novelty.popleft()
        n = len(sess.novelty)
        sess.novelty.append(t)
        if n >= p.novelty_budget:
            return _Eval("DROP", "E_NOVELTY_EXCEEDED", s_before, near=near, alarm=True)
        if m.move == UNMATCHED_MOVE and m.route_id is None and self._unmatched_policy == "DROP":
            return _Eval("DROP", E_UNMATCHED_ROUTE, s_before)
        return _Eval("HOLD", None, s_before, near=near)

    def _new_challenge(self, sid: bytes, sess: _Session, ev: _Eval, user: _Session | None,
                       user_ev: _Eval | None, delegation: Delegation | None, m: Mapped,
                       t: int, principal: Any) -> tuple[str | None, bytes]:
        digest = ev.s_before.digest()
        if self.mode == "SHADOW":  # §8.5: challenges are logged, not issued
            return None, digest
        cid = self._cid_factory()
        if not isinstance(cid, str) or self.store.get_challenge(cid) is not None:
            raise ShafError("E_INTERNAL", "cid")
        # §11.4 step 8: neither the held actor nor the represented user may approve.
        principals = frozenset(x for x in (principal,
                                           delegation.user_principal if delegation else None)
                               if isinstance(x, str) and x)
        params = dict(m.params)
        display = {"actor_class": sess.state.actor_class, "move": m.move, "tier": m.tier,
                   "C": list(ev.s_before.c), "method": m.method,
                   "path_template": m.path_template, "action_params_object": dict(params)}
        self.store.add_challenge(Challenge(
            cid=cid, sid=sid, actor_class=sess.state.actor_class, state_digest=digest,
            user_sid=delegation.user_sid if user is not None and delegation else None,
            user_state_digest=user_ev.s_before.digest() if user_ev else None,
            move=m.move, tier=m.tier, method=m.method, path_template=m.path_template,
            action_params_object=params, action_digest=m.action_digest, display=display,
            created=t, exp=t + self.params.challenge_ttl_ms, principals=principals))
        return cid, digest

    def _count_denial(self, sess: _Session) -> bool:
        st = sess.state
        st.denied_count += 1
        if st.denied_count >= self.params.deny_limit:
            st.terminated = True
        return st.terminated

    def _deny(self, sessions: Iterable[_Session], code: str, t: int,
              m: Mapped | None = None) -> Decision:
        terminate = False
        for s in sessions:
            terminate |= self._count_denial(s)
        return Decision("DROP", "DROP", code, move=m.move if m else None,
                        tier=m.tier if m else None, route_id=m.route_id if m else None,
                        terminate_session=terminate)

    # -- internals: release -----------------------------------------------------
    def _release(self, sid: bytes, actor_class: Any, cid: Any,
                 mapper: Callable[[], Mapped], t: int,
                 delegation: Delegation | None) -> Decision:
        self.store.purge_challenges(t)
        sess, err = self._session_for(sid, actor_class)
        if sess is None:
            return Decision("DROP", "DROP", err or "E_RELEASE")
        if err is not None:
            return self._deny([sess], err, t)
        if sess.state.terminated:  # a terminated session cannot release
            return Decision("DROP", "DROP", "E_SESSION_TERMINATED")
        ch = self.store.get_challenge(cid) if isinstance(cid, str) else None
        ok = (ch is not None and ch.status == "approved" and t < ch.exp
              and hmac.compare_digest(ch.sid, sid))
        m: Mapped | None = None
        if ok:
            try:
                m = mapper()
            except ShafError:
                ok = False
        if ok:
            assert ch is not None and m is not None
            same_move = hmac.compare_digest(utf8(m.move), utf8(ch.move))
            same_digest = hmac.compare_digest(m.action_digest, ch.action_digest)
            ok = same_move and same_digest and m.tier == ch.tier
        user: _Session | None = None
        if ok and ch is not None and ch.user_sid is not None:
            # §8.6: a delegated challenge is released only for the same represented
            # user, whose session must still be alive.
            ok = (isinstance(delegation, Delegation) and isinstance(delegation.user_sid, bytes)
                  and hmac.compare_digest(delegation.user_sid, ch.user_sid))
            user = self.store.get_session(ch.user_sid) if ok else None
            ok = ok and user is not None and not user.state.terminated
        if not ok:
            return self._deny([sess], "E_RELEASE", t, m)
        assert ch is not None and m is not None
        before = sess.state.snapshot(t).digest()
        ch.status = "consumed"
        sess.state.apply(ch.move, ch.tier, t)   # current state, not S_before (§8.1)
        if user is not None:
            user.state.apply(ch.move, ch.tier, t)
        return Decision("PASS", "PASS", None, move=ch.move, tier=ch.tier, route_id=m.route_id,
                        cid=ch.cid, state_digest_before=before)

    # -- internals: modes and fail-closed ---------------------------------------
    def _finish(self, d: Decision) -> Decision:
        if self.mode == "SHADOW" and d.error != "E_INTERNAL":
            return Decision(**{**d.__dict__, "gateway": "PASS"})
        if d.gateway != d.decision:
            raise ShafError("E_INTERNAL", "gateway/decision mismatch")
        return d

    def _internal(self, req: Any, t: int) -> Decision:
        return self._internal_sid(getattr(req, "sid", None), t)

    def _internal_sid(self, sid: Any, t: int) -> Decision:
        terminate = False
        try:
            s = self.store.get_session(sid) if isinstance(sid, bytes) else None
            if s is not None and not s.state.terminated:
                terminate = self._count_denial(s)
        except Exception:
            pass
        return Decision("DROP", "DROP", "E_INTERNAL", terminate_session=terminate)
