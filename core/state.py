"""SHAF-1 v0.1 session state (spec §7, §9.2) and clocks.

`R` is a map T0 move -> last_seen with TTL expiry and bounded size (LRU with a
byte-order tie-break). `C` is the window of the last `W` accepted critical moves.
Burst Guard / Novelty Budget counters and the decision procedure live in the
engine; this module only holds and encodes state.

Standard library only. No I/O.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from core.canonical import (ShafError, check_actor_class, check_move, check_tier,
                            state_bytes, sha3, utf8)

__all__ = ["StateParams", "DEFAULT_PARAMS", "FrozenState", "SessionState",
           "MonotonicClock", "LogicalClock"]


# ---------------------------------------------------------------------------
# Clocks (§7 "Clock"): TTL and rate computations use a monotonic clock.
# ---------------------------------------------------------------------------

class MonotonicClock:
    """Milliseconds from time.monotonic_ns(). Never used for token iat/exp."""

    def now_ms(self) -> int:
        return time.monotonic_ns() // 1_000_000


class LogicalClock:
    """Deterministic clock for tests and vectors (integer logical milliseconds)."""

    def __init__(self, start_ms: int = 0) -> None:
        self._t = _check_time(start_ms)

    def now_ms(self) -> int:
        return self._t

    def set(self, t_ms: int) -> None:
        t_ms = _check_time(t_ms)
        if t_ms < self._t:
            raise ShafError("E_INTERNAL", "logical clock moved backwards")
        self._t = t_ms

    def advance(self, d_ms: int) -> int:
        self.set(self._t + _check_time(d_ms))
        return self._t


def _check_time(t: object) -> int:
    if isinstance(t, bool) or not isinstance(t, int) or t < 0:
        raise ShafError("E_INTERNAL", "time must be a non-negative integer")
    return t


# ---------------------------------------------------------------------------
# Parameters (§17)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StateParams:
    w: int = 4
    ttl_r_ms: int = 1_800_000
    max_r: int = 64

    def __post_init__(self) -> None:
        for name in ("w", "ttl_r_ms", "max_r"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise ShafError("E_INTERNAL", f"{name} must be a positive integer")


DEFAULT_PARAMS = StateParams()


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FrozenState:
    """An immutable view of a session's state at one time (e.g. S_before)."""

    actor_class: str
    r_sorted: tuple[str, ...]  # active R moves, ascending UTF-8 byte order
    c: tuple[str, ...]         # oldest first
    t: int

    def state_bytes(self) -> bytes:
        return state_bytes(self.actor_class, self.r_sorted, self.c)

    def digest(self) -> bytes:
        return sha3(self.state_bytes())

    def r_set(self) -> frozenset[str]:
        return frozenset(self.r_sorted)


class SessionState:
    """State of one session (`sid`), §7.

    Time must be non-decreasing per session; a regression is treated as an
    internal error (fail-closed) rather than silently accepted.
    """

    __slots__ = ("actor_class", "params", "_r", "_c", "denied_count", "terminated", "_t_last")

    def __init__(self, actor_class: str, params: StateParams = DEFAULT_PARAMS) -> None:
        self.actor_class = check_actor_class(actor_class)  # fixed for the session (§4.3)
        self.params = params
        self._r: dict[str, int] = {}
        self._c: list[str] = []
        self.denied_count = 0
        self.terminated = False
        self._t_last = 0

    # -- time ---------------------------------------------------------------
    def _advance(self, t: int) -> int:
        t = _check_time(t)
        if t < self._t_last:
            raise ShafError("E_INTERNAL", "session time moved backwards")
        self._t_last = t
        return t

    # -- §7 rules -----------------------------------------------------------
    def expire(self, t: int) -> None:
        """Remove inactive R entries: active iff t - last_seen < TTL_R."""
        t = self._advance(t)
        ttl = self.params.ttl_r_ms
        dead = [m for m, seen in self._r.items() if t - seen >= ttl]
        for m in dead:
            del self._r[m]

    def snapshot(self, t: int) -> FrozenState:
        """Expire at `t`, then return the state (this is S_before in §8.1 step 3)."""
        self.expire(t)
        return FrozenState(self.actor_class,
                           tuple(sorted(self._r, key=utf8)),
                           tuple(self._c), t)

    def apply(self, move: str, tier: str, t: int) -> None:
        """Apply an accepted move at `t` (§7 Insertion / Overflow / Window).

        The engine calls this only on PASS and on release (§7, last rule).
        """
        check_move(move)
        check_tier(tier)
        self.expire(t)
        if tier == "T0":
            self._r[move] = t
            while len(self._r) > self.params.max_r:
                victim = min(self._r.items(), key=lambda kv: (kv[1], utf8(kv[0])))[0]
                del self._r[victim]
        else:
            self._c.append(move)
            excess = len(self._c) - self.params.w
            if excess > 0:
                del self._c[:excess]

    # -- read-only helpers ----------------------------------------------------
    def last_seen(self, move: str) -> int | None:
        return self._r.get(move)

    def r_items(self) -> dict[str, int]:
        """Copy of R including entries not yet expired (no expiry is applied)."""
        return dict(self._r)

    def c_items(self) -> tuple[str, ...]:
        return tuple(self._c)
