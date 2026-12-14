"""SHAF-1 v0.1 state store: sessions and challenges.

`StateStore` is the interface the engine uses; `MemoryStore` is the in-process
implementation. Session objects are opaque to the store (the engine owns their
type). A store for several sentry processes would have to keep the same
semantics: atomic per-session updates and a unique `cid` per challenge.

Standard library only.
"""

from __future__ import annotations

import heapq
from typing import Any

from core.canonical import ShafError
from core.challenge import Challenge

__all__ = ["StateStore", "MemoryStore"]


class StateStore:
    """Interface. Every method may raise; the engine turns that into DROP (E_INTERNAL)."""

    def get_session(self, sid: bytes) -> Any | None:
        raise NotImplementedError

    def put_session(self, sid: bytes, session: Any) -> None:
        raise NotImplementedError

    def get_challenge(self, cid: str) -> Challenge | None:
        raise NotImplementedError

    def add_challenge(self, ch: Challenge) -> None:
        """Store a new challenge. A `cid` already present raises ShafError(E_INTERNAL)."""
        raise NotImplementedError

    def purge_challenges(self, t: int) -> int:
        """Remove every challenge with `exp <= t` (any status). Returns the count."""
        raise NotImplementedError

    def counts(self) -> tuple[int, int]:
        """(sessions, challenges) currently held."""
        raise NotImplementedError


class MemoryStore(StateStore):
    """In-memory store. Expired challenges are purged in `exp` order (heap)."""

    __slots__ = ("_sessions", "_challenges", "_exp_heap")

    def __init__(self) -> None:
        self._sessions: dict[bytes, Any] = {}
        self._challenges: dict[str, Challenge] = {}
        self._exp_heap: list[tuple[int, str]] = []

    def get_session(self, sid: bytes) -> Any | None:
        return self._sessions.get(sid)

    def put_session(self, sid: bytes, session: Any) -> None:
        if not isinstance(sid, bytes) or len(sid) != 32:
            raise ShafError("E_INTERNAL", "sid")
        self._sessions[sid] = session

    def get_challenge(self, cid: str) -> Challenge | None:
        return self._challenges.get(cid) if isinstance(cid, str) else None

    def add_challenge(self, ch: Challenge) -> None:
        if not isinstance(ch, Challenge) or not isinstance(ch.cid, str) \
                or ch.cid in self._challenges:
            raise ShafError("E_INTERNAL", "cid")
        self._challenges[ch.cid] = ch
        heapq.heappush(self._exp_heap, (ch.exp, ch.cid))

    def purge_challenges(self, t: int) -> int:
        n = 0
        h = self._exp_heap
        while h and h[0][0] <= t:
            exp, cid = heapq.heappop(h)
            ch = self._challenges.get(cid)
            if ch is not None and ch.exp == exp:
                del self._challenges[cid]
                n += 1
        return n

    def counts(self) -> tuple[int, int]:
        return len(self._sessions), len(self._challenges)
