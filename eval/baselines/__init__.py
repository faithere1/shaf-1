"""Baseline decision methods for the evaluation.

Each baseline sees the same mapped event stream as SHAF-1 (actor, move, tier).
A baseline returns `needs_approval` for an event; a request a baseline would
deny outright is handled by the caller (static RBAC permission tables).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Hashable

__all__ = ["NGram", "stepup_needs_approval", "STATIC_RBAC_NEVER_FLAGS"]

#: Static RBAC grants whatever the role table allows; it never asks for approval.
STATIC_RBAC_NEVER_FLAGS = False


def stepup_needs_approval(tier: str) -> bool:
    """Step-up on every critical request: every T1 and T2 event needs an approval."""
    return tier != "T0"


class NGram:
    """Forrest-style sequence model (S. Forrest et al., "A Sense of Self for Unix
    Processes", 1996): the set of length-n windows of moves seen per key during
    training. At test time an event is anomalous if the window ending at it was
    never seen for that key. Sequences start with n-1 "^" padding symbols, and a
    new sequence starts for every new `seq_key` (here: user-day / actor-day)."""

    PAD = "^"

    def __init__(self, n: int = 3) -> None:
        if n < 1:
            raise ValueError("n")
        self.n = n
        self.db: dict[Hashable, set[tuple[str, ...]]] = defaultdict(set)
        self._cur: dict[Hashable, tuple[str, ...]] = {}

    def _window(self, seq_key: Hashable, move: str) -> tuple[str, ...]:
        w = (self._cur.get(seq_key, (self.PAD,) * (self.n - 1)) + (move,))[-self.n:]
        self._cur[seq_key] = w
        return w

    def train(self, key: Hashable, seq_key: Hashable, move: str) -> None:
        self.db[key].add(self._window(seq_key, move))

    def anomalous(self, key: Hashable, seq_key: Hashable, move: str) -> bool:
        return self._window(seq_key, move) not in self.db.get(key, ())

    def reset_sequences(self) -> None:
        self._cur.clear()
