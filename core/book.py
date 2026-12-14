"""SHAF-1 v0.1 opening book: loading, signature check, index, match (spec §10).

The book is a signed list of permitted T1 transition patterns. It is loaded
atomically (§10.2, §13.3): any error rejects the whole file. Lookup computes at
most W+1 book keys (§9.3) and checks r_require / r_forbid on S_before (§10.3).

Standard library only. No I/O: the caller passes file bytes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from core.canonical import ShafError, book_key, check_actor_class, check_move, parse_ijson
from core.routes import ConfigVerifier, RouteTable, verify_config

__all__ = ["BookEntry", "Book", "LookupResult", "parse_book", "load_book"]

_TOP_MEMBERS = frozenset({"version", "entries"})
_ENTRY_MEMBERS = frozenset({"id", "actor_class", "move", "c_prefix", "r_require", "r_forbid",
                            "support", "added_by", "added_at"})
_SUPPORT_MEMBERS = frozenset({"distinct_users", "distinct_days"})


@dataclass(frozen=True)
class BookEntry:
    id: str
    actor_class: str
    move: str
    c_prefix: tuple[str, ...]
    r_require: frozenset[str]
    r_forbid: frozenset[str]


@dataclass(frozen=True)
class LookupResult:
    entry_id: str | None                 # matching book_entry_id, or None
    keys: tuple[bytes, ...]              # the keys looked up, k = 0 .. min(W, |C|)
    near: tuple[str, ...] = ()           # entries under these keys whose R conditions failed


@dataclass(frozen=True)
class Book:
    version: int
    entries: tuple[BookEntry, ...]
    _index: Mapping[bytes, tuple[BookEntry, ...]] = field(repr=False, compare=False,
                                                          default_factory=dict)

    @classmethod
    def from_entries(cls, entries: Iterable[BookEntry], version: int = 1) -> "Book":
        """Build the index. Validation is the loader's job (parse_book)."""
        entries = tuple(entries)
        index: dict[bytes, list[BookEntry]] = {}
        for e in entries:  # book order is kept inside each key
            index.setdefault(book_key(e.actor_class, e.move, e.c_prefix), []).append(e)
        return cls(version, entries, {k: tuple(v) for k, v in index.items()})

    def ids(self) -> list[str]:
        return [e.id for e in self.entries]

    def lookup(self, actor_class: str, move: str, r_active: Iterable[str],
               c: Iterable[str], w: int) -> LookupResult:
        """§10.3 on S_before: increasing k, then book order; first full match wins."""
        r = frozenset(r_active)
        c = tuple(c)
        keys: list[bytes] = []
        near: list[str] = []
        found: str | None = None
        for k in range(0, min(w, len(c)) + 1):
            key = book_key(actor_class, move, c[len(c) - k:] if k else ())
            keys.append(key)
            for e in self._index.get(key, ()):
                if e.r_require <= r and not (e.r_forbid & r):
                    if found is None:
                        found = e.id
                elif found is None:
                    near.append(e.id)
        return LookupResult(found, tuple(keys), tuple(near) if found is None else ())


def _invalid(detail: str) -> ShafError:
    return ShafError("E_BOOK_INVALID", detail)


def _move_list(v: Any) -> list:
    if not isinstance(v, list):
        raise _invalid("expected a list of moves")
    return v


def _nonneg_int(v: Any) -> bool:
    return isinstance(v, float) and not isinstance(v, bool) and v.is_integer() and v >= 0


def parse_book(file_bytes: bytes, move_tiers: Mapping[str, Iterable[str]], w: int) -> Book:
    """Validate opening_book.json (§10.1, §10.2) without the signature check.

    `move_tiers` maps each move to the tiers assigned to it by the loaded
    routes (RouteTable.move_tiers()). Checks run in the order of §10.2, each
    over the whole book: structure, grammar, T2 entries, T1 / window.
    """
    try:
        doc = parse_ijson(bytes(file_bytes))
    except ShafError:
        raise _invalid("not I-JSON") from None
    # 1. structure, members, unique ids -> E_BOOK_INVALID
    if not isinstance(doc, dict) or set(doc) != _TOP_MEMBERS:
        raise _invalid("top-level members")
    v = doc["version"]
    if not _nonneg_int(v) or v < 1:
        raise _invalid("version")
    if not isinstance(doc["entries"], list):
        raise _invalid("entries is not a list")
    ids: set[str] = set()
    raw = doc["entries"]
    for e in raw:
        if not isinstance(e, dict) or set(e) != _ENTRY_MEMBERS:
            raise _invalid("entry members")
        if not isinstance(e["id"], str) or e["id"] == "" or e["id"] in ids:
            raise _invalid("entry id missing or duplicate")
        ids.add(e["id"])
        for name in ("c_prefix", "r_require", "r_forbid"):
            _move_list(e[name])
        s = e["support"]
        if not isinstance(s, dict) or set(s) != _SUPPORT_MEMBERS or \
                not all(_nonneg_int(s[k]) for k in _SUPPORT_MEMBERS):
            raise _invalid("support")
        if not isinstance(e["added_by"], str) or not isinstance(e["added_at"], str):
            raise _invalid("added_by / added_at")
    # 2. grammar -> E_GRAMMAR
    for e in raw:
        check_actor_class(e["actor_class"])
        for m in [e["move"], *e["c_prefix"], *e["r_require"], *e["r_forbid"]]:
            check_move(m)
    # 3. a move assigned T2 by any route -> E_BOOK_T2_ENTRY
    tiers = {m: frozenset(t) for m, t in move_tiers.items()}
    for e in raw:
        if "T2" in tiers.get(e["move"], ()):
            raise ShafError("E_BOOK_T2_ENTRY", e["id"])
    # 4. move not assigned T1 by some route, or len(c_prefix) > W -> E_BOOK_INVALID
    for e in raw:
        if "T1" not in tiers.get(e["move"], ()):
            raise _invalid(f"{e['id']}: move is not a T1 move")
        if len(e["c_prefix"]) > w:
            raise _invalid(f"{e['id']}: c_prefix longer than W")
    entries = [BookEntry(e["id"], e["actor_class"], e["move"], tuple(e["c_prefix"]),
                         frozenset(e["r_require"]), frozenset(e["r_forbid"])) for e in raw]
    return Book.from_entries(entries, int(v))


def load_book(file_bytes: bytes, sig_file: bytes | None, verifier: ConfigVerifier | None,
              routes: RouteTable | None, w: int) -> Book:
    """§10.2: signature first, then content. Raises ShafError; never a partial book.

    Without loaded routes no move is known to be T1, so no book can load.
    """
    verify_config("BOOKSIG", file_bytes, sig_file, verifier)
    return parse_book(file_bytes, routes.move_tiers() if routes is not None else {}, w)
