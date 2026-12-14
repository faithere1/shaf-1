"""Opening-book candidate builder from a SHADOW decision log (spec §10.4).

Input: JSON lines, one record per decision, as the sentry logs them
(adapters/http_gateway.py `Sentry.log_decision`) plus two fields the builder
needs (the gateway log carries both):

  t     integer monotonic time in ms (orders events, gives the day)
  user  pseudonymous user identifier (distinct-user support)
  day   optional integer day index; default t // 86 400 000
  obo_sid, obo_actor_class, obo_user   for a delegated request (§8.6): the
        represented user's session, class and identifier. The builder feeds the
        same move into that session too (both sessions are checked and updated),
        and `user` of a delegated record should be the represented user.

Other fields used: ev ("decision"), sid, actor_class, move, tier. Records with
ev != "decision" or without a move/tier (e.g. path or grammar DROPs) are skipped.
Decision-level DROPs (Novelty Budget, Burst Guard, terminated session) are kept:
in SHADOW the gateway passed those requests, so they are observed traffic.

The builder reconstructs each session's R and C with core.state.SessionState
as if every logged move had been applied (SHADOW learning assumes the
observed traffic is legitimate; this is the SHADOW-poisoning risk). For
every T1 event it counts the pattern (actor_class, move, last k moves of C)
with k = --prefix-len (fewer if C is shorter). A pattern becomes a candidate
entry if it was seen for >= --min-users distinct users on >= --min-days
distinct days (§10.4 defaults 3 and 5; one session can never create an entry).
r_require is empty by default; --r-require intersection sets it to the T0
moves active in R at every supporting occurrence. r_forbid is always empty.

Output: a candidate opening_book.json (unsigned, for human review), a JSON
summary, and, with --previous, a diff of entry ids. Signing is a separate,
human step (--sign uses adapters/signing.py with a private key file).

Usage:
  python -I tools/book_build.py LOG.jsonl --out opening_book.json --added-by NAME \
      [--min-users 3] [--min-days 5] [--prefix-len 0] [--w 4] [--ttl-r-ms 1800000] \
      [--r-require none|intersection] [--previous OLD.json] [--summary S.json] \
      [--added-at 2026-12-12T00:00:00Z] [--sign KEYFILE --sig-out opening_book.sig]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import time
from typing import Any, Iterable, Iterator, Mapping

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.canonical import ShafError, check_actor_class, check_move, lp  # noqa: E402
from core.state import SessionState, StateParams  # noqa: E402

__all__ = ["BookBuilder", "build_book", "read_log", "DAY_MS"]

DAY_MS = 86_400_000


def read_log(paths: Iterable[str]) -> Iterator[dict[str, Any]]:
    for p in paths:
        with open(p, "rb") as f:
            for line in f:
                line = line.strip()
                if line:
                    yield json.loads(line)


class BookBuilder:
    """Streaming builder: feed records in time order, then call entries()."""

    def __init__(self, *, w: int = 4, ttl_r_ms: int = 1_800_000, max_r: int = 64,
                 prefix_len: int = 0, r_require: str = "none") -> None:
        if not 0 <= prefix_len <= w:
            raise ValueError("prefix_len must be in 0..W")
        if r_require not in ("none", "intersection"):
            raise ValueError("r_require")
        self.sp = StateParams(w=w, ttl_r_ms=ttl_r_ms, max_r=max_r)
        self.prefix_len = prefix_len
        self.r_mode = r_require
        self._sessions: dict[str, SessionState] = {}
        # pattern -> [set(users), set(days), R-intersection or None, occurrences]
        self._pat: dict[tuple[str, str, tuple[str, ...]], list[Any]] = {}
        self.records = self.used = self.skipped = 0
        self._last_t: int | None = None

    def feed(self, rec: Mapping[str, Any]) -> None:
        self.records += 1
        if rec.get("obo_sid"):
            self._feed(rec)
            self._feed({**rec, "sid": rec["obo_sid"], "actor_class": rec.get("obo_actor_class"),
                        "user": rec.get("obo_user", rec.get("user")), "obo_sid": None})
            return
        self._feed(rec)

    def _feed(self, rec: Mapping[str, Any]) -> None:
        if rec.get("ev", "decision") != "decision" or not rec.get("move") or \
                rec.get("tier") not in ("T0", "T1", "T2"):
            self.skipped += 1
            return
        t, sid, ac, move = int(rec["t"]), str(rec["sid"]), rec.get("actor_class"), rec["move"]
        try:
            check_actor_class(ac)
            check_move(move)
        except ShafError:
            self.skipped += 1
            return
        if self._last_t is not None and t < self._last_t:
            raise ValueError("log records must be in non-decreasing time order")
        self._last_t = t
        st = self._sessions.get(sid)
        if st is None:
            st = self._sessions[sid] = SessionState(ac, self.sp)
        snap = st.snapshot(t)
        tier = rec["tier"]
        if tier == "T1":
            c = snap.c
            k = min(self.prefix_len, len(c))
            prefix = tuple(c[len(c) - k:]) if k else ()
            key = (ac, move, prefix)
            day = int(rec["day"]) if rec.get("day") is not None else t // DAY_MS
            r_now = snap.r_set() if self.r_mode == "intersection" else None
            p = self._pat.get(key)
            if p is None:
                self._pat[key] = [{str(rec.get("user", sid))}, {day}, r_now, 1]
            else:
                p[0].add(str(rec.get("user", sid)))
                p[1].add(day)
                if r_now is not None:
                    p[2] = p[2] & r_now
                p[3] += 1
        st.apply(move, tier, t)
        self.used += 1

    def end_session(self, sid: str) -> None:
        """Optional: drop a finished session's state (memory)."""
        self._sessions.pop(sid, None)

    def entries(self, *, min_users: int = 3, min_days: int = 5, added_by: str,
                added_at: str) -> list[dict[str, Any]]:
        out = []
        for (ac, move, prefix), (users, days, r_int, _) in self._pat.items():
            if len(users) < min_users or len(days) < min_days:
                continue
            out.append({
                "id": entry_id(ac, move, prefix),
                "actor_class": ac, "move": move, "c_prefix": list(prefix),
                "r_require": sorted(r_int) if r_int else [], "r_forbid": [],
                "support": {"distinct_users": len(users), "distinct_days": len(days)},
                "added_by": added_by, "added_at": added_at})
        out.sort(key=lambda e: (e["actor_class"], e["move"], e["c_prefix"]))
        return out

    def stats(self) -> dict[str, Any]:
        return {"records": self.records, "used": self.used, "skipped": self.skipped,
                "sessions": len(self._sessions), "t1_patterns": len(self._pat)}


def entry_id(ac: str, move: str, prefix: tuple[str, ...]) -> str:
    """Deterministic id: same pattern -> same id across rebuilds (stable diffs)."""
    h = hashlib.sha3_256(lp(ac) + lp(move) + b"".join(lp(m) for m in prefix)).hexdigest()
    return "bk_" + h[:16]


def build_book(records: Iterable[Mapping[str, Any]], *, version: int = 1, added_by: str,
               added_at: str, min_users: int = 3, min_days: int = 5, **kw: Any
               ) -> tuple[dict[str, Any], dict[str, Any]]:
    b = BookBuilder(**kw)
    for r in records:
        b.feed(r)
    entries = b.entries(min_users=min_users, min_days=min_days, added_by=added_by,
                        added_at=added_at)
    return {"version": version, "entries": entries}, b.stats()


def book_bytes(book: Mapping[str, Any]) -> bytes:
    return (json.dumps(book, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("logs", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--added-by", required=True)
    ap.add_argument("--added-at", default=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    ap.add_argument("--version", type=int)
    ap.add_argument("--min-users", type=int, default=3)
    ap.add_argument("--min-days", type=int, default=5)
    ap.add_argument("--prefix-len", type=int, default=0)
    ap.add_argument("--w", type=int, default=4)
    ap.add_argument("--ttl-r-ms", type=int, default=1_800_000)
    ap.add_argument("--r-require", choices=("none", "intersection"), default="none")
    ap.add_argument("--previous")
    ap.add_argument("--summary")
    ap.add_argument("--sign", help="private key file (adapters/signing.py format)")
    ap.add_argument("--sig-out")
    a = ap.parse_args(argv)
    prev = None
    if a.previous:
        prev = json.loads(pathlib.Path(a.previous).read_bytes())
    version = a.version or ((int(prev["version"]) + 1) if prev else 1)
    book, stats = build_book(read_log(a.logs), version=version, added_by=a.added_by,
                             added_at=a.added_at, min_users=a.min_users, min_days=a.min_days,
                             w=a.w, ttl_r_ms=a.ttl_r_ms, prefix_len=a.prefix_len,
                             r_require=a.r_require)
    data = book_bytes(book)
    pathlib.Path(a.out).write_bytes(data)
    summary: dict[str, Any] = {"entries": len(book["entries"]), "version": version,
                               "params": {"min_users": a.min_users, "min_days": a.min_days,
                                          "prefix_len": a.prefix_len, "w": a.w,
                                          "ttl_r_ms": a.ttl_r_ms, "r_require": a.r_require},
                               **stats}
    if prev is not None:
        old, new = {e["id"] for e in prev["entries"]}, {e["id"] for e in book["entries"]}
        summary["diff"] = {"added": sorted(new - old), "removed": sorted(old - new),
                           "kept": len(new & old)}
    if a.sign:
        from adapters import signing
        kp, _ = signing.read_private(a.sign)
        sig = signing.sign_config(kp, "BOOKSIG", data)
        pathlib.Path(a.sig_out or (a.out.rsplit(".", 1)[0] + ".sig")).write_bytes(sig)
        summary["signed_with_kid"] = kp.kid
    if a.summary:
        pathlib.Path(a.summary).write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "diff"} |
                     ({"diff_added": len(summary["diff"]["added"]),
                       "diff_removed": len(summary["diff"]["removed"])}
                      if "diff" in summary else {})))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
