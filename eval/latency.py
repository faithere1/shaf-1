"""Latency and memory.

Two measurements, each over N decisions (default 100 000):

  engine   `Engine.decide` alone, in-process (no HTTP), ENFORCE mode when a secure
           signature backend is installed (§12), else TEST (identical procedure).
  gateway  End to end over HTTP: client process -> SHAF-1 sentry (adapters/http_gateway.py,
           proxy mode, ENFORCE, real ML-DSA-65/Ed25519 keys from adapters/demo.init_demo)
           -> stub backend. The same client against the backend directly gives the
           HTTP-stack baseline, so the sentry's added latency can be read off.

Workload (both): round-robin over four request kinds:
  T0_health (PASS), T0_git_read (PASS), T1_book_hit (PASS via a book entry),
  T2_hold (HOLD, challenge created; never approved here).
Memory: engine — RSS before/after and tracemalloc current/peak in a separate run;
gateway — sentry process RSS before/after the run (ps).

Every number comes from this run.
Usage: .venv/bin/python -I eval/latency.py [--n 100000] [--sessions 1000] [--skip-gateway]
"""

from __future__ import annotations

import argparse
import gc
import http.client
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import tracemalloc

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import canonical as cn  # noqa: E402
from core.book import Book, BookEntry  # noqa: E402
from core.engine import Engine, Request  # noqa: E402
from core.oob import SignatureVerifier  # noqa: E402
from core.routes import parse_routes  # noqa: E402
from eval.common import (command_line, hardware, md_table, rss_bytes, summary,  # noqa: E402
                         utc_now, write_result)

WALLET_BODY = {"chain": "eth", "from": "hot_1", "to": "0x02", "amount": "1", "nonce": 7,
               "tx_type": "transfer"}
DEPLOY_BODY = {"image": "registry.test/app:1", "digest": "sha256:00"}

# kind -> (method, target, json body or None, expected decision)
ENGINE_KINDS = {
    "T0_health": ("GET", "/api/v1/health", None, "PASS"),
    "T0_git_read": ("GET", "/api/v1/repos/core/files?ref=main", None, "PASS"),
    "T1_book_hit": ("POST", "/api/v1/deploy/staging", DEPLOY_BODY, "PASS"),
    "T2_hold": ("POST", "/api/v1/wallet/sign", WALLET_BODY, "HOLD"),
}
# The demo book (adapters/demo.py) permits data:prod_db:read after app:git:read.
GATEWAY_KINDS = {
    "T0_health": ("GET", "/api/v1/health", None, "PASS"),
    "T0_git_read": ("GET", "/api/v1/repos/core/files", None, "PASS"),
    "T1_book_hit": ("GET", "/api/v1/db/prod/rows?table=orders&limit=10", None, "PASS"),
    "T2_hold": ("POST", "/api/v1/wallet/sign", WALLET_BODY, "HOLD"),
}


# ---------------------------------------------------------------------------
# Engine only
# ---------------------------------------------------------------------------

def make_engine() -> tuple[Engine, str]:
    routes = parse_routes((ROOT / "adapters" / "routes.example.json").read_bytes())
    book = Book.from_entries([BookEntry("bk_bench_deploy", "ops", "app:ci:deploy", (),
                                        frozenset({"app:git:read"}), frozenset())])
    mode = "ENFORCE" if SignatureVerifier().secure() else "TEST"
    return Engine(routes=routes, book=book, mode=mode), mode


def engine_requests(n: int, sessions: list[bytes]) -> list[tuple[str, Request]]:
    names = list(ENGINE_KINDS)
    out = []
    for i in range(n):
        kind = names[i % len(names)]
        m, target, body, _ = ENGINE_KINDS[kind]
        raw = json.dumps(body).encode() if body is not None else b""
        out.append((kind, Request(sessions[(i // len(names)) % len(sessions)], "ops", m, target,
                                  "application/json" if body is not None else None, raw,
                                  None, "TEST_ONLY_bench")))
    return out


def engine_run(n: int, n_sessions: int, warmup: int, traced: bool) -> dict:
    gc.collect()
    rss0 = rss_bytes()
    if traced:
        tracemalloc.start()
    eng, mode = make_engine()
    sessions = [cn.sid("https://idp.bench.invalid", f"TEST_ONLY_s{i}") for i in range(n_sessions)]
    t = 0
    for s in sessions:   # git read first: makes the book entry's r_require hold
        assert eng.decide(Request(s, "ops", "GET", "/api/v1/repos/core/files"), t).decision == "PASS"
        t += 1
    reqs = engine_requests(warmup + n, sessions)
    for _, r in reqs[:warmup]:
        eng.decide(r, t)
        t += 1
    lat: dict[str, list[int]] = {k: [] for k in ENGINE_KINDS}
    wrong = 0
    clock = time.perf_counter_ns
    w0 = time.perf_counter()
    for kind, r in reqs[warmup:]:
        a = clock()
        d = eng.decide(r, t)
        lat[kind].append(clock() - a)
        wrong += d.decision != ENGINE_KINDS[kind][3]
        t += 1
    wall = time.perf_counter() - w0
    out = {"engine_mode": mode, "wrong_decisions": wrong, "wall_s": round(wall, 3),
           "decisions_per_s": round(n / wall)}
    if traced:
        cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        out.update({"tracemalloc_current_bytes": cur, "tracemalloc_peak_bytes": peak})
    else:
        allv = [x for v in lat.values() for x in v]
        out["all"] = summary(allv)
        out["per_kind"] = {k: summary(v) for k, v in lat.items()}
    out["rss_before_bytes"], out["rss_after_bytes"] = rss0, rss_bytes()
    # live state held by the engine at the end (for the memory figures)
    out["sessions"], out["open_challenges"] = eng.store.counts()
    del eng, reqs
    return out


# ---------------------------------------------------------------------------
# Gateway end to end
# ---------------------------------------------------------------------------

def serve(d: str) -> int:
    """Child process: stub backend + sentry. Speaks a line protocol on stdin/stdout."""
    import collections
    import logging
    from adapters.demo import Backend, init_demo
    from adapters.http_gateway import Gateway, load_gateway

    logging.basicConfig(level=logging.INFO, format="%(message)s",
                        filename=os.path.join(d, "sentry.log"))
    backend = Backend(("127.0.0.1", 0))
    backend.received = collections.deque(maxlen=1)   # do not accumulate request copies
    bh, bp = backend.address
    init_demo(d, listen="127.0.0.1:0", approval_listen="127.0.0.1:0",
              upstream=f"http://{bh}:{bp}")
    cfg = load_gateway(os.path.join(d, "gateway.json"))
    gw = Gateway(cfg).start()
    ch, cp = gw.client_address
    print(json.dumps({"gateway": [ch, cp], "backend": [bh, bp], "pid": os.getpid(),
                      "engine_mode": cfg.engine.mode,
                      "approver_alg": json.loads(open(os.path.join(d, "approvers.json"), "rb")
                                                 .read())["approvers"][0]["alg"]}), flush=True)
    for line in sys.stdin:
        if line.strip() == "quit":
            break
    gw.stop()
    backend.stop()
    return 0


def http_loop(addr: tuple[str, int], kinds: dict, creds: list[str | None], n: int,
              warmup: int, check: bool, check_mode: bool = False) -> dict:
    """`check_mode`: send each request as an nginx auth_request subrequest to /shaf/check
    (original method/URI/length in X-Original-* headers, body forwarded), no upstream."""
    conn = http.client.HTTPConnection(addr[0], addr[1], timeout=30)
    names = list(kinds)
    lat: dict[str, list[int]] = {k: [] for k in kinds}
    wrong = statuses = 0
    reconnects = 0
    status_counts: dict[str, int] = {}
    clock = time.perf_counter_ns
    bodies = {k: (json.dumps(v[2]).encode() if v[2] is not None else None) for k, v in kinds.items()}
    w0 = None
    for i in range(warmup + n):
        if i == warmup:
            w0 = time.perf_counter()
        kind = names[i % len(names)]
        m, target, _, expect = kinds[kind]
        hdr = {}
        cred = creds[(i // len(names)) % len(creds)]
        if cred:
            hdr["Authorization"] = f"Bearer {cred}"
        if bodies[kind] is not None:
            hdr["Content-Type"] = "application/json"
        if check_mode:
            hdr.update({"X-Original-Method": m, "X-Original-URI": target,
                        "X-Original-Content-Length": str(len(bodies[kind] or b""))})
            m, target = "POST", "/shaf/check"
        a = clock()
        try:
            conn.request(m, target, body=bodies[kind], headers=hdr)
            r = conn.getresponse()
            r.read()
        except (http.client.HTTPException, OSError):
            reconnects += 1
            conn.close()
            conn = http.client.HTTPConnection(addr[0], addr[1], timeout=30)
            conn.request(m, target, body=bodies[kind], headers=hdr)
            r = conn.getresponse()
            r.read()
        b = clock()
        if i >= warmup:
            lat[kind].append(b - a)
            if check:
                wrong += r.getheader("X-SHAF-Decision") != expect
            statuses += r.status >= 500
            status_counts[str(r.status)] = status_counts.get(str(r.status), 0) + 1
        if r.getheader("Connection", "").lower() == "close":
            conn.close()
            conn = http.client.HTTPConnection(addr[0], addr[1], timeout=30)
    wall = time.perf_counter() - w0
    conn.close()
    allv = [x for v in lat.values() for x in v]
    return {"all": summary(allv), "per_kind": {k: summary(v) for k, v in lat.items()},
            "wrong_decisions": wrong if check else None, "http_5xx": statuses,
            "status_counts": dict(sorted(status_counts.items())),
            "reconnects": reconnects, "wall_s": round(wall, 3),
            "requests_per_s": round(n / wall)}


def gateway_run(n: int, warmup: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="shaf_lat_") as d:
        p = subprocess.Popen([sys.executable, "-I", str(pathlib.Path(__file__).resolve()),
                              "--serve", d], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             text=True, cwd=str(ROOT))
        try:
            line = p.stdout.readline()
            while line and not line.startswith("{"):   # liboqs-python prints a notice
                line = p.stdout.readline()
            info = json.loads(line)
            creds_all = json.loads(open(os.path.join(d, "client_credentials.json")).read())
            creds = [creds_all["alice"], creds_all["bob"]]
            gw, be = tuple(info["gateway"]), tuple(info["backend"])
            # each identity reads a repo first so the book entry's r_require holds
            for c in creds:
                http_loop(gw, {"g": GATEWAY_KINDS["T0_git_read"]}, [c], 1, 0, True)
            rss0 = rss_bytes(info["pid"])
            direct = http_loop(be, GATEWAY_KINDS, [None], n, warmup, False)
            rss_mid = rss_bytes(info["pid"])
            sentry = http_loop(gw, GATEWAY_KINDS, creds, n, warmup, True)
            rss1 = rss_bytes(info["pid"])
            time.sleep(0)   # check mode needs no upstream connection
            check = http_loop(gw, GATEWAY_KINDS, creds, n, warmup, True, check_mode=True)
            rss2 = rss_bytes(info["pid"])
            log_bytes = os.path.getsize(os.path.join(d, "sentry.log"))
        finally:
            try:
                p.stdin.write("quit\n")
                p.stdin.flush()
            except Exception:
                pass
            p.wait(timeout=30)
    added = {q: round(sentry["all"][q] - direct["all"][q], 2)
             for q in ("p50_us", "p95_us", "p99_us", "mean_us")}
    return {"engine_mode": info["engine_mode"], "approver_alg": info["approver_alg"],
            "direct_backend": direct, "through_sentry": sentry, "sentry_added_us": added,
            "check_mode": check, "sentry_rss_after_check_bytes": rss2,
            "sentry_rss_before_bytes": rss0, "sentry_rss_after_direct_bytes": rss_mid,
            "sentry_rss_after_bytes": rss1, "sentry_log_bytes": log_bytes}


# ---------------------------------------------------------------------------

def mib(x: int) -> float:
    return round(x / 1048576, 1)


def to_md(res: dict) -> str:
    hw = res["hardware"]
    p = res["params"]
    L = ["# Latency and memory (`eval/latency.py`)", "",
         f"Generated {res['generated_utc']} by `{res['command']}`.", "",
         f"Hardware: {hw['cpu']} ({hw['machine']}, {hw['logical_cpus']} logical CPUs), "
         f"{hw['os']}, {hw['implementation']} {hw['python']}; libraries: "
         + ", ".join(f"{k} {v}" for k, v in hw["libraries"].items()) + ".", "",
         f"Workload: {p['n']} measured decisions (+{p['warmup']} warm-up), round-robin over "
         f"{', '.join(p['kinds'])}. Latencies in µs.", ""]
    rows = []
    e = res["engine"]
    rows.append(["Engine only (`Engine.decide`, " + e["engine_mode"] + ")", e["all"]["n"],
                 e["all"]["p50_us"], e["all"]["p95_us"], e["all"]["p99_us"],
                 e["all"]["p999_us"], e["all"]["max_us"], e["decisions_per_s"]])
    for k, s in e["per_kind"].items():
        rows.append([f"  engine: {k}", s["n"], s["p50_us"], s["p95_us"], s["p99_us"],
                     s["p999_us"], s["max_us"], None])
    g = res.get("gateway")
    if g:
        for label, key in (("HTTP direct to stub backend (baseline)", "direct_backend"),
                           (f"HTTP through SHAF-1 sentry ({g['engine_mode']}, proxy mode)",
                            "through_sentry"),
                           (f"HTTP to SHAF-1 `/shaf/check` ({g['engine_mode']}, auth_request "
                            "mode, no upstream)", "check_mode")):
            s = g[key]
            rows.append([label, s["all"]["n"], s["all"]["p50_us"], s["all"]["p95_us"],
                         s["all"]["p99_us"], s["all"]["p999_us"], s["all"]["max_us"],
                         s["requests_per_s"]])
        for key, tag in (("through_sentry", "proxy"), ("check_mode", "check")):
            for k, s in g[key]["per_kind"].items():
                rows.append([f"  {tag}: {k}", s["n"], s["p50_us"], s["p95_us"], s["p99_us"],
                             s["p999_us"], s["max_us"], None])
    L += md_table(["Measurement", "n", "p50", "p95", "p99", "p99.9", "max", "per s"], rows)
    L += ["", f"Engine: wrong decisions {e['wrong_decisions']}; open challenges at the end "
          f"{e['open_challenges']}; sessions {e['sessions']}.", ""]
    m = res["engine_memory"]
    L += ["## Memory", "",
          f"- Engine (separate traced run, same workload): tracemalloc peak "
          f"{mib(m['tracemalloc_peak_bytes'])} MiB, current at end "
          f"{mib(m['tracemalloc_current_bytes'])} MiB, holding {m['sessions']} sessions and "
          f"{m['open_challenges']} open challenges.",
          f"- Engine timing run: process RSS {mib(e['rss_before_bytes'])} → "
          f"{mib(e['rss_after_bytes'])} MiB."]
    if g:
        L += [f"- Sentry process RSS: {mib(g['sentry_rss_before_bytes'])} MiB before, "
              f"{mib(g['sentry_rss_after_bytes'])} MiB after {p['n']} sentry requests "
              f"(includes the in-process stub backend); JSON decision log "
              f"{mib(g['sentry_log_bytes'])} MiB.",
              "", "## Sentry overhead", "",
              f"Added by the sentry over the direct HTTP baseline: p50 "
              f"{g['sentry_added_us']['p50_us']} µs, p95 {g['sentry_added_us']['p95_us']} µs, "
              f"p99 {g['sentry_added_us']['p99_us']} µs. Wrong decisions through the sentry: "
              f"{g['through_sentry']['wrong_decisions']}; HTTP 5xx: "
              f"{g['through_sentry']['http_5xx']}; reconnects: "
              f"{g['through_sentry']['reconnects']}. Approver key profile: {g['approver_alg']}.",
              "", "HTTP status counts — direct: "
              f"{g['direct_backend']['status_counts']}; proxy: "
              f"{g['through_sentry']['status_counts']}; check: "
              f"{g['check_mode']['status_counts']} (check mode answers HOLD with 401). "
              f"Wrong decisions in check mode: {g['check_mode']['wrong_decisions']}.",
              "", "In proxy mode the sentry reuses idle upstream keep-alive connections (pool; "
              "an earlier version opened one per request) and serialises "
              "engine calls with one lock; the client is a single "
              "sequential keep-alive connection in a separate process."]
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100_000)
    ap.add_argument("--warmup", type=int, default=5_000)
    ap.add_argument("--sessions", type=int, default=1000)
    ap.add_argument("--skip-gateway", action="store_true")
    ap.add_argument("--serve", help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.serve:
        return serve(a.serve)
    res = {"params": {"n": a.n, "warmup": a.warmup, "sessions": a.sessions,
                      "kinds": list(ENGINE_KINDS), "time_step_ms_engine": 1}}
    res["engine"] = engine_run(a.n, a.sessions, a.warmup, traced=False)
    res["engine_memory"] = engine_run(a.n, a.sessions, a.warmup, traced=True)
    if not a.skip_gateway:
        res["gateway"] = gateway_run(a.n, a.warmup)
    res["hardware"] = hardware()
    res["generated_utc"] = utc_now()
    res["command"] = command_line("eval/latency.py")
    ok = res["engine"]["wrong_decisions"] == 0 and (
        a.skip_gateway or (res["gateway"]["through_sentry"]["wrong_decisions"] == 0
                           and res["gateway"]["check_mode"]["wrong_decisions"] == 0))
    res["all_decisions_as_expected"] = ok
    print(write_result("latency", res, to_md))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
