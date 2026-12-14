"""Fast-path micro-benchmark for the SHAF-1 reference engine.

Acceptance target: fast path p99 < 1 ms and >= 20 000 decisions/s on one core.

Fast path = requests that end in PASS without a challenge: T0 routes and T1
book hits, each going through the full `Engine.decide` (path hygiene, route
matching, action_params / JCS / SHA3-256 action digest, state expiry, book
lookup, state update). A HOLD workload (T2, challenge created) is measured
for information only; it is not part of the target.

Single process, single thread (CPython runs the engine on one core).
Logical time: 1 ms per decision. Every number in the output comes from this
run; nothing is estimated.

Usage: .venv/bin/python -I eval/bench_latency.py [--n 200000] [--sessions 1000] [--out results]
(with oqs/cryptography installed the engine runs in ENFORCE; without them, in TEST)
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import pathlib
import platform
import statistics
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import canonical as cn  # noqa: E402
from core.book import Book, BookEntry  # noqa: E402
from core.engine import Engine, Request  # noqa: E402
from core.oob import SignatureVerifier  # noqa: E402
from core.routes import parse_routes  # noqa: E402

DEPLOY_BODY = b'{"image":"registry.test/app:1","digest":"sha256:00"}'
KINDS = {
    "T0_health": ("GET", "/api/v1/health", None, b""),
    "T0_git_read": ("GET", "/api/v1/repos/core/files?ref=main", None, b""),
    "T1_book_hit": ("POST", "/api/v1/deploy/staging", "application/json", DEPLOY_BODY),
}
HOLD_KIND = ("POST", "/api/v1/wallet/sign", "application/json",
             b'{"chain":"eth","from":"0x01","to":"0x02","amount":"1","nonce":7,"tx_type":"t"}')


def hardware() -> dict:
    cpu = platform.processor() or platform.machine()
    if sys.platform == "darwin":
        try:
            cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True,
                                 text=True, check=True, timeout=5).stdout.strip()
        except Exception:
            pass
    return {"cpu": cpu, "machine": platform.machine(), "os": platform.platform(),
            "logical_cpus": os.cpu_count(), "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "signature_profiles": list(SignatureVerifier().available()),
            "libraries": libraries()}


def libraries() -> dict:
    from importlib import metadata
    out = {}
    for dist in ("cryptography", "liboqs-python"):
        try:
            out[dist] = metadata.version(dist)
        except metadata.PackageNotFoundError:
            out[dist] = None
    return out


def make_engine() -> tuple[Engine, str]:
    routes = parse_routes((ROOT / "adapters" / "routes.example.json").read_bytes())
    book = Book.from_entries([BookEntry("bk_bench_deploy", "ops", "app:ci:deploy", (),
                                        frozenset({"app:git:read"}), frozenset())])
    # ENFORCE needs a secure signature backend (§12). Without oqs/cryptography the
    # engine refuses ENFORCE; TEST mode runs the identical decision procedure.
    mode = "ENFORCE" if SignatureVerifier().secure() else "TEST"
    return Engine(routes=routes, book=book, mode=mode), mode


def pct(sorted_ns: list[int], p: float) -> float:
    i = min(len(sorted_ns) - 1, max(0, int(round(p / 100.0 * len(sorted_ns))) - 1))
    return sorted_ns[i] / 1000.0  # microseconds


def summary(lat_ns: list[int]) -> dict:
    s = sorted(lat_ns)
    return {"n": len(s), "mean_us": round(statistics.fmean(s) / 1000.0, 2),
            "p50_us": round(pct(s, 50), 2), "p90_us": round(pct(s, 90), 2),
            "p99_us": round(pct(s, 99), 2), "p999_us": round(pct(s, 99.9), 2),
            "max_us": round(s[-1] / 1000.0, 2)}


def workload(n: int, sessions: list[bytes]) -> list[tuple[str, Request]]:
    names = list(KINDS)
    out = []
    for i in range(n):
        kind = names[i % len(names)]
        m, target, ctype, body = KINDS[kind]
        out.append((kind, Request(sessions[(i // len(names)) % len(sessions)], "ops", m, target,
                                  ctype, body, None, "TEST_ONLY_bench")))
    return out


def run(n: int, n_sessions: int, warmup: int) -> dict:
    eng, mode = make_engine()
    sessions = [cn.sid("https://idp.bench.invalid", f"TEST_ONLY_s{i}") for i in range(n_sessions)]
    t = 0
    for s in sessions:  # git read first: makes the T1 book entry (r_require) match
        assert eng.decide(Request(s, "ops", "GET", "/api/v1/repos/core/files"), t).decision == "PASS"
        t += 1
    reqs = workload(warmup + n, sessions)
    for _, r in reqs[:warmup]:
        eng.decide(r, t)
        t += 1

    # 1) per-decision latency
    lat: dict[str, list[int]] = {k: [] for k in KINDS}
    clock = time.perf_counter_ns
    not_pass = 0
    for kind, r in reqs[warmup:]:
        a = clock()
        d = eng.decide(r, t)
        b = clock()
        lat[kind].append(b - a)
        not_pass += d.decision != "PASS"
        t += 1

    # 2) throughput: tight loop, no per-call timer
    reqs2 = workload(n, sessions)
    w0, c0 = time.perf_counter(), time.process_time()
    for _, r in reqs2:
        eng.decide(r, t)
        t += 1
    wall, cpu = time.perf_counter() - w0, time.process_time() - c0

    # 3) HOLD path (information only): T2, one challenge per decision
    hold_n = min(n, 20000)
    hold_lat = []
    hold_not = 0
    for i in range(hold_n):
        r = Request(sessions[i % len(sessions)], "ops", *HOLD_KIND, None, "TEST_ONLY_bench")
        a = clock()
        d = eng.decide(r, t)
        hold_lat.append(clock() - a)
        hold_not += d.decision != "HOLD"
        t += 1

    all_lat = [x for v in lat.values() for x in v]
    fast = summary(all_lat)
    return {
        "engine_mode": mode,
        "gc_enabled": gc.isenabled(),
        "params": {"n": n, "warmup": warmup, "sessions": n_sessions,
                   "mix": "round-robin " + ", ".join(KINDS), "time_step_ms": 1},
        "fast_path": {**fast, "non_pass_decisions": not_pass,
                      "per_kind": {k: summary(v) for k, v in lat.items()}},
        "throughput": {"decisions": n, "wall_s": round(wall, 4), "cpu_s": round(cpu, 4),
                       "decisions_per_s_wall": round(n / wall),
                       "decisions_per_s_cpu": round(n / cpu)},
        "hold_path_info": {**summary(hold_lat), "non_hold_decisions": hold_not},
        "targets": {"p99_us_lt": 1000, "decisions_per_s_ge": 20000},
        "pass": fast["p99_us"] < 1000 and n / wall >= 20000 and not_pass == 0,
    }


def to_md(res: dict) -> str:
    hw, fp, tp, hp = res["hardware"], res["fast_path"], res["throughput"], res["hold_path_info"]
    lines = [
        "# Fast-path latency micro-benchmark (`eval/bench_latency.py`)", "",
        f"Generated {res['generated_utc']} by `{res['command']}`. Engine mode: "
        f"`{res['engine_mode']}`. Single process, single thread.", "",
        f"Hardware: {hw['cpu']} ({hw['machine']}, {hw['logical_cpus']} logical CPUs), "
        f"{hw['os']}, {hw['implementation']} {hw['python']}. Signature profiles available: "
        f"{', '.join(hw['signature_profiles']) or 'none'}; libraries: "
        f"{', '.join(f'{k} {v}' for k, v in hw['libraries'].items())}.", "",
        "| Workload | n | mean µs | p50 µs | p90 µs | p99 µs | p99.9 µs | max µs |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    def row(name, s):
        lines.append(f"| {name} | {s['n']} | {s['mean_us']} | {s['p50_us']} | {s['p90_us']} | "
                     f"{s['p99_us']} | {s['p999_us']} | {s['max_us']} |")
    row("**Fast path (all)**", fp)
    for k, s in fp["per_kind"].items():
        row(k, s)
    row("HOLD (T2, info only)", hp)
    lines += ["",
              f"Throughput (tight loop, {tp['decisions']} decisions): "
              f"**{tp['decisions_per_s_wall']} decisions/s** wall "
              f"({tp['wall_s']} s), {tp['decisions_per_s_cpu']} decisions/s CPU.", "",
              f"Non-PASS decisions in the fast path: {fp['non_pass_decisions']}. "
              f"Targets: p99 < 1000 µs and ≥ 20000 decisions/s → "
              f"**{'met' if res['pass'] else 'NOT met'}**.", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=200_000)
    ap.add_argument("--sessions", type=int, default=1000)
    ap.add_argument("--warmup", type=int, default=20_000)
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    res = run(a.n, a.sessions, a.warmup)
    res["hardware"] = hardware()
    res["generated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    res["command"] = " ".join([pathlib.Path(sys.executable).name, "-I",
                               "eval/bench_latency.py", *sys.argv[1:]])
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "bench_latency.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    md = to_md(res)
    (out / "bench_latency.md").write_text(md, encoding="utf-8")
    print(md)
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
