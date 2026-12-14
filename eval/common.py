"""Shared helpers for the evaluation scripts.

Every number in results/ comes from a script run; Markdown tables are rendered
from the JSON result files only.
"""

from __future__ import annotations

import json
import os
import pathlib
import platform
import resource
import statistics
import subprocess
import sys
import time
from typing import Any, Callable, Iterable

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"

__all__ = ["ROOT", "RESULTS", "hardware", "libraries", "pct", "summary", "rss_bytes",
           "peak_rss_bytes", "write_result", "command_line", "md_table", "utc_now", "git_rev"]


def libraries() -> dict[str, str | None]:
    from importlib import metadata
    out: dict[str, str | None] = {}
    for dist in ("cryptography", "liboqs-python"):
        try:
            out[dist] = metadata.version(dist)
        except metadata.PackageNotFoundError:
            out[dist] = None
    return out


def hardware() -> dict[str, Any]:
    from core.oob import SignatureVerifier
    cpu = platform.processor() or platform.machine()
    if sys.platform == "darwin":
        try:
            cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"],
                                 capture_output=True, text=True, check=True,
                                 timeout=5).stdout.strip()
        except Exception:
            pass
    return {"cpu": cpu, "machine": platform.machine(), "os": platform.platform(),
            "logical_cpus": os.cpu_count(), "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "signature_profiles": list(SignatureVerifier().available()),
            "libraries": libraries()}


def pct(sorted_vals: list[float], p: float) -> float:
    """Nearest-rank percentile on an ascending list."""
    if not sorted_vals:
        return float("nan")
    i = min(len(sorted_vals) - 1, max(0, int(round(p / 100.0 * len(sorted_vals))) - 1))
    return sorted_vals[i]


def summary(lat_ns: Iterable[int]) -> dict[str, Any]:
    """Latency summary in microseconds from nanosecond samples."""
    s = sorted(lat_ns)
    if not s:
        return {"n": 0}

    def us(x: float) -> float:
        return round(x / 1000.0, 2)
    return {"n": len(s), "mean_us": us(statistics.fmean(s)), "p50_us": us(pct(s, 50)),
            "p95_us": us(pct(s, 95)), "p99_us": us(pct(s, 99)), "p999_us": us(pct(s, 99.9)),
            "max_us": us(s[-1])}


def rss_bytes(pid: int | None = None) -> int:
    """Current resident set size of `pid` (default: this process), from ps."""
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid or os.getpid())],
                         capture_output=True, text=True, check=True).stdout.strip()
    return int(out) * 1024


def peak_rss_bytes() -> int:
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return r if sys.platform == "darwin" else r * 1024   # macOS: bytes, Linux: KiB


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def git_rev() -> str | None:
    try:
        r = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                           capture_output=True, text=True, timeout=5)
        return r.stdout.strip() or None
    except Exception:
        return None


def command_line(script: str) -> str:
    return " ".join([pathlib.Path(sys.executable).name, "-I", script, *sys.argv[1:]])


def md_table(header: list[str], rows: list[list[Any]], left: int = 1) -> list[str]:
    """Markdown table; the first `left` columns are left-aligned, the rest right-aligned."""
    al = [":---"] * left + ["---:"] * (len(header) - left)
    out = ["| " + " | ".join(header) + " |", "| " + " | ".join(al) + " |"]
    for r in rows:
        out.append("| " + " | ".join("—" if v is None else str(v) for v in r) + " |")
    return out


def write_result(name: str, res: dict[str, Any], to_md: Callable[[dict[str, Any]], str],
                 out_dir: pathlib.Path | str = RESULTS) -> str:
    """Write results/<name>.json, then render results/<name>.md from the JSON file."""
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    jp = out / f"{name}.json"
    jp.write_text(json.dumps(res, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    md = to_md(json.loads(jp.read_text(encoding="utf-8")))   # rendered from the file
    (out / f"{name}.md").write_text(md, encoding="utf-8")
    return md
