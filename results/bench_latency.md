# Fast-path latency micro-benchmark (`eval/bench_latency.py`)

Generated 2026-12-11T16:52:09Z by `python -I eval/bench_latency.py`. Engine mode: `ENFORCE`. Single process, single thread.

Hardware: Apple M4 (arm64, 10 logical CPUs), macOS-26.6.2-arm64-arm-64bit, CPython 3.12.10. Signature profiles available: ML-DSA-65, Ed25519; libraries: cryptography 51.0.1, liboqs-python 0.16.0.2.

| Workload | n | mean µs | p50 µs | p90 µs | p99 µs | p99.9 µs | max µs |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Fast path (all)** | 200000 | 26.07 | 20.04 | 40.67 | 50.42 | 108.21 | 1550.0 |
| T0_health | 66667 | 16.25 | 15.79 | 16.83 | 21.42 | 61.71 | 552.5 |
| T0_git_read | 66666 | 20.61 | 20.0 | 21.12 | 27.25 | 81.58 | 578.92 |
| T1_book_hit | 66667 | 41.34 | 40.12 | 42.58 | 56.04 | 147.17 | 1550.0 |
| HOLD (T2, info only) | 20000 | 44.71 | 42.12 | 44.21 | 55.92 | 214.04 | 35952.21 |

Throughput (tight loop, 200000 decisions): **41700 decisions/s** wall (4.7961 s), 41723 decisions/s CPU.

Non-PASS decisions in the fast path: 0. Targets: p99 < 1000 µs and ≥ 20000 decisions/s → **met**.
