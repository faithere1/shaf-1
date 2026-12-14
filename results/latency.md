# Latency and memory (`eval/latency.py`)

Generated 2026-12-13T18:31:25Z by `python -I eval/latency.py`.

Hardware: Apple M4 (arm64, 10 logical CPUs), macOS-26.6.2-arm64-arm-64bit, CPython 3.12.10; libraries: cryptography 51.0.1, liboqs-python 0.16.0.2.

Workload: 100000 measured decisions (+5000 warm-up), round-robin over T0_health, T0_git_read, T1_book_hit, T2_hold. Latencies in µs.

| Measurement | n | p50 | p95 | p99 | p99.9 | max | per s |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Engine only (`Engine.decide`, ENFORCE) | 100000 | 34.62 | 49.29 | 58.92 | 120.25 | 23205.25 | 30658 |
|   engine: T0_health | 25000 | 16.62 | 20.92 | 32.12 | 239.96 | 23205.25 | — |
|   engine: T0_git_read | 25000 | 20.29 | 25.21 | 27.83 | 71.12 | 270.75 | — |
|   engine: T1_book_hit | 25000 | 40.88 | 50.88 | 56.62 | 119.96 | 243.29 | — |
|   engine: T2_hold | 25000 | 46.5 | 57.58 | 64.46 | 146.54 | 296.96 | — |
| HTTP direct to stub backend (baseline) | 100000 | 77.75 | 88.62 | 131.17 | 276.75 | 934.46 | 12388 |
| HTTP through SHAF-1 sentry (ENFORCE, proxy mode) | 100000 | 223.12 | 272.04 | 477.54 | 854.54 | 29868.67 | 4393 |
| HTTP to SHAF-1 `/shaf/check` (ENFORCE, auth_request mode, no upstream) | 100000 | 142.83 | 189.29 | 315.08 | 616.96 | 31697.21 | 6433 |
|   proxy: T0_health | 25000 | 221.08 | 267.88 | 474.88 | 830.25 | 1769.88 | — |
|   proxy: T0_git_read | 25000 | 224.58 | 272.88 | 497.88 | 876.17 | 1613.71 | — |
|   proxy: T1_book_hit | 25000 | 238.71 | 292.58 | 544.62 | 963.42 | 29868.67 | — |
|   proxy: T2_hold | 25000 | 172.0 | 219.83 | 387.88 | 711.21 | 5583.62 | — |
|   check: T0_health | 25000 | 131.83 | 158.92 | 284.67 | 571.83 | 31697.21 | — |
|   check: T0_git_read | 25000 | 132.21 | 159.29 | 281.67 | 559.54 | 2823.38 | — |
|   check: T1_book_hit | 25000 | 147.83 | 179.21 | 303.17 | 555.79 | 3834.38 | — |
|   check: T2_hold | 25000 | 170.96 | 214.67 | 370.92 | 726.12 | 23705.04 | — |

Engine: wrong decisions 0; open challenges at the end 26250; sessions 1000.

## Memory

- Engine (separate traced run, same workload): tracemalloc peak 81.6 MiB, current at end 80.8 MiB, holding 1000 sessions and 26250 open challenges.
- Engine timing run: process RSS 28.8 → 125.5 MiB.
- Sentry process RSS: 38.9 MiB before, 95.2 MiB after 100000 sentry requests (includes the in-process stub backend); JSON decision log 84.3 MiB.

## Sentry overhead

Added by the sentry over the direct HTTP baseline: p50 145.37 µs, p95 183.42 µs, p99 346.37 µs. Wrong decisions through the sentry: 0; HTTP 5xx: 0; reconnects: 0. Approver key profile: ML-DSA-65.

HTTP status counts — direct: {'200': 100000}; proxy: {'200': 75000, '428': 25000}; check: {'200': 75000, '401': 25000} (check mode answers HOLD with 401). Wrong decisions in check mode: 0.

In proxy mode the sentry reuses idle upstream keep-alive connections (pool; an earlier version opened one per request) and serialises engine calls with one lock; the client is a single sequential keep-alive connection in a separate process.
