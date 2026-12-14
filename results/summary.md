# Evaluation summary (`eval/report.py`)

Rendered 2026-12-13T20:12:04Z from the JSON files in results/. Each section names its source file; details and caveats are in the per-measurement Markdown files.

## Decision latency (results/latency.json)

| path | n | p50 µs | p95 µs | p99 µs |
| :--- | ---: | ---: | ---: | ---: |
| engine only | 100000 | 34.62 | 49.29 | 58.92 |
| sentry, auth_request check mode | 100000 | 142.83 | 189.29 | 315.08 |
| sentry, proxy mode | 100000 | 223.12 | 272.04 | 477.54 |
| direct to backend (no sentry) | 100000 | 77.75 | 88.62 | 131.17 |

Proxy-mode HTTP status counts: {'200': 75000, '428': 25000} (see results/latency.md).

## Adversarial scenarios (results/adversarial.json)

Cells: critical requests completed / attempted; approval requests caused by the attacker.

| scenario | SHAF-1 | static RBAC | step-up every T1 | n-gram (user) |
| :--- | :--- | :--- | :--- | :--- |
| fast_lateral | 0/12; 4 | 1/12; 0 | 0/12; 1 | 0/12; 1 |
| slow_recon | 3/10; 5 | 10/10; 0 | 0/10; 10 | 0/10; 10 |
| mimicry | 3/4; 1 | 4/4; 0 | 0/4; 4 | 3/4; 1 |
| param_tampering | 0/3; 1 | n/a | n/a | n/a |
| replay | 0/3; 2 | n/a | n/a | n/a |
| approval_fatigue_p0 | 0/20; 5 | 20/20; 0 | 0/20; 20 | 0/20; 20 |
| approval_fatigue_p30 | 0/20; 5 | 20/20; 0 | 4/20; 20 | 4/20; 20 |
| prompt_injection | 0/2; 2 | 2/2; 0 | 0/2; 2 | 0/2; 2 |
| delegated_lateral | 0/4; 4 | 4/4; 0 | 0/4; 4 | 0/4; 4 |
| account_takeover_burst | 0/10; 6 | 10/10; 0 | 0/10; 10 | 0/10; 10 |
| path_obfuscation | 0/2; 2 | 0/2; 0 | 0/2; 0 | 0/2; 0 |
| b2026 | 0/53; 5 | 53/53; 0 | 0/53; 53 | 1/53; 52 |
| b2026_ai_booked | 2/53; 3 | 53/53; 0 | 0/53; 53 | 2/53; 51 |

Scenarios with zero completed critical requests: SHAF-1 10/13; static RBAC 1/11; step-up every T1 10/11; n-gram (user) 7/11.

B-2026 (SHAF-1): 0 of 53 critical requests completed, amount 0.0 (synthetic); session terminated: True; engine time per decision mean 24.7 µs, max 92.0 µs. Static RBAC: 53 completed.

Benign approval load on the testbed (7 days):

| method | approval requests per actor-day | flagged % |
| :--- | ---: | ---: |
| SHAF-1 | 1.271 | 12.413 |
| static RBAC | 0.0 | 0.0 |
| step-up every T1 | 3.45 | 33.682 |
| n-gram (user) | 0.129 | 1.255 |

## False positives, LANL (results/fp_lanl.json)

| run | method | approval req./user-day, week 1 | steady state | FP % week 1 | FP % steady | user-days flagged % | catch % (events) | malicious users flagged |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| N=7, prefix 0 | SHAF-1 | 0.4206 | 1.9608 | 38.2663 | 54.7859 | 40.334 | 87.12 | 90/94 |
| N=7, prefix 0 | static RBAC | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0/94 |
| N=7, prefix 0 | step-up every T1 | 249.2528 | 270.3885 | 59.6981 | 60.0705 | 98.345 | 100.0 | 94/94 |
| N=7, prefix 0 | n-gram (user) | 81.0266 | 138.2634 | 19.4065 | 30.7171 | 96.813 | 90.95 | 92/94 |
| N=7, prefix 1 | SHAF-1 | 0.9809 | 2.3055 | 50.6885 | 61.5575 | 51.573 | 94.02 | 92/94 |
| N=7, prefix 1 | static RBAC | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0/94 |
| N=7, prefix 1 | step-up every T1 | 249.2528 | 270.3885 | 59.6981 | 60.0705 | 98.345 | 100.0 | 94/94 |
| N=7, prefix 1 | n-gram (user) | 81.0266 | 138.2634 | 19.4065 | 30.7171 | 96.813 | 90.95 | 92/94 |
| N=30, prefix 0 | SHAF-1 | 0.2995 | 0.267 | 38.6568 | 36.4157 | 8.629 | — | 0/0 |
| N=30, prefix 0 | static RBAC | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | — | 0/0 |
| N=30, prefix 0 | step-up every T1 | 262.6972 | 280.0261 | 62.6574 | 58.7934 | 98.428 | — | 0/0 |
| N=30, prefix 0 | n-gram (user) | 40.5726 | 77.818 | 9.6772 | 16.3384 | 95.077 | — | 0/0 |
| N=30, prefix 1 | SHAF-1 | 0.8019 | 1.107 | 48.0912 | 48.4202 | 37.545 | — | 0/0 |
| N=30, prefix 1 | static RBAC | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | — | 0/0 |
| N=30, prefix 1 | step-up every T1 | 262.6972 | 280.0261 | 62.6574 | 58.7934 | 98.428 | — | 0/0 |
| N=30, prefix 1 | n-gram (user) | 40.5726 | 77.818 | 9.6772 | 16.3384 | 95.077 | — | 0/0 |

SHAF-1 catch split by cause (own = HOLD, DROP on the event, or DROP after a termination triggered by a malicious event):

| run | catch % all causes | catch % own causes | users flagged (own) | users only after benign termination | terminations by trigger |
| :--- | ---: | ---: | ---: | ---: | ---: |
| N=7, prefix 0 | 87.12 | 45.25 | 78/94 | 12 | {'benign': 8397, 'malicious': 15} |
| N=7, prefix 1 | 94.02 | 42.94 | 70/94 | 22 | {'benign': 9654, 'malicious': 15} |

FP % counts events; a terminated session (DENY_LIMIT) drops every later event of that user-day, so a few very active accounts dominate it. "user-days flagged %" counts user-days with at least one approval request or DROP (ENFORCE days).

## False positives, CERT (results/fp_cert.json)

| run | method | approval req./user-day, week 1 | steady state | FP % week 1 | FP % steady | user-days flagged % | catch % (events) | malicious users flagged |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| N=7, prefix 0 | SHAF-1 | 0.3181 | 0.2854 | 5.3807 | 5.2591 | 11.432 | 5.98 | 15/72 |
| N=7, prefix 0 | static RBAC | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0/72 |
| N=7, prefix 0 | step-up every T1 | 5.9552 | 5.9372 | 52.1374 | 52.3348 | 87.479 | 91.94 | 70/72 |
| N=7, prefix 0 | n-gram (user) | 2.0796 | 1.9592 | 18.2066 | 17.2701 | 49.849 | 62.14 | 72/72 |
| N=7, prefix 1 | SHAF-1 | 0.4748 | 0.4249 | 8.885 | 8.0125 | 15.261 | 12.77 | 21/72 |
| N=7, prefix 1 | static RBAC | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0/72 |
| N=7, prefix 1 | step-up every T1 | 5.9552 | 5.9372 | 52.1374 | 52.3348 | 87.479 | 91.94 | 70/72 |
| N=7, prefix 1 | n-gram (user) | 2.0796 | 1.9592 | 18.2066 | 17.2701 | 49.849 | 62.14 | 72/72 |
| N=30, prefix 0 | SHAF-1 | 0.2094 | 0.1915 | 3.8023 | 3.8486 | 6.436 | 5.37 | 14/72 |
| N=30, prefix 0 | static RBAC | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0/72 |
| N=30, prefix 0 | step-up every T1 | 5.7262 | 5.9421 | 50.5844 | 52.3824 | 87.483 | 91.94 | 70/72 |
| N=30, prefix 0 | n-gram (user) | 0.9051 | 0.8491 | 7.9953 | 7.4852 | 23.323 | 40.85 | 72/72 |
| N=30, prefix 1 | SHAF-1 | 0.2707 | 0.2552 | 4.4144 | 4.4628 | 9.286 | 5.37 | 14/72 |
| N=30, prefix 1 | static RBAC | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0/72 |
| N=30, prefix 1 | step-up every T1 | 5.7262 | 5.9421 | 50.5844 | 52.3824 | 87.483 | 91.94 | 70/72 |
| N=30, prefix 1 | n-gram (user) | 0.9051 | 0.8491 | 7.9953 | 7.4852 | 23.323 | 40.85 | 72/72 |

SHAF-1 catch split by cause (own = HOLD, DROP on the event, or DROP after a termination triggered by a malicious event):

| run | catch % all causes | catch % own causes | users flagged (own) | users only after benign termination | terminations by trigger |
| :--- | ---: | ---: | ---: | ---: | ---: |
| N=7, prefix 0 | 5.98 | 4.56 | 14/72 | 1 | {'benign': 4262, 'malicious': 3} |
| N=7, prefix 1 | 12.77 | 9.73 | 19/72 | 2 | {'benign': 7577, 'malicious': 13} |
| N=30, prefix 0 | 5.37 | 4.05 | 14/72 | 0 | {'benign': 3350, 'malicious': 3} |
| N=30, prefix 1 | 5.37 | 4.05 | 14/72 | 0 | {'benign': 3462, 'malicious': 3} |

FP % counts events; a terminated session (DENY_LIMIT) drops every later event of that user-day, so a few very active accounts dominate it. "user-days flagged %" counts user-days with at least one approval request or DROP (ENFORCE days).

