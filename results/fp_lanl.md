# False positives on public data: LANL (`eval/fp_public_datasets.py`)

Generated 2026-12-13T18:24:49Z by `python -I eval/fp_public_datasets.py run --dataset lanl --n-shadow 7 30 --prefix-len 0 1`.

Dataset: LANL cyber1 auth (doi:10.17021/1179829). Derived event file SHA-256 `dcc74774263de2b6…`; days 0–57; 15020118 events (6032196 T0, 8987922 T1); 1027 distinct moves. Mapping: eval/dataset_mapping.md.

Users: 837 from a seeded random sample (seed 20261212, rate 0.08) plus every red-team user (98 present, 10 of them also in the random sample). Red-team records matched: 701/715.

Protocol: SHADOW for the first N days (no book) → tools/book_build.py (k=3 users, d=5 days) → ENFORCE for the remaining days. Benign HOLDs are approved and released through the engine; malicious HOLDs are not approved. One session per user-day; no Burst Guard profile. FP rate = flagged benign events / benign events (flag = approval request or DROP).

## N = 7 SHADOW days, c_prefix length 0

SHADOW decisions: {'PASS': 12196, 'events': 1669259, 'malicious': 49, 'malicious_flagged': 49, 'HOLD': 19207, 'DROP': 1637856}. Book: 100 entries from 558 T1 patterns. ENFORCE days 7–57, 13350207 benign events (8012926 T1/T2). SHAF-1 ENFORCE decisions: {'PASS': 6329322, 'HOLD': 52409, 'approved': 52216, 'released_pass': 52216, 'release_failed': 0, 'DROP': 6969128, 'drop_E_NOVELTY_EXCEEDED': 26141, 'drop_E_SESSION_TERMINATED': 6942987, 'malicious_hold_rejected': 193}; terminated user-days: 8412. Runtime 183.6 s.

| method | period | user-days | approval req./user-day mean | p95 | max | drops/user-day | user-days flagged % | FP rate % (events) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | first week | 4249 | 0.4206 | 5 | 5 | 159.3497 | 13.109 | 38.2663 |
| SHAF-1 | steady state | 25718 | 1.9608 | 5 | 5 | 244.641 | 44.832 | 54.7859 |
| SHAF-1 | all | 29967 | 1.7425 | 5 | 5 | 232.5476 | 40.334 | 52.5907 |
| static RBAC | first week | 4249 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | steady state | 25718 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | all | 29967 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| step-up every T1 | first week | 4249 | 249.2528 | 781 | 11015 | 0.0 | 98.305 | 59.6981 |
| step-up every T1 | steady state | 25718 | 270.3885 | 830 | 31941 | 0.0 | 98.351 | 60.0705 |
| step-up every T1 | all | 29967 | 267.3917 | 823 | 31941 | 0.0 | 98.345 | 60.021 |
| n-gram (user, n=3) | first week | 4249 | 81.0266 | 214 | 2322 | 0.0 | 96.258 | 19.4065 |
| n-gram (user, n=3) | steady state | 25718 | 138.2634 | 329 | 17414 | 0.0 | 96.905 | 30.7171 |
| n-gram (user, n=3) | all | 29967 | 130.1479 | 314 | 17414 | 0.0 | 96.813 | 29.2141 |

Detection of labelled malicious events in ENFORCE days:

| method | FP % of benign T1/T2 events | malicious events | flagged | catch rate % | malicious users flagged |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | 33.3982 | 652 | 568 | 87.12 | 90/94 |
| static RBAC | 0.0 | 652 | 0 | 0.0 | 0/94 |
| step-up every T1 | 100.0 | 652 | 652 | 100.0 | 94/94 |
| n-gram (user, n=3) | 47.7105 | 652 | 593 | 90.95 | 92/94 |

SHAF-1 outcome per malicious event, by cause. "own" = HOLD, a DROP decided on the event itself, or a DROP in a session whose terminating DROP was on a malicious event. Terminations by trigger: {'benign': 8397, 'malicious': 15}.

| cause | malicious events | malicious users |
| :--- | ---: | ---: |
| hold | 193 | 74 |
| drop direct | 48 | 21 |
| drop after malicious termination | 54 | 11 |
| drop after benign termination | 273 | 20 |
| pass | 84 | 29 |

Catch rate counting own causes only: 45.25 %; malicious users flagged by own causes: 78/94; flagged only after a benign-triggered termination: 12.

Malicious events inside the SHADOW days: 49 (49 would have been flagged; in SHADOW they also feed the book: the SHADOW-poisoning risk).

## N = 7 SHADOW days, c_prefix length 1

SHADOW decisions: {'PASS': 12196, 'events': 1669259, 'malicious': 49, 'malicious_flagged': 49, 'HOLD': 19207, 'DROP': 1637856}. Book: 688 entries from 6195 T1 patterns. ENFORCE days 7–57, 13350207 benign events (8012926 T1/T2). SHAF-1 ENFORCE decisions: {'PASS': 5325017, 'HOLD': 63638, 'approved': 63460, 'released_pass': 63460, 'release_failed': 0, 'DROP': 7962204, 'drop_E_NOVELTY_EXCEEDED': 30070, 'drop_E_SESSION_TERMINATED': 7932134, 'malicious_hold_rejected': 178}; terminated user-days: 9669. Runtime 172.2 s.

| method | period | user-days | approval req./user-day mean | p95 | max | drops/user-day | user-days flagged % | FP rate % (events) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | first week | 4249 | 0.9809 | 5 | 5 | 210.6545 | 30.195 | 50.6885 |
| SHAF-1 | steady state | 25718 | 2.3055 | 5 | 5 | 274.7763 | 55.105 | 61.5575 |
| SHAF-1 | all | 29967 | 2.1177 | 5 | 5 | 265.6846 | 51.573 | 60.1131 |
| static RBAC | first week | 4249 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | steady state | 25718 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | all | 29967 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| step-up every T1 | first week | 4249 | 249.2528 | 781 | 11015 | 0.0 | 98.305 | 59.6981 |
| step-up every T1 | steady state | 25718 | 270.3885 | 830 | 31941 | 0.0 | 98.351 | 60.0705 |
| step-up every T1 | all | 29967 | 267.3917 | 823 | 31941 | 0.0 | 98.345 | 60.021 |
| n-gram (user, n=3) | first week | 4249 | 81.0266 | 214 | 2322 | 0.0 | 96.258 | 19.4065 |
| n-gram (user, n=3) | steady state | 25718 | 138.2634 | 329 | 17414 | 0.0 | 96.905 | 30.7171 |
| n-gram (user, n=3) | all | 29967 | 130.1479 | 314 | 17414 | 0.0 | 96.813 | 29.2141 |

Detection of labelled malicious events in ENFORCE days:

| method | FP % of benign T1/T2 events | malicious events | flagged | catch rate % | malicious users flagged |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | 40.5355 | 652 | 613 | 94.02 | 92/94 |
| static RBAC | 0.0 | 652 | 0 | 0.0 | 0/94 |
| step-up every T1 | 100.0 | 652 | 652 | 100.0 | 94/94 |
| n-gram (user, n=3) | 47.7105 | 652 | 593 | 90.95 | 92/94 |

SHAF-1 outcome per malicious event, by cause. "own" = HOLD, a DROP decided on the event itself, or a DROP in a session whose terminating DROP was on a malicious event. Terminations by trigger: {'benign': 9654, 'malicious': 15}.

| cause | malicious events | malicious users |
| :--- | ---: | ---: |
| hold | 178 | 67 |
| drop direct | 53 | 20 |
| drop after malicious termination | 49 | 9 |
| drop after benign termination | 333 | 34 |
| pass | 39 | 14 |

Catch rate counting own causes only: 42.94 %; malicious users flagged by own causes: 70/94; flagged only after a benign-triggered termination: 22.

Malicious events inside the SHADOW days: 49 (49 would have been flagged; in SHADOW they also feed the book: the SHADOW-poisoning risk).

## N = 30 SHADOW days, c_prefix length 0

SHADOW decisions: {'PASS': 34924, 'events': 7473049, 'malicious': 701, 'malicious_flagged': 701, 'HOLD': 85377, 'DROP': 7352748}. Book: 201 entries from 927 T1 patterns. ENFORCE days 30–57, 7547069 benign events (4505561 T1/T2). SHAF-1 ENFORCE decisions: {'PASS': 4759090, 'HOLD': 4503, 'approved': 4503, 'released_pass': 4503, 'release_failed': 0, 'DROP': 2783476, 'drop_E_NOVELTY_EXCEEDED': 1442, 'drop_E_SESSION_TERMINATED': 2782034}; terminated user-days: 434. Runtime 203.3 s.

| method | period | user-days | approval req./user-day mean | p95 | max | drops/user-day | user-days flagged % | FP rate % (events) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | first week | 4221 | 0.2995 | 3 | 5 | 161.7728 | 9.382 | 38.6568 |
| SHAF-1 | steady state | 12130 | 0.267 | 2 | 5 | 173.1767 | 8.368 | 36.4157 |
| SHAF-1 | all | 16351 | 0.2754 | 2 | 5 | 170.2328 | 8.629 | 36.9412 |
| static RBAC | first week | 4221 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | steady state | 12130 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | all | 16351 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| step-up every T1 | first week | 4221 | 262.6972 | 793 | 11286 | 0.0 | 98.389 | 62.6574 |
| step-up every T1 | steady state | 12130 | 280.0261 | 838 | 31941 | 0.0 | 98.442 | 58.7934 |
| step-up every T1 | all | 16351 | 275.5526 | 827 | 31941 | 0.0 | 98.428 | 59.6995 |
| n-gram (user, n=3) | first week | 4221 | 40.5726 | 117 | 1401 | 0.0 | 93.959 | 9.6772 |
| n-gram (user, n=3) | steady state | 12130 | 77.818 | 175 | 8545 | 0.0 | 95.466 | 16.3384 |
| n-gram (user, n=3) | all | 16351 | 68.2031 | 162 | 8545 | 0.0 | 95.077 | 14.7765 |

Detection of labelled malicious events in ENFORCE days:

| method | FP % of benign T1/T2 events | malicious events | flagged | catch rate % | malicious users flagged |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | 9.058 | 0 | 0 | — | 0/0 |
| static RBAC | 0.0 | 0 | 0 | — | 0/0 |
| step-up every T1 | 100.0 | 0 | 0 | — | 0/0 |
| n-gram (user, n=3) | 24.1881 | 0 | 0 | — | 0/0 |

Malicious events inside the SHADOW days: 701 (701 would have been flagged; in SHADOW they also feed the book: the SHADOW-poisoning risk).

## N = 30 SHADOW days, c_prefix length 1

SHADOW decisions: {'PASS': 34924, 'events': 7473049, 'malicious': 701, 'malicious_flagged': 701, 'HOLD': 85377, 'DROP': 7352748}. Book: 1844 entries from 12903 T1 patterns. ENFORCE days 30–57, 7547069 benign events (4505561 T1/T2). SHAF-1 ENFORCE decisions: {'PASS': 3898584, 'HOLD': 16813, 'approved': 16813, 'released_pass': 16813, 'release_failed': 0, 'DROP': 3631672, 'drop_E_NOVELTY_EXCEEDED': 4419, 'drop_E_SESSION_TERMINATED': 3627253}; terminated user-days: 1322. Runtime 189.2 s.

| method | period | user-days | approval req./user-day mean | p95 | max | drops/user-day | user-days flagged % | FP rate % (events) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | first week | 4221 | 0.8019 | 5 | 5 | 200.8252 | 26.7 | 48.0912 |
| SHAF-1 | steady state | 12130 | 1.107 | 5 | 5 | 229.5127 | 41.319 | 48.4202 |
| SHAF-1 | all | 16351 | 1.0283 | 5 | 5 | 222.107 | 37.545 | 48.3431 |
| static RBAC | first week | 4221 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | steady state | 12130 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | all | 16351 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| step-up every T1 | first week | 4221 | 262.6972 | 793 | 11286 | 0.0 | 98.389 | 62.6574 |
| step-up every T1 | steady state | 12130 | 280.0261 | 838 | 31941 | 0.0 | 98.442 | 58.7934 |
| step-up every T1 | all | 16351 | 275.5526 | 827 | 31941 | 0.0 | 98.428 | 59.6995 |
| n-gram (user, n=3) | first week | 4221 | 40.5726 | 117 | 1401 | 0.0 | 93.959 | 9.6772 |
| n-gram (user, n=3) | steady state | 12130 | 77.818 | 175 | 8545 | 0.0 | 95.466 | 16.3384 |
| n-gram (user, n=3) | all | 16351 | 68.2031 | 162 | 8545 | 0.0 | 95.077 | 14.7765 |

Detection of labelled malicious events in ENFORCE days:

| method | FP % of benign T1/T2 events | malicious events | flagged | catch rate % | malicious users flagged |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | 23.7219 | 0 | 0 | — | 0/0 |
| static RBAC | 0.0 | 0 | 0 | — | 0/0 |
| step-up every T1 | 100.0 | 0 | 0 | — | 0/0 |
| n-gram (user, n=3) | 24.1881 | 0 | 0 | — | 0/0 |

Malicious events inside the SHADOW days: 701 (701 would have been flagged; in SHADOW they also feed the book: the SHADOW-poisoning risk).
