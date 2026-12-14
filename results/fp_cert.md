# False positives on public data: CERT (`eval/fp_public_datasets.py`)

Generated 2026-12-13T18:29:59Z by `python -I eval/fp_public_datasets.py run --dataset cert --n-shadow 7 30 --prefix-len 0 1`.

Dataset: CERT Insider Threat r4.2 (doi:10.1184/R1/12841247.v1). Derived event file SHA-256 `2735afe99a69b93d…`; days 1–501; 3749490 events (1786311 T0, 1963179 T1); 973 distinct moves. Mapping: eval/dataset_mapping.md.

Users with an LDAP role: 1000 (42 roles = actor classes). Labelled insiders: 72 users, 7323 labelled event ids. CERT r4.2 is synthetic data.

Protocol: SHADOW for the first N days (no book) → tools/book_build.py (k=3 users, d=5 days) → ENFORCE for the remaining days. Benign HOLDs are approved and released through the engine; malicious HOLDs are not approved. One session per user-day; no Burst Guard profile. FP rate = flagged benign events / benign events (flag = approval request or DROP).

## N = 7 SHADOW days, c_prefix length 0

SHADOW decisions: {'PASS': 25007, 'events': 58167, 'malicious': 0, 'malicious_flagged': 0, 'HOLD': 16492, 'DROP': 16668}. Book: 123 entries from 756 T1 patterns. ENFORCE days 8–501, 3689350 benign events (1930700 T1/T2). SHAF-1 ENFORCE decisions: {'PASS': 3497107, 'HOLD': 93062, 'approved': 92988, 'released_pass': 92988, 'release_failed': 0, 'DROP': 101154, 'drop_E_NOVELTY_EXCEEDED': 14674, 'drop_E_SESSION_TERMINATED': 86480, 'malicious_hold_rejected': 74}; terminated user-days: 4265. Runtime 73.9 s.

| method | period | user-days | approval req./user-day mean | p95 | max | drops/user-day | user-days flagged % | FP rate % (events) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | first week | 5114 | 0.3181 | 3 | 5 | 0.2964 | 13.297 | 5.3807 |
| SHAF-1 | steady state | 320060 | 0.2854 | 2 | 5 | 0.3112 | 11.402 | 5.2591 |
| SHAF-1 | all | 325174 | 0.286 | 2 | 5 | 0.3109 | 11.432 | 5.261 |
| static RBAC | first week | 5114 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | steady state | 320060 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | all | 325174 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| step-up every T1 | first week | 5114 | 5.9552 | 19 | 78 | 0.0 | 87.133 | 52.1374 |
| step-up every T1 | steady state | 320060 | 5.9372 | 18 | 78 | 0.0 | 87.485 | 52.3348 |
| step-up every T1 | all | 325174 | 5.9374 | 18 | 78 | 0.0 | 87.479 | 52.3317 |
| n-gram (user, n=3) | first week | 5114 | 2.0796 | 10 | 38 | 0.0 | 51.31 | 18.2066 |
| n-gram (user, n=3) | steady state | 320060 | 1.9592 | 9 | 43 | 0.0 | 49.826 | 17.2701 |
| n-gram (user, n=3) | all | 325174 | 1.9611 | 9 | 43 | 0.0 | 49.849 | 17.2849 |

Detection of labelled malicious events in ENFORCE days:

| method | FP % of benign T1/T2 events | malicious events | flagged | catch rate % | malicious users flagged |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | 9.2292 | 1973 | 118 | 5.98 | 15/72 |
| static RBAC | 0.0 | 1973 | 0 | 0.0 | 0/72 |
| step-up every T1 | 100.0 | 1973 | 1814 | 91.94 | 70/72 |
| n-gram (user, n=3) | 22.9403 | 1973 | 1226 | 62.14 | 72/72 |

SHAF-1 outcome per malicious event, by cause. "own" = HOLD, a DROP decided on the event itself, or a DROP in a session whose terminating DROP was on a malicious event. Terminations by trigger: {'benign': 4262, 'malicious': 3}.

| cause | malicious events | malicious users |
| :--- | ---: | ---: |
| hold | 74 | 14 |
| drop direct | 15 | 3 |
| drop after malicious termination | 1 | 1 |
| drop after benign termination | 28 | 3 |
| pass | 1855 | 71 |

Catch rate counting own causes only: 4.56 %; malicious users flagged by own causes: 14/72; flagged only after a benign-triggered termination: 1.

## N = 7 SHADOW days, c_prefix length 1

SHADOW decisions: {'PASS': 25007, 'events': 58167, 'malicious': 0, 'malicious_flagged': 0, 'HOLD': 16492, 'DROP': 16668}. Book: 299 entries from 2126 T1 patterns. ENFORCE days 8–501, 3689350 benign events (1930700 T1/T2). SHAF-1 ENFORCE decisions: {'PASS': 3394951, 'HOLD': 138534, 'approved': 138413, 'released_pass': 138413, 'release_failed': 0, 'DROP': 157838, 'drop_E_NOVELTY_EXCEEDED': 27207, 'drop_E_SESSION_TERMINATED': 130631, 'malicious_hold_rejected': 121}; terminated user-days: 7590. Runtime 84.4 s.

| method | period | user-days | approval req./user-day mean | p95 | max | drops/user-day | user-days flagged % | FP rate % (events) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | first week | 5114 | 0.4748 | 4 | 5 | 0.5401 | 17.227 | 8.885 |
| SHAF-1 | steady state | 320060 | 0.4249 | 4 | 5 | 0.4841 | 15.229 | 8.0125 |
| SHAF-1 | all | 325174 | 0.4257 | 4 | 5 | 0.485 | 15.261 | 8.0263 |
| static RBAC | first week | 5114 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | steady state | 320060 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | all | 325174 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| step-up every T1 | first week | 5114 | 5.9552 | 19 | 78 | 0.0 | 87.133 | 52.1374 |
| step-up every T1 | steady state | 320060 | 5.9372 | 18 | 78 | 0.0 | 87.485 | 52.3348 |
| step-up every T1 | all | 325174 | 5.9374 | 18 | 78 | 0.0 | 87.479 | 52.3317 |
| n-gram (user, n=3) | first week | 5114 | 2.0796 | 10 | 38 | 0.0 | 51.31 | 18.2066 |
| n-gram (user, n=3) | steady state | 320060 | 1.9592 | 9 | 43 | 0.0 | 49.826 | 17.2701 |
| n-gram (user, n=3) | all | 325174 | 1.9611 | 9 | 43 | 0.0 | 49.849 | 17.2849 |

Detection of labelled malicious events in ENFORCE days:

| method | FP % of benign T1/T2 events | malicious events | flagged | catch rate % | malicious users flagged |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | 14.1687 | 1973 | 252 | 12.77 | 21/72 |
| static RBAC | 0.0 | 1973 | 0 | 0.0 | 0/72 |
| step-up every T1 | 100.0 | 1973 | 1814 | 91.94 | 70/72 |
| n-gram (user, n=3) | 22.9403 | 1973 | 1226 | 62.14 | 72/72 |

SHAF-1 outcome per malicious event, by cause. "own" = HOLD, a DROP decided on the event itself, or a DROP in a session whose terminating DROP was on a malicious event. Terminations by trigger: {'benign': 7577, 'malicious': 13}.

| cause | malicious events | malicious users |
| :--- | ---: | ---: |
| hold | 121 | 17 |
| drop direct | 43 | 9 |
| drop after malicious termination | 28 | 6 |
| drop after benign termination | 60 | 8 |
| pass | 1721 | 71 |

Catch rate counting own causes only: 9.73 %; malicious users flagged by own causes: 19/72; flagged only after a benign-triggered termination: 2.

## N = 30 SHADOW days, c_prefix length 0

SHADOW decisions: {'PASS': 102407, 'events': 234102, 'malicious': 0, 'malicious_flagged': 0, 'HOLD': 65405, 'DROP': 66290}. Book: 269 entries from 1283 T1 patterns. ENFORCE days 31–501, 3513415 benign events (1839372 T1/T2). SHAF-1 ENFORCE decisions: {'PASS': 3380093, 'HOLD': 59475, 'approved': 59411, 'released_pass': 59411, 'release_failed': 0, 'DROP': 75820, 'drop_E_NOVELTY_EXCEEDED': 11295, 'drop_E_SESSION_TERMINATED': 64525, 'malicious_hold_rejected': 64}; terminated user-days: 3353. Runtime 79.2 s.

| method | period | user-days | approval req./user-day mean | p95 | max | drops/user-day | user-days flagged % | FP rate % (events) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | first week | 5109 | 0.2094 | 2 | 5 | 0.221 | 6.557 | 3.8023 |
| SHAF-1 | steady state | 304627 | 0.1915 | 1 | 5 | 0.2451 | 6.434 | 3.8486 |
| SHAF-1 | all | 309736 | 0.1918 | 1 | 5 | 0.2447 | 6.436 | 3.8478 |
| static RBAC | first week | 5109 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | steady state | 304627 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | all | 309736 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| step-up every T1 | first week | 5109 | 5.7262 | 18 | 64 | 0.0 | 87.434 | 50.5844 |
| step-up every T1 | steady state | 304627 | 5.9421 | 18 | 78 | 0.0 | 87.483 | 52.3824 |
| step-up every T1 | all | 309736 | 5.9385 | 18 | 78 | 0.0 | 87.483 | 52.3528 |
| n-gram (user, n=3) | first week | 5109 | 0.9051 | 6 | 22 | 0.0 | 24.408 | 7.9953 |
| n-gram (user, n=3) | steady state | 304627 | 0.8491 | 5 | 38 | 0.0 | 23.305 | 7.4852 |
| n-gram (user, n=3) | all | 309736 | 0.85 | 6 | 38 | 0.0 | 23.323 | 7.4936 |

Detection of labelled malicious events in ENFORCE days:

| method | FP % of benign T1/T2 events | malicious events | flagged | catch rate % | malicious users flagged |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | 6.7373 | 1973 | 106 | 5.37 | 14/72 |
| static RBAC | 0.0 | 1973 | 0 | 0.0 | 0/72 |
| step-up every T1 | 100.0 | 1973 | 1814 | 91.94 | 70/72 |
| n-gram (user, n=3) | 10.861 | 1973 | 806 | 40.85 | 72/72 |

SHAF-1 outcome per malicious event, by cause. "own" = HOLD, a DROP decided on the event itself, or a DROP in a session whose terminating DROP was on a malicious event. Terminations by trigger: {'benign': 3350, 'malicious': 3}.

| cause | malicious events | malicious users |
| :--- | ---: | ---: |
| hold | 64 | 14 |
| drop direct | 15 | 3 |
| drop after malicious termination | 1 | 1 |
| drop after benign termination | 26 | 2 |
| pass | 1867 | 71 |

Catch rate counting own causes only: 4.05 %; malicious users flagged by own causes: 14/72; flagged only after a benign-triggered termination: 0.

## N = 30 SHADOW days, c_prefix length 1

SHADOW decisions: {'PASS': 102407, 'events': 234102, 'malicious': 0, 'malicious_flagged': 0, 'HOLD': 65405, 'DROP': 66290}. Book: 719 entries from 4821 T1 patterns. ENFORCE days 31–501, 3513415 benign events (1839372 T1/T2). SHAF-1 ENFORCE decisions: {'PASS': 3358515, 'HOLD': 79183, 'approved': 79119, 'released_pass': 79119, 'release_failed': 0, 'DROP': 77690, 'drop_E_NOVELTY_EXCEEDED': 12232, 'drop_E_SESSION_TERMINATED': 65458, 'malicious_hold_rejected': 64}; terminated user-days: 3465. Runtime 71.2 s.

| method | period | user-days | approval req./user-day mean | p95 | max | drops/user-day | user-days flagged % | FP rate % (events) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | first week | 5109 | 0.2707 | 2 | 5 | 0.229 | 9.297 | 4.4144 |
| SHAF-1 | steady state | 304627 | 0.2552 | 2 | 5 | 0.2511 | 9.286 | 4.4628 |
| SHAF-1 | all | 309736 | 0.2554 | 2 | 5 | 0.2507 | 9.286 | 4.462 |
| static RBAC | first week | 5109 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | steady state | 304627 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| static RBAC | all | 309736 | 0.0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| step-up every T1 | first week | 5109 | 5.7262 | 18 | 64 | 0.0 | 87.434 | 50.5844 |
| step-up every T1 | steady state | 304627 | 5.9421 | 18 | 78 | 0.0 | 87.483 | 52.3824 |
| step-up every T1 | all | 309736 | 5.9385 | 18 | 78 | 0.0 | 87.483 | 52.3528 |
| n-gram (user, n=3) | first week | 5109 | 0.9051 | 6 | 22 | 0.0 | 24.408 | 7.9953 |
| n-gram (user, n=3) | steady state | 304627 | 0.8491 | 5 | 38 | 0.0 | 23.305 | 7.4852 |
| n-gram (user, n=3) | all | 309736 | 0.85 | 6 | 38 | 0.0 | 23.323 | 7.4936 |

Detection of labelled malicious events in ENFORCE days:

| method | FP % of benign T1/T2 events | malicious events | flagged | catch rate % | malicious users flagged |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SHAF-1 | 7.8973 | 1973 | 106 | 5.37 | 14/72 |
| static RBAC | 0.0 | 1973 | 0 | 0.0 | 0/72 |
| step-up every T1 | 100.0 | 1973 | 1814 | 91.94 | 70/72 |
| n-gram (user, n=3) | 10.861 | 1973 | 806 | 40.85 | 72/72 |

SHAF-1 outcome per malicious event, by cause. "own" = HOLD, a DROP decided on the event itself, or a DROP in a session whose terminating DROP was on a malicious event. Terminations by trigger: {'benign': 3462, 'malicious': 3}.

| cause | malicious events | malicious users |
| :--- | ---: | ---: |
| hold | 64 | 14 |
| drop direct | 15 | 3 |
| drop after malicious termination | 1 | 1 |
| drop after benign termination | 26 | 2 |
| pass | 1867 | 71 |

Catch rate counting own causes only: 4.05 %; malicious users flagged by own causes: 14/72; flagged only after a benign-triggered termination: 0.
