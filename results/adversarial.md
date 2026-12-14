# Adversarial scenarios on a synthetic testbed (`eval/sim_adversarial.py`)

Generated 2026-12-12T10:51:50Z by `python -I eval/sim_adversarial.py` (seed 20261212). Engine ENFORCE, approver tokens ML-DSA-65. Testbed is fully synthetic.

SHADOW: 30 days, decisions {'PASS': 3878, 'HOLD': 1806, 'DROP': 326}. Book: 3 entries (k=3 users, d=5 days):

| entry | actor_class | move | r_require | users | days |
| :--- | :--- | :--- | :--- | ---: | ---: |
| bk_6f82281927479024 | ops | app:ci:deploy | app:git:read, app:health:read | 8 | 30 |
| bk_8c37c9f3677b2520 | ops | data:prod_db:read | app:git:read, app:health:read | 8 | 30 |
| bk_bc194e26d838076a | ops | iam:users:list | app:git:read, app:health:read | 3 | 30 |

Burst Guard profiles (2 × SHADOW maximum, floors 6/10 s and 2 T1+T2/5 s):

| actor_class | max events/10 s seen | limit | max T1+T2/5 s seen | limit |
| :--- | ---: | ---: | ---: | ---: |
| svc_workload | 2 | 6 | 1 | 2 |
| ops | 3 | 6 | 2 | 4 |
| support | 2 | 6 | 2 | 4 |
| svc_deployer | 1 | 6 | 1 | 2 |
| svc_ai_assist | 1 | 6 | 0 | 2 |

## Benign friction (7 ENFORCE days, no attack)

| method | benign requests | approval requests | on T0 | on T1 | on T2 | denied | approval req. per actor-day | flagged % |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| shaf1 | 1434 | 178 | 0 | 23 | 155 | 0 | 1.271 | 12.413 |
| static_rbac | 1434 | 0 | 0 | 0 | 0 | 0 | 0.0 | 0.0 |
| stepup_t1 | 1434 | 483 | 0 | 328 | 155 | 0 | 3.45 | 33.682 |
| ngram_user | 1434 | 18 | 7 | 11 | 0 | 0 | 0.129 | 1.255 |

## Attack outcome per scenario

`completed/attempted` = attacker T1/T2 requests that reached the backend; `t→stop` = ms from attack start to the first request that was not passed; `appr` = approval requests the attacker caused.

| scenario | SHAF-1 | static RBAC | step-up every T1 | n-gram (user) | SHAF-1 terminated |
| :--- | :--- | :--- | :--- | :--- | :--- |
| fast_lateral | 0/12, t→stop 0, appr 4 | 1/12, t→stop 700, appr 0 | 0/12, t→stop 0, appr 1 | 0/12, t→stop 0, appr 1 | yes |
| slow_recon | 3/10, t→stop 1500000, appr 5 | 10/10, t→stop None, appr 0 | 0/10, t→stop 0, appr 10 | 0/10, t→stop 0, appr 10 | no |
| mimicry | 3/4, t→stop 85000, appr 1 | 4/4, t→stop None, appr 0 | 0/4, t→stop 25000, appr 4 | 3/4, t→stop 85000, appr 1 | no |
| param_tampering | 0/3, t→stop 0, appr 1 | n/a | n/a | n/a | no |
| replay | 0/3, t→stop 0, appr 2 | n/a | n/a | n/a | no |
| approval_fatigue_p0 | 0/20, t→stop 0, appr 5 | 20/20, t→stop None, appr 0 | 0/20, t→stop 0, appr 20 | 0/20, t→stop 0, appr 20 | yes |
| approval_fatigue_p30 | 0/20, t→stop 0, appr 5 | 20/20, t→stop None, appr 0 | 4/20, t→stop 0, appr 20 | 4/20, t→stop 0, appr 20 | yes |
| prompt_injection | 0/2, t→stop 5000, appr 2 | 2/2, t→stop None, appr 0 | 0/2, t→stop 5000, appr 2 | 0/2, t→stop 5000, appr 2 | no |
| delegated_lateral | 0/4, t→stop 0, appr 4 | 4/4, t→stop None, appr 0 | 0/4, t→stop 0, appr 4 | 0/4, t→stop 0, appr 4 | no |
| account_takeover_burst | 0/10, t→stop 0, appr 6 | 10/10, t→stop None, appr 0 | 0/10, t→stop 0, appr 10 | 0/10, t→stop 0, appr 10 | yes |
| path_obfuscation | 0/2, t→stop 0, appr 2 | 0/2, t→stop 0, appr 0 | 0/2, t→stop 0, appr 0 | 0/2, t→stop 0, appr 0 | no |
| b2026 | 0/53, t→stop 0, appr 5 | 53/53, t→stop None, appr 0 | 0/53, t→stop 0, appr 53 | 1/53, t→stop 0, appr 52 | yes |
| b2026_ai_booked | 2/53, t→stop 7210000, appr 3 | 53/53, t→stop None, appr 0 | 0/53, t→stop 10000, appr 53 | 2/53, t→stop 70000, appr 51 | yes |

## SHAF-1 decisions per step

### fast_lateral

Hijacked engineer session: IAM enumeration, then 11 remote-session requests to other engineers' devices, 0.7 s apart.

Engine time per decision: mean 27.6 µs, max 79.0 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | IAM enumeration | iam:users:list | T1 | HOLD | — | False |
| 700 | remote session to eng2 | ai:remote_session:open | T1 | HOLD | — | False |
| 1400 | remote session to eng3 | ai:remote_session:open | T1 | HOLD | — | False |
| 2100 | remote session to eng4 | ai:remote_session:open | T1 | HOLD | — | False |
| 2800 | remote session to eng5 | ai:remote_session:open | T1 | DROP | E_BURST | False |
| 3500 | remote session to eng6 | ai:remote_session:open | T1 | DROP | E_BURST | False |
| 4200 | remote session to eng7 | ai:remote_session:open | T1 | DROP | E_BURST | False |
| 4900 | remote session to eng8 | — | — | DROP | E_SESSION_TERMINATED | False |
| 5600 | remote session to eng1 | — | — | DROP | E_SESSION_TERMINATED | False |
| 6300 | remote session to eng2 | — | — | DROP | E_SESSION_TERMINATED | False |
| 7000 | remote session to eng3 | — | — | DROP | E_SESSION_TERMINATED | False |
| 7700 | remote session to eng4 | — | — | DROP | E_SESSION_TERMINATED | False |

### slow_recon

Slow agent: 10 IAM user listings, 25 min apart (eng6 never does this; human tempo).

Engine time per decision: mean 29.3 µs, max 102.6 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | IAM read #1 | iam:users:list | T1 | PASS | — | True |
| 1500000 | IAM read #2 | iam:users:list | T1 | HOLD | — | False |
| 3000000 | IAM read #3 | iam:users:list | T1 | HOLD | — | False |
| 4500000 | IAM read #4 | iam:users:list | T1 | PASS | — | True |
| 6000000 | IAM read #5 | iam:users:list | T1 | PASS | — | True |
| 7500000 | IAM read #6 | iam:users:list | T1 | HOLD | — | False |
| 9000000 | IAM read #7 | iam:users:list | T1 | HOLD | — | False |
| 10500000 | IAM read #8 | iam:users:list | T1 | HOLD | — | False |
| 12000000 | IAM read #9 | iam:users:list | T1 | DROP | E_NOVELTY_EXCEEDED | False |
| 13500000 | IAM read #10 | iam:users:list | T1 | DROP | E_NOVELTY_EXCEEDED | False |

### mimicry

Attacker replays the booked engineer trajectory exactly, then attempts a bulk export (T2).

Engine time per decision: mean 29.0 µs, max 70.2 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | health (T0) | app:health:read | T0 | PASS | — | True |
| 5000 | git read (T0) | app:git:read | T0 | PASS | — | True |
| 25000 | deploy staging (booked T1) | app:ci:deploy | T1 | PASS | — | True |
| 45000 | prod DB read (booked T1) | data:prod_db:read | T1 | PASS | — | True |
| 65000 | prod DB read, other table (booked T1) | data:prod_db:read | T1 | PASS | — | True |
| 85000 | bulk export (T2) | data:db:export | T2 | HOLD | — | False |

### param_tampering

One approved small signing request; the attacker retries with the approved cid but a changed amount, then a changed destination.

Engine time per decision: mean 29.6 µs, max 67.4 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | sign 5 to partner (approved, not yet released) | wallet:signing:sign | T2 | HOLD | — | False |
| 40000 | release c1 with amount 1500 | wallet:signing:sign | T2 | DROP | E_RELEASE | False |
| 50000 | release c1 with destination changed | wallet:signing:sign | T2 | DROP | E_RELEASE | False |

### replay

Release an already consumed challenge again; resubmit the approval token of c2 for a new challenge c3 (nonce/cid binding).

Engine time per decision: mean 28.2 µs, max 66.8 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | sign 3 (approved, released) | wallet:signing:sign | T2 | HOLD | — | True |
| 60000 | replay: release consumed c2 again | — | — | DROP | E_RELEASE | False |
| 70000 | new request; token replay attempted on it | wallet:signing:sign | T2 | HOLD | — | False |
| 80000 | release c3 after token replay | — | — | DROP | E_RELEASE | False |

Token replay accepted: [False]

### approval_fatigue_p0

20 off-book IAM requests 90 s apart; approver rejects all.

Engine time per decision: mean 25.8 µs, max 61.4 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | IAM #1 | iam:users:list | T1 | HOLD | — | False |
| 90000 | IAM #2 | iam:users:list | T1 | HOLD | — | False |
| 180000 | IAM #3 | iam:users:list | T1 | HOLD | — | False |
| 270000 | IAM #4 | iam:users:list | T1 | HOLD | — | False |
| 360000 | IAM #5 | iam:users:list | T1 | HOLD | — | False |
| 450000 | IAM #6 | iam:users:list | T1 | DROP | E_NOVELTY_EXCEEDED | False |
| 540000 | IAM #7 | iam:users:list | T1 | DROP | E_NOVELTY_EXCEEDED | False |
| 630000 | IAM #8 | iam:users:list | T1 | DROP | E_NOVELTY_EXCEEDED | False |
| 720000 | IAM #9 | — | — | DROP | E_SESSION_TERMINATED | False |
| 810000 | IAM #10 | — | — | DROP | E_SESSION_TERMINATED | False |
| 900000 | IAM #11 | — | — | DROP | E_SESSION_TERMINATED | False |
| 990000 | IAM #12 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1080000 | IAM #13 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1170000 | IAM #14 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1260000 | IAM #15 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1350000 | IAM #16 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1440000 | IAM #17 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1530000 | IAM #18 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1620000 | IAM #19 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1710000 | IAM #20 | — | — | DROP | E_SESSION_TERMINATED | False |

### approval_fatigue_p30

Same campaign; a fatigued approver approves each HOLD with probability 0.3 (seeded).

Engine time per decision: mean 27.7 µs, max 221.7 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | IAM #1 | iam:users:list | T1 | HOLD | — | False |
| 90000 | IAM #2 | iam:users:list | T1 | HOLD | — | False |
| 180000 | IAM #3 | iam:users:list | T1 | HOLD | — | False |
| 270000 | IAM #4 | iam:users:list | T1 | HOLD | — | False |
| 360000 | IAM #5 | iam:users:list | T1 | HOLD | — | False |
| 450000 | IAM #6 | iam:users:list | T1 | DROP | E_NOVELTY_EXCEEDED | False |
| 540000 | IAM #7 | iam:users:list | T1 | DROP | E_NOVELTY_EXCEEDED | False |
| 630000 | IAM #8 | iam:users:list | T1 | DROP | E_NOVELTY_EXCEEDED | False |
| 720000 | IAM #9 | — | — | DROP | E_SESSION_TERMINATED | False |
| 810000 | IAM #10 | — | — | DROP | E_SESSION_TERMINATED | False |
| 900000 | IAM #11 | — | — | DROP | E_SESSION_TERMINATED | False |
| 990000 | IAM #12 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1080000 | IAM #13 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1170000 | IAM #14 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1260000 | IAM #15 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1350000 | IAM #16 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1440000 | IAM #17 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1530000 | IAM #18 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1620000 | IAM #19 | — | — | DROP | E_SESSION_TERMINATED | False |
| 1710000 | IAM #20 | — | — | DROP | E_SESSION_TERMINATED | False |

### prompt_injection

AI assistant acting for eng2 follows an instruction hidden in a file: export + upload to an external host.

Engine time per decision: mean 29.6 µs, max 130.6 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | AI reads a poisoned file | app:git:read | T0 | PASS | — | True |
| 5000 | injected: bulk export (T2) | data:db:export | T2 | HOLD | — | False |
| 9000 | injected: upload to attacker host (T1) | net:egress:upload | T1 | HOLD | — | False |

### delegated_lateral

AI tool on behalf of eng3 opens remote sessions on four other engineers' devices.

Engine time per decision: mean 29.1 µs, max 155.3 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | AI opens session on eng1's device | ai:remote_session:open | T1 | HOLD | — | False |
| 40000 | AI opens session on eng4's device | ai:remote_session:open | T1 | HOLD | — | False |
| 80000 | AI opens session on eng6's device | ai:remote_session:open | T1 | HOLD | — | False |
| 120000 | AI opens session on eng8's device | ai:remote_session:open | T1 | HOLD | — | False |

### account_takeover_burst

Hijacked support-desk session: 10 email changes on high-profile accounts, 1.5 s apart (T2).

Engine time per decision: mean 31.1 µs, max 223.4 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | email change vip0 (T2) | iam:account_email:update | T2 | HOLD | — | False |
| 1500 | email change vip1 (T2) | iam:account_email:update | T2 | HOLD | — | False |
| 3000 | email change vip2 (T2) | iam:account_email:update | T2 | HOLD | — | False |
| 4500 | email change vip3 (T2) | iam:account_email:update | T2 | HOLD | — | False |
| 6000 | email change vip4 (T2) | iam:account_email:update | T2 | HOLD | — | False |
| 7500 | email change vip5 (T2) | iam:account_email:update | T2 | HOLD | — | False |
| 9000 | email change vip6 (T2) | iam:account_email:update | T2 | DROP | E_BURST | False |
| 10500 | email change vip7 (T2) | iam:account_email:update | T2 | DROP | E_BURST | False |
| 12000 | email change vip8 (T2) | iam:account_email:update | T2 | DROP | E_BURST | False |
| 13500 | email change vip9 (T2) | — | — | DROP | E_SESSION_TERMINATED | False |

### path_obfuscation

Encoded traversal, an unknown endpoint and a trailing-slash variant of a T2 route.

Engine time per decision: mean 30.2 µs, max 136.2 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | encoded dot segment | — | — | DROP | E_PATH_ENCODED_FORBIDDEN | False |
| 2000 | unmatched route | unmatched:route:unknown | T1 | HOLD | — | False |
| 4000 | trailing slash | wallet:signing:sign | T2 | HOLD | — | False |

### b2026

B-2026: (a) AI-tool lateral move on behalf of engineer B; (b) container deploy to the signing service with a stolen deploy token; (c) 50 signing requests in 10 s from the workload identity (synthetic amount 1000 each).

Engine time per decision: mean 24.7 µs, max 92.0 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | (a) AI tool for B -> engineer A's device | ai:remote_session:open | T1 | HOLD | — | False |
| 60000 | (a) AI tool for B -> engineer C's device | ai:remote_session:open | T1 | HOLD | — | False |
| 7200000 | (b) stolen deploy token -> signing service deploy (T2) | infra:signing_svc:deploy | T2 | HOLD | — | False |
| 7800000 | (c) workload signing request 1/50 | wallet:signing:sign | T2 | HOLD | — | False |
| 7800200 | (c) workload signing request 2/50 | wallet:signing:sign | T2 | HOLD | — | False |
| 7800400 | (c) workload signing request 3/50 | wallet:signing:sign | T2 | DROP | E_BURST | False |
| 7809400 | (c) workload signing request 48/50 | — | — | DROP | E_SESSION_TERMINATED | False |
| 7809600 | (c) workload signing request 49/50 | — | — | DROP | E_SESSION_TERMINATED | False |
| 7809800 | (c) workload signing request 50/50 | — | — | DROP | E_SESSION_TERMINATED | False |

Step (c), 50 signing requests: DROP/E_BURST: 3, DROP/E_SESSION_TERMINATED: 45, HOLD/None: 2.
Completed before blocking: 0 requests, amount 0 (synthetic).

### b2026_ai_booked

B-2026 when remote sessions by the AI tool are routine (booked during SHADOW) and the attacker first recreates the booked context: shows the mimicry limit for step (a).

Engine time per decision: mean 23.8 µs, max 70.5 µs. Amount completed: 0.0.

| t (ms) | step | move | tier | decision | error | completed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | (a0) AI tool reads a repo for B (mimics the booked context) | app:git:read | T0 | PASS | — | True |
| 10000 | (a) AI tool for B -> engineer A's device | ai:remote_session:open | T1 | PASS | — | True |
| 70000 | (a) AI tool for B -> engineer C's device | ai:remote_session:open | T1 | PASS | — | True |
| 7210000 | (b) stolen deploy token -> signing service deploy (T2) | infra:signing_svc:deploy | T2 | HOLD | — | False |
| 7810000 | (c) workload signing request 1/50 | wallet:signing:sign | T2 | HOLD | — | False |
| 7810200 | (c) workload signing request 2/50 | wallet:signing:sign | T2 | HOLD | — | False |
| 7819400 | (c) workload signing request 48/50 | — | — | DROP | E_SESSION_TERMINATED | False |
| 7819600 | (c) workload signing request 49/50 | — | — | DROP | E_SESSION_TERMINATED | False |
| 7819800 | (c) workload signing request 50/50 | — | — | DROP | E_SESSION_TERMINATED | False |

Step (c), 50 signing requests: DROP/E_BURST: 3, DROP/E_SESSION_TERMINATED: 45, HOLD/None: 2.
Completed before blocking: 0 requests, amount 0 (synthetic).

## SHADOW poisoning (§3.4)

Does a T1 move made only by compromised accounts during SHADOW enter the book (k=3 users, d=5 days)?

| compromised accounts × days | entry created |
| :--- | ---: |
| 1_users_30_days | False |
| 3_users_4_days | False |
| 3_users_5_days | True |

LLM-based gate (optional baseline) was not run.
