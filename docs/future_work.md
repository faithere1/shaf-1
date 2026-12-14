# SHAF-1 — Future work (after v0.1)

Status (2026-12-13): the project is paused after v0.1. The specification, reference implementation, results and the pre-print (`paper/SHAF-1.pdf`) are public at github.com/faithere1/shaf-1, release v0.1.0-draft. Nothing below is started. Each item needs its own scope and approval before work begins.

Sources: the paper's §7 (Limitations) and §9 (Future work), two external reviews of the pre-print (December 2026), and the open questions of v0.1.

## Main research question for v0.2

How to trade security against operational friction: how many critical or unusual actions SHAF-1 holds, against how often it interrupts normal work. Success must be judged on both together, never on catch rate alone.

## 1. Evaluation

| Item | Why | Notes |
| :--- | :--- | :--- |
| Ablation: SHAF-1 vs `T2`-only approval, `T2`-only + Burst Guard, SHAF-1 without the `T1` book | Shows what the `T1` book and the `R`/`C` state add; in the testbed most benign approval requests are `T2` | Raised by a reviewer; strongest open question |
| Thresholds fixed before measurement | v0.1 fixed no success thresholds; Novelty Budget and `DENY_LIMIT` were not tuned | Write the thresholds down and approve them before any run |
| Friction on LANL | 7-day book interrupted 40.3 % of normal user-days (30-day book: 8.6 %) | Per-user books; tuning only on data separate from the test period |
| Insiders and mimicry | CERT: 4.0 % of insider events flagged | Measure together with false positives; consider `T2` classification of exfiltration moves |
| Concurrency | v0.1 measured one sequential client | 10, 50, 100, 500 concurrent clients; gateway throughput (engine calls are serialised by one lock) |
| Failure cases in depth | Reviewer advice: study where SHAF-1 fails, not only where it works | slow reconnaissance, mimicry, B-2026 with the AI step booked |
| Real HTTP/API pilot | Datasets have no HTTP routes, `T2` moves, delegation or burst profiles | Lab gateway with a real independent approver device |
| LLM-gate baseline | Not run in v0.1 | Compare with a natural-language gate |

## 2. Implementation

| Item | Notes |
| :--- | :--- |
| Second independent implementation (Go or Rust) | Must pass all 55 test vectors; prerequisite for any standards proposal |
| ML-DSA-65 known-answer vectors | Only round trips with fresh keys today |
| Shared state store for several sentry instances | v0.1 is a single in-memory process |
| Session purge | Recommendation: purge idle, non-terminated sessions after max(TTL_R, NOVELTY_WINDOW); keep terminated sids |
| Cap on open challenges per session | Recommendation: default 8, excess → `DROP` `E_CHALLENGE_LIMIT`, signed policy parameter |
| Stricter release option | Re-check the current session state at release; measure its effect on legitimate parallel requests (today: spec §11.5, release does not require unchanged state) |
| Browser client integration for `428` | Existing web applications need client changes; v0.1 provides none |
| CAEP "session revoked" on termination; `EventSource` for non-HTTP channels | Planned in the spec |
| `nginx -t` check of `adapters/nginx.example.conf`; Envoy ext_authz test | Not verified in v0.1 |

## 3. Standards

- Read the OpenID AuthZEN and IETF OAuth mailing lists (not done).
- Map SHAF-1's additional rules to the extension points of the AuthZEN Access Request and Approval Profile (Draft 1, §17): binding to frozen session state, per-route parameter selection, single-use release, strict self-approval ban, display recomputation. Paper §4 Table 2 is the starting point; re-check against newer drafts.
- Prerequisites before proposing anything: peer review, a second implementation, at least one interested operator.

## 4. Publication and visibility

- Upload the pre-print to Zenodo/OpenMETU; then add the DOI to README, release notes and `META` in `paper/build_paper.py`.
- Co-author or advisor with publications in intrusion detection, access control or identity security.
- A peer-reviewed venue (workshop first); check current calls and deadlines before choosing.
- Optional: a short technical blog post; local community talks.
