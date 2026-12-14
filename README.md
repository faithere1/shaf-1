# SHAF-1: State-Hash Action Firewall

**Problem.** Login checks ask whether the identity at the door is valid. Once an employee's laptop or session is taken over, the attacker *is* that employee and can run critical operations (payments, signing, admin changes) in seconds.
**Approach.** SHAF-1 is a deterministic gate after login, in front of critical HTTP/API services: routine work passes, critical or unusual operations wait for a second person who approves *that exact operation*, and a burst of critical attempts closes the session.

**Status.** Early-stage research prototype and concept study (v0.1.0-draft). No production use, no bank pilot.

**Pre-print.** [`paper/SHAF-1.pdf`](paper/SHAF-1.pdf), Zenodo [doi:10.5281/zenodo.25177490](https://doi.org/10.5281/zenodo.25177490) (CC BY 4.0).

![Where SHAF-1 sits](paper/figures/architecture.svg)

## Measured results

Generated from `results/*.json` by `eval/paper_tables.py`. Details, baselines and caveats: [paper](paper/shaf1_position_paper.md) §6 and `results/*.md`.

<!-- table:readme_results -->
| measurement | result | context |
| :--- | :--- | :--- |
| B-2026 replay (synthetic): critical requests executed | 0 of 53 | static RBAC: 53 of 53 |
| LANL red team (real data, 7 SHADOW days): red-team users flagged | 78 of 94 | normal user-days interrupted: 40.3 % |
| CERT r4.2 insiders (synthetic, 30 SHADOW days): insider events flagged | 4.0 % | normal user-days interrupted: 6.4 % |
| Decision latency, engine only (p50 / p99) | 34.6 / 58.9 µs | Apple M4 |
| Decision latency, HTTP sentry, nginx check mode (p50 / p99) | 142.8 / 315.1 µs | loopback, one client |
<!-- /table:readme_results -->

What these numbers do **not** show: SHAF-1 is weak against an insider who behaves like a normal colleague (the CERT row), and with a short learning period it interrupts many normal user-days (paper §7).

## Try it (3 commands)

Requires Python 3.12 and the dev environment in `requirements-dev.txt` (ML-DSA-65 via liboqs, or Ed25519 via `cryptography`). Uses loopback ports 8080, 8081 and 8090.

```sh
# (1) Terminal 1: create keys and signed configuration (first run only), then
#     start a stub backend and the sentry in ENFORCE mode.
.venv/bin/python -m adapters.demo up --dir /tmp/shaf-demo

# (2) Terminal 2: send normal and abnormal requests. Normal ones pass; held
#     ones get 428 + X-SHAF-Challenge. The command then waits for Enter and
#     retries each held request with its challenge id.
.venv/bin/python -m adapters.demo scenario --dir /tmp/shaf-demo

# (3) Terminal 3: review each open challenge and approve (y) or reject (N).
#     Then press Enter in terminal 2: approved requests pass exactly once,
#     the others are dropped.
.venv/bin/python -m adapters.cli_approver --demo /tmp/shaf-demo
```

| Request in the demo | Expected |
| :--- | :--- |
| `alice` (ops): health, repository read, then a production DB read that matches the opening-book entry | `PASS` (200) |
| `bob` (ops): production DB read without that context | `HOLD` (428) |
| `deployer` (workload): deploy to the signing service (`T2`) | `HOLD` (428) |
| `ai_for_alice` (AI tool acting for alice): open a session on another user's device | `HOLD` (428), checked against both sessions |
| `alice`: wallet signing request (`T2`) | `HOLD` (428) |
| `bob`: path with an encoded dot segment | `DROP` (403) |
| no credential, forged `X-SHAF-Actor-Class` header | `DROP` (403) |

The approver console shows the challenge's `display` (actor class, move, tier, last critical moves, method, path template, parameters), recomputes the `action_digest` from what it shows and refuses to sign on a mismatch ("what you see is what you sign"). An approval is an ML-DSA-65 (or Ed25519) signed token sent directly to the sentry, never through the client.

**Independent channel: simulated.** In this demo the approver endpoint is only a separate loopback port (8081) of the same process, protected by a channel key. That simulates, and does not provide, an independent channel. A deployment puts the approver endpoint on a separate network path and device.

## How it decides

| Tier | Examples | Decision |
| :--- | :--- | :--- |
| `T0` routine | health check, repository read | `PASS` |
| `T1` elevated | production DB read, ordinary deploy, acting on another user's device | `PASS` if the signed opening book has a matching pattern, else `HOLD` |
| `T2` sovereign | payment or wallet signing, root IAM change, bulk export, deploy to signing infrastructure | always `HOLD` |

A `HOLD` gets `428` and a challenge id. An approver on a separate channel signs a token bound to the session, its frozen state, the move and a digest of the request parameters; the client retries once with identical parameters. Burst Guard, a Novelty Budget (5 book misses per 24 h) and `DENY_LIMIT` (3 drops) turn bursts and repeated probing into `DROP` and session termination. The book is learned in SHADOW mode, reviewed and signed (paper Figure 2).

Gateway integration: `adapters/http_gateway.py` runs as a reverse proxy or as an nginx `auth_request` check endpoint; `adapters/nginx.example.conf` shows both, including degraded mode (spec §3.4). The nginx file has not been checked with `nginx -t`.

## Repository

| Path | Content |
| :--- | :--- |
| `spec/SHAF-1-v0.1.md` | normative specification (v0.1-draft3) |
| `spec/test_vectors.json` | 55 test vectors; `tools/verify_vectors_independent.py` checks them without using `core/` |
| `core/` | reference engine, Python standard library only |
| `adapters/` | HTTP sentry, approver console, demo |
| `eval/` | latency, adversarial testbed, public-dataset replays, figures, tables |
| `results/` | every measured number (JSON + rendered Markdown) |
| `paper/shaf1_position_paper.md` | paper source with plain-language boxes |
| `paper/SHAF-1.pdf`, `paper/SHAF-1.html` | article pre-print built by `paper/build_paper.py` (fonts: `paper/fetch_fonts.py`); paper text CC BY 4.0 |
| `docs/` | related work, motivation cases, event model, release notes |

## Tests

```sh
.venv/bin/python -m pytest tests/ -q              # unit, vector, end-to-end tests
python3 -I tools/verify_vectors_independent.py    # independent vector check
python3 -I eval/paper_tables.py --check           # tables match results/*.json
python3 -I paper/build_paper.py --check           # pre-print HTML is current
```

## Citation

Cingil, M. F. *SHAF-1: Securing Critical Actions After Login.* Article pre-print, v0.1.0-draft, December 2026. Zenodo. https://doi.org/10.5281/zenodo.25177490

## License

Apache-2.0 (see `LICENSE`).
