# SHAF-1 v0.1.0-draft — release notes

## What this release is

An early-stage research prototype and concept study: a deterministic post-authentication action gate for critical HTTP/API services. Not a product; no production or bank pilot.

## Contents

- `spec/SHAF-1-v0.1.md` — specification v0.1-draft3 (change history in its Appendix A).
- `spec/test_vectors.json` — 55 deterministic test vectors; `tools/verify_vectors_independent.py` checks them without using `core/`.
- `core/` — reference engine (Python 3.12, standard library only).
- `adapters/` — HTTP sentry (reverse proxy and nginx `auth_request` check mode), out-of-band approver console (ML-DSA-65 / Ed25519), demo.
- `eval/`, `results/` — latency, 13-scenario adversarial testbed, LANL and CERT r4.2 replays with three baselines; every number in `results/*.json`.
- `paper/SHAF-1.pdf`, `paper/shaf1_position_paper.md`, `paper/figures/` — article pre-print, its source and figures generated from the results (`paper/build_paper.py`); Zenodo doi:10.5281/zenodo.25177490.
- `docs/future_work.md` — open work after v0.1.

## Checksums

| File | SHA-256 |
| :--- | :--- |
| `spec/test_vectors.json` | `ef73ca91e13a1a8022e1c542be2cfefbfc6422fa32d7fb4f4b4fe3282c109895` |
| `spec/SHAF-1-v0.1.md` | `7f575e67c2f392d7f57d937e82ed17bac55d78d972af42ebdf88a28ab6f1f541` |

Verify with `shasum -a 256 spec/test_vectors.json` (or `sha256sum`), and regenerate with `python3 -I tools/gen_vectors.py --check` (→ identical).

## Known limits (see paper §7)

Mimicry by insiders who stay on the learned trajectory; friction not tuned; no ablation against a `T2`-only gate; synthetic adversarial testbed and synthetic CERT data; no `T2`, HTTP or delegation events in the public datasets; simulated approver channel in the demo; single-process sentry, concurrency not measured; browser clients need changes to handle `428`; nginx example not checked with `nginx -t`.

## Datasets are not included

`data/` is git-ignored. LANL (doi:10.17021/1179829) and CERT r4.2 (doi:10.1184/R1/12841247.v1) are downloaded separately; see `eval/dataset_mapping.md`.

## Licences

Code: Apache-2.0 (`LICENSE`). Pre-print text: CC BY 4.0.
