# SHAF-1: Securing Critical Actions After Login

*Article pre-print and early-stage concept study, v0.1.0-draft (December 2026). The PDF is built from this file by `paper/build_paper.py`.*
*Specification, reference implementation, test vectors and all result files: https://github.com/faithere1/shaf-1, release v0.1.0-draft.*

## Abstract

> **In plain words.** Banks require a second signature for large transfers. SHAF-1 brings that rule to computer systems: it asks for the second signature only when it matters, and the signature is valid for one exact operation. Change the amount or the recipient afterwards, and the approval no longer counts.

Most access controls check whether the identity at the door is valid. Once an employee's session has been taken over, that check has already been passed. SHAF-1 is a deterministic gate after login, in front of critical HTTP/API services. Routine work and reviewed patterns of elevated work pass in microseconds; every irreversible or unusual elevated action waits until a second person approves it on an independent channel, with a signed approval bound to the session, its state and the exact request parameters. In a synthetic replay modelled on the October 2026 Binance incident chain, 0 of 53 critical requests completed and the session was terminated, against 53 of 53 under static role-based access control. On real LANL authentication data, a book learned from 7 days flagged 78 of 94 red-team users through their own actions, but interrupted 40.3% of normal user-days; with a 30-day book, 8.6% (no catch rate could be measured in that run, because every red-team event fell inside the learning period); insiders who behave like their role are rarely flagged. SHAF-1 is a concept study with a specification, test vectors and a reference implementation; it has not been piloted.

![SHAF-1 architecture](figures/architecture.svg)

**Figure 1.** Where SHAF-1 sits. Routine requests pass; unusual or critical requests wait for an approver on a separate device; bursts end the session. Schematic (specification §3, §8, §11); no measured values.

> **Reading guide.** Every section opens with a short "In plain words" box for readers without a security background, for example someone who runs payments or operations at a bank. The technical text follows. Every number in this paper comes from a script output in the code repository; tables and figures are generated from the result files.

## 1. Introduction

> **In plain words.** Think of a bank branch at night. The doors are locked and only staff with keys can enter: that is login. But once someone is inside with a stolen key, nothing stops them from opening the vault. SHAF-1 is a guard who stands next to the vault, not at the door. The guard knows the normal routine. Filing papers is fine. Opening the vault needs a call to the branch manager, who must confirm this exact withdrawal of this exact amount.

Identity security has improved a great deal: TLS, single sign-on, phishing-resistant multi-factor authentication and privileged access management all make it harder to log in as someone else. They answer *"is the identity at the door valid?"*. They say little about *what a valid session does next*. The 2026 Verizon Data Breach Investigations Report finds that credential abuse is the initial access vector in 13% of breaches (down from 22%, partly because pretexting is now tracked separately), and that "if you consider all instances of credential abuse at any point in the breach progression, it still sits on top at 39%" ([DBIR 2026], pp. 15–16). Credentials and sessions appear somewhere in the attack chain of a large share of breaches. When they do, the attacker acts *as* the employee.

The time scale has also changed. An automated agent holding a valid session can issue hundreds of requests a minute. A detection pipeline of the form endpoint sensor → SIEM → human analyst is built for minutes to hours. The October 2026 Binance incident is the main motivating case (Section 3.1): after months of slow preparation, the final step was a burst of signing requests issued through an internal signing service by a deployed container, and the outflows lasted almost four hours.

SHAF-1 (State-Hash Action Firewall) places a deterministic gate *after* authentication, in front of critical services. It is not a detector that scores behaviour. It is a gate with three answers:

- **PASS**: routine work, or an elevated action that matches a reviewed pattern in the opening book.
- **HOLD**: an irreversible action, or an elevated action that is not in the book. The request waits for an approver on a separate device, who sees the exact parameters and signs a token bound to them.
- **DROP**: malformed or ambiguous input, a burst of critical attempts, or too many off-book attempts. Repeated drops terminate the session.

The vocabulary borrows two ideas from computer chess, the opening book and the transposition table, and the name refers to a dawn sentry. These are metaphors for this introduction only. The specification (`spec/SHAF-1-v0.1.md` in the code repository) is written in RFC 2119 language.

**Contributions.** The building blocks exist (Section 4). The narrow claim is their combination in one post-authentication, inline, deterministic specification:

1. a canonical state encoding that separates the unordered routine context `R` from the ordered critical window `C`, independent of programming language and pinned by test vectors;
2. a pattern-based transition book over this encoding, built under support thresholds and human review;
3. a single-use out-of-band approval envelope bound to the frozen state and to the request's parameters, issued by an approver other than the session owner.

**What we do not claim.** A new detection paradigm; that SHAF-1 stops AI agents in general; that it would have prevented any real incident. SHAF-1 does not read natural language, so it cannot be talked out of a decision. That is a property of the design, not an experimental result.

## 2. Scope and threat model

> **In plain words.** SHAF-1 assumes the worst at the start: the attacker already has a working login, for example on a stolen laptop. It does not try to prevent that. It only watches what happens next on the company's web services, and only where every request has to pass through it, like a single door into the vault room.

### 2.1 Scope of v0.1

v0.1 observes one surface: HTTP/API requests passing a gateway (reverse proxy or nginx `auth_request`). SSH, directory protocols, endpoint telemetry and cluster audit logs are out of scope; the specification reserves an `EventSource` interface for them (spec Appendix A).

### 2.2 Attacker

The attacker controls an authenticated session or credential of an employee, contractor, workload (container, job) or internal AI tool, and can issue arbitrary HTTP requests with it at any rate. The attacker may know the general shape of normal behaviour and may wait for weeks. The attacker does not control the approver's device or key, the sentry's signed configuration, or the gateway.

*Example.* Malware on a payments clerk's laptop rides the clerk's open banking-portal session. It does not need the clerk's password or second factor: every request it sends carries a valid session.

### 2.3 Trust assumptions

- **Sole entry point.** Every caller of a service with `T2` routes reaches it only through the gateway that calls the sentry (spec §3.2). A deployment that cannot guarantee this must not claim protection for that service.
- **Trusted identity.** `actor_class`, principal and IdP session come from the authenticated identity, never from request headers or body (spec §4.3).
- **Independent approver channel.** The approver uses a device and channel the attacker does not control. The demo in the code repository *simulates* this channel with a separate loopback port; it does not provide one.
- **Signed configuration.** `routes.json`, the opening book and the approver registry are signed. An unverified routes file makes every request `HOLD` (spec §5.2).

### 2.4 Out of scope

Endpoint compromise and supply-chain attacks (the steps before the attacker holds a session); vulnerability exploitation that bypasses the gateway; non-HTTP channels; on-chain execution after a malicious authorization is in place; an attacker who is also an authorised approver (mitigated, not solved, by the two-person rule).

## 3. Motivation: what happens after the login

> **In plain words.** In the cases below, the attacker never had to "break in" at the moment of the theft: they already had a working login. We do not claim that SHAF-1 would have stopped them. We show at which step it would have said "wait" or "stop", and which steps it could not see at all.

Each case was checked against primary sources: the operator's own report, a regulator's investigation, a securities filing or a hearing record. Table 1 summarises them. For each step we state which decision SHAF-1 *would* produce and under which preconditions.

**Table 1.** Motivating cases and their primary sources.

| Case | Entry | SHAF-1 relation |
| :--- | :--- | :--- |
| Binance, Oct 2026 [Binance 2026] | Compromised engineer laptops, internal AI tool, deploy token, wallet signing service | Main case. The last steps (AI-tool lateral move, deploy, signing burst) are on SHAF-1's surface |
| Uber, Sep 2022 [Uber 2022] | Contractor credentials, MFA fatigue | Approval comes from a separate approver; the Novelty Budget limits repeated requests |
| Snowflake customers, 2024 [Mandiant 2024] | Infostealer credentials, bulk data export | Bulk export is `T2`: always held |
| Twitter, Jul 2020 [NYDFS 2020] | Social engineering of staff, internal admin tool | Account-takeover admin actions can be classed `T2` |
| Okta support system, 2023 [Okta 2023] | Employee account, session files | Partially: an unusual file-access trajectory can produce a `T1` HOLD |
| Colonial Pipeline, 2021 [HSGAC 2021] | Leaked VPN password | Largely out of scope (network access, not HTTP/API) |

### 3.1 Main case: Binance, 29 October 2026

Binance's initial report (2026-11-03) describes the chain [Binance 2026]. After a first device compromise in June and a fake job interview in September, the attacker used Engineer B's compromised computer and an **internal AI tool** to gain control over two colleagues' systems (20 October). On 29 October the attacker used a **container deployment token** found on one of those computers, deployed a container, and through it used an internal **wallet signing service** to submit transactions "outside the normal withdrawal process", including 50 signing transactions that set up malicious EIP-7702 delegations. The outflows ran from 20:05 to 23:56 UTC (our calculation: about 3 h 51 min); the reported impact is about USD 6.34 billion. Several details in early press coverage are not supported by the report and are not used here.

What SHAF-1 would have done, if the AI tool, the deploy API and the signing service sat behind it:

- AI tool opening a session on another engineer's device: `T1` with no book entry → **HOLD**.
- Deploy to the signing service with a valid token: `T2` → **HOLD**. A standing token authenticates but cannot open a `T2` action (spec §6).
- 50 signing requests from the workload identity in a short window: `T2` → **HOLD**, then Burst Guard → **DROP**, then `DENY_LIMIT` → session **terminated**.

What it could not have done: stop the June and September endpoint compromises; see a path to the signing service that bypasses the gateway; revoke EIP-7702 delegations already on chain. The value depends on two facts the report does not reveal: whether the AI tool and the signing service were reachable only through a gateway, and whether their callers had distinct identities.

## 4. Related work

> **In plain words.** None of the parts of SHAF-1 is new on its own. Banks already link a payment code to the amount and payee; login systems already ask again for a password when the risk rises; researchers have used "normal sequences of steps" to spot intrusions since 1996. What is new is putting these parts together in one precise, testable rulebook for what a logged-in session may do.

**Sequence-based anomaly detection.** Forrest et al. defined normal behaviour of a Unix process as its set of short system-call sequences and flagged mismatches [Forrest 1996]. SHAF-1 applies the short-window idea to session moves, but separates unordered routine context from the ordered critical window, stores only human-approved transition patterns, gives an inline decision per request instead of a score, and always holds irreversible actions. A per-user n-gram detector in this tradition is one of our baselines.

**Step-up authentication.** RFC 9470 lets a resource server reject a token whose authentication is too weak or too old, so that the user re-authenticates [RFC 9470]. SHAF-1's `HOLD` has the same challenge shape, but the trigger is the session's trajectory, the approval comes from someone other than the possibly compromised user, and it is bound to one request's parameters rather than to a fresher login.

**Transaction-bound authorization and signing.** OAuth Rich Authorization Requests bind fine-grained `authorization_details` to a token at issuance [RFC 9396]. PSD2 dynamic linking requires a payment's authentication code to be specific to amount and payee [EU 2018/389, Art. 5]. FIDO UAF Transaction Confirmation lets an authenticator display and sign a transaction text [FIDO UAF]. SHAF-1 applies the same binding principle at the gateway, from the observed request, to any HTTP/API action class, and adds binding to the session's frozen state.

**Continuous authorization and zero trust.** OpenID CAEP and the Shared Signals Framework carry session and credential events between parties [CAEP], [SSF]; BeyondCorp moves access decisions to an access proxy based on user and device [Ward 2014]. These decide *whether* a session may reach an application, or signal that it changed. SHAF-1 decides what an admitted session does, and can emit a CAEP "session revoked" event after termination (planned).

**Authorization decision APIs.** The OpenID AuthZEN Authorization API 1.0 (Final, January 2026) standardises the PEP↔PDP question-and-answer interface [AuthZEN API]. The AuthZEN Access Request and Approval Profile (Draft 1, 3 December 2026) adds a "requestable denial → access request → approval → re-evaluation" flow and states that "an approval is bound to the Access Request it completed" [AuthZEN ARA]. It is the closest standards work to SHAF-1's HOLD/release flow, and it already covers part of what SHAF-1 needs: approvals are bound to subject, resource, action, requester and the context the decision point marks as relevant, with a hash form over a JCS canonicalization, and approver eligibility, including self-approval restrictions, must be checked. Table 2 compares the two at the interface level. The differences are when an approval is needed, binding to session state, single use, a strict self-approval ban, and what the approver is shown. The profile's extension points are where these could be expressed. The comparison refers to Draft 1, which may change.

**Table 2.** SHAF-1 and the AuthZEN Access Request and Approval Profile, Draft 1 [AuthZEN ARA]. Section numbers refer to the draft.

| Aspect | AuthZEN profile, Draft 1 | SHAF-1 v0.1 |
| :--- | :--- | :--- |
| When an approval is needed | decided by the PDP; no approval policy language is defined (§5.1, §13.4) | defined: every `T2` action and every `T1` action that misses the signed book |
| What the approval is bound to | subject, resource, action, task, requester and authorization-relevant context; inline or JCS + SHA-256 hash form (§10, §14.3.1.3) | session, frozen `state_digest`, move and `action_digest` over the route's `action_params` (JCS + SHA3-256), pinned by test vectors |
| Session and history | explicitly not tied to a session (§13.3.3) | bound to the session and to its recent critical moves |
| Reuse | expires; may be reused for evaluations within its scope (§11.9.1, §12.3.4) | single use; a changed parameter gives `DROP` |
| Self-approval | eligibility check including self-approval restrictions; local policy may allow an exception (§13.4.1) | neither the actor nor the represented user may approve |
| What the approver sees | user interface out of scope (§1, §16) | console recomputes `action_digest` from the display before signing |
| Signature | JWS; algorithm not fixed (§14) | ML-DSA-65 or Ed25519 over a defined encoding |
| Limits on requests | rate limits recommended, no values (§13.3.2) | Burst Guard, Novelty Budget, termination after `DENY_LIMIT` |
| Ending the session | revocation checked at re-evaluation; CAEP/SSF not referenced (§12.3.3) | session terminated; CAEP "session revoked" planned |

**Building blocks used.** Delegation for AI tools follows the `act` claim of OAuth Token Exchange [RFC 8693]. The parameter digest uses the JSON Canonicalization Scheme [RFC 8785], an Independent Submission rather than an IETF standard.

## 5. Design

> **In plain words.** The guard keeps a short memory per session: which routine things you did in the last half hour, and your last four important actions. It also has a rulebook, signed by the security team, listing which important actions are normal *after* which others, for example "a production database read after a code-repository read is normal for operations staff". Anything critical, or anything not in the rulebook, waits for a second person.

### 5.1 Moves, tiers and state

A signed `routes.json` maps each HTTP request (method, path template) to a *move* such as `wallet:signing:sign` and a tier (spec §5, §6). Table 3 shows the tiers with examples from a bank and from IT operations. The examples illustrate the classes; each deployment assigns its own routes.

The path is checked strictly before matching (dot segments, encoded slashes and invalid UTF-8 give `DROP`), because a gateway and a backend that parse a path differently would otherwise disagree about what was approved. Each session keeps `R`, a time-limited set of recent `T0` moves (default TTL 30 min, at most 64), and `C`, the last `W = 4` accepted `T1`/`T2` moves in order. Only accepted moves change the state; rejected and pending moves do not, so an attacker cannot shape the state with denied attempts.

**Table 3.** Tiers, decisions and typical actions.

| Tier | Decision | In a bank | In IT operations |
| :--- | :--- | :--- | :--- |
| `T0` routine | `PASS` (unless Burst Guard fires) | view an account balance, open a customer's card | read a runbook, list one's own tickets |
| `T1` elevated | `PASS` if the book matches, else `HOLD` | look up a customer outside one's own branch, export one day's statements | read rows of a production table, an ordinary deploy, act on another user's resource |
| `T2` sovereign | always `HOLD` | wire transfer, change a payee's bank details, raise a card limit | sign a wallet transaction, change root IAM roles, bulk export, deploy to critical infrastructure |

*Example.* An operations engineer reads a code repository (`T0`, enters `R`), then reads 10 rows of a production table (`T1`). The book has an entry "ops: production DB read, when a repository read is in `R`" → `PASS` in tens of microseconds. A colleague who opens the same production table without that context gets `HOLD`.

### 5.2 Canonical encoding

The state is hashed with SHA3-256 over a canonical byte encoding with domain separation tags: `R` as a sorted set (order of routine work does not matter), `C` as an ordered list (order of critical work does). The session identifier is derived from the IdP issuer and session id, never from a cookie. Request parameters named in the route's `action_params` are canonicalised with JCS and hashed into `action_digest`. Implementations in other languages can check themselves against 55 published test vectors (`spec/test_vectors.json`), which an independent verifier written only from the specification reproduces 55/55.

### 5.3 Opening book

A book entry names an `actor_class`, a `T1` move, an optional prefix of `C`, and moves that must be present in (or absent from) `R`. `T2` moves can never be booked. Entries are produced from a SHADOW period (Figure 2): the engine runs in shadow mode and logs what it would have decided, a book builder proposes patterns seen by at least `k = 3` users on at least `d = 5` days, and a human reviews and signs the book.

*Example.* In a bank's back office, analysts open a customer file outside their branch after a fraud case has been assigned to them, every day and across teams. That pattern enters the book. A teller who opens a customer file in another city with no case assigned is held for approval.

![SHADOW to book to ENFORCE](figures/pipeline.svg)

**Figure 2.** How the book is produced: observe in SHADOW without blocking, review and sign the patterns that are common across users and days, then enforce. Book entries are `T1` patterns only; `T2` is never booked. Schematic.

### 5.4 Budgets: Burst Guard, Novelty Budget, termination

- **Burst Guard** limits the rate of events per `actor_class` profile (for example, at most 3 `T1`/`T2` events in 5 s for a workload). Over the limit → `DROP`.
- **Novelty Budget** allows at most 5 book misses per session in 24 h; the 6th is dropped. This limits slow exploration that relies on approval fatigue.
- **Termination.** After `DENY_LIMIT = 3` drops the session is terminated: every later request is dropped. This is the panic brake.

*Example.* An attacker with a payments clerk's session tries 50 transfers in ten seconds. The first two wait for approval, the next three exceed the burst limit and are dropped, and the session is closed. The remaining 45 never reach the payment service.

### 5.5 Approval envelope

On `HOLD` the sentry creates a challenge holding the session id, the frozen `state_digest`, the move, the `action_digest`, and a `display` for the approver (actor class, move, recent critical moves, method, path template, parameters). The client receives only `428` and a challenge id; the digests are never sent to the client. The approver's console recomputes `action_digest` from what it displays and refuses to sign on a mismatch ("what you see is what you sign"). The token is signed with ML-DSA-65 (FIPS 204) or Ed25519 and validated in eight steps (format, key, lifetime, signature, replay, binding, authorisation, self-approval). The held actor and, for a delegated request, the represented user cannot approve. Release happens once: the client retries with the challenge id and identical parameters; any change gives `DROP`. Release does not require the session state to be unchanged: requests from other tabs or background calls between the hold and the release are decided on their own, and the signed token records the state the approver saw. The released move is applied to the current state; a terminated session cannot release.

*Example.* A treasury operator's session asks to send 1 500 units to account `0xdead`. The approver's phone shows "wallet signing, amount 1500, to 0xdead" and the approver signs. If malware then changes the recipient before the retry, the parameter digest no longer matches and the request is dropped.

### 5.6 AI tools and delegation

An AI tool or agent is an actor with its own `actor_class`. When it acts for a user, the gateway takes the represented user's session from a trusted `act` claim. Both sessions are evaluated, the stricter decision wins, and a held request binds both sessions' state. Delegation depth is limited to 1 in v0.1. In the Binance chain, this is what would have held the AI tool's move onto a colleague's device.

*Example.* An on-call engineer asks an internal assistant to restart a failing service. The assistant may do what the engineer's own session may do at that moment, and nothing more: if it tries to open another engineer's workstation, the request is held.

### 5.7 Modes and failure behaviour

SHADOW logs decisions without enforcing them; ENFORCE enforces them and refuses to start without a secure signature library or with any test key; TEST runs the ENFORCE procedure with an HMAC test profile for replays. No error path returns `PASS` (fail-closed), which the test suite checks with fuzzed inputs. When the sentry is unreachable, the recommended gateway setting forwards only a static allow-list of `T0` routes.

## 6. Evaluation

> **In plain words.** We tested three things. Does it stop the attacks it is meant to stop? We built 13 attack stories, including one modelled on the Binance chain. How often does it bother normal staff? We replayed months of real login records from a research lab and a synthetic insider-threat dataset. Is it fast enough? We timed each decision.

All numbers below are produced by the evaluation scripts in the code repository and stored in its result files. Hardware: Apple M4, CPython 3.12. Baselines on the same events: **static RBAC** (role allows the action → it runs), **step-up on every T1/T2** (ask an approval for every elevated or critical request), and an **n-gram detector per user** (n = 3, Forrest-style, trained on the SHADOW days).

### 6.1 Adversarial testbed

The testbed builds a synthetic organisation, runs 30 SHADOW days to build a book, then plays 13 scenarios in ENFORCE mode with real ML-DSA-65 approval tokens. The simulated approver rejects every attacker request (except the "30% careless" fatigue variant).

**Table 4.** Critical requests completed / attempted (approval requests caused by the attacker). Source: `results/adversarial.json`.

<!-- table:scenarios -->
| scenario | SHAF-1 | static RBAC | step-up | n-gram |
| :--- | ---: | ---: | ---: | ---: |
| fast_lateral | 0/12 (4) | 1/12 (0) | 0/12 (1) | 0/12 (1) |
| slow_recon | 3/10 (5) | 10/10 (0) | 0/10 (10) | 0/10 (10) |
| mimicry | 3/4 (1) | 4/4 (0) | 0/4 (4) | 3/4 (1) |
| param_tampering | 0/3 (1) | n/a | n/a | n/a |
| replay | 0/3 (2) | n/a | n/a | n/a |
| approval_fatigue_p0 | 0/20 (5) | 20/20 (0) | 0/20 (20) | 0/20 (20) |
| approval_fatigue_p30 | 0/20 (5) | 20/20 (0) | 4/20 (20) | 4/20 (20) |
| prompt_injection | 0/2 (2) | 2/2 (0) | 0/2 (2) | 0/2 (2) |
| delegated_lateral | 0/4 (4) | 4/4 (0) | 0/4 (4) | 0/4 (4) |
| account_takeover_burst | 0/10 (6) | 10/10 (0) | 0/10 (10) | 0/10 (10) |
| path_obfuscation | 0/2 (2) | 0/2 (0) | 0/2 (0) | 0/2 (0) |
| b2026 | 0/53 (5) | 53/53 (0) | 0/53 (53) | 1/53 (52) |
| b2026_ai_booked | 2/53 (3) | 53/53 (0) | 0/53 (53) | 2/53 (51) |
<!-- /table:scenarios -->

![B-2026 replay](figures/b2026_timeline.svg)

**Figure 3.** The B-2026 replay, one square per critical request, in three phases: (a) the AI tool opens sessions on two colleagues' devices, (b) a deploy to the signing service with a stolen token, (c) signing requests within ten seconds. Synthetic amounts; not a reconstruction of real transactions. Source `results/adversarial.json`.

Reading. SHAF-1 completed no critical request in 10 of the 13 scenarios. It let through 3 of 10 requests in slow reconnaissance (the class book allows an IAM list) and 3 of 4 in mimicry (the attacker stays on booked moves; only the `T2` export was held), and 2 of 53 in B-2026 when the AI tool's move was booked and its context mimicked. Step-up on every elevated request blocks about as much (more in slow reconnaissance and mimicry, less when approvers are careless), but it asks an approval for every request: 53 in B-2026 against 5 for SHAF-1. On benign traffic in the same testbed SHAF-1 asked 1.271 approval requests per actor-day, step-up 3.45, n-gram 0.129 (Table 5). Most of SHAF-1's benign approval requests (155 of 178) are `T2` actions, which every method that protects them must ask for; the n-gram detector never asks for `T2`.

**Table 5.** Approval load on a benign week of the testbed.

<!-- table:benign_week -->
| method | approval requests per actor-day | benign requests flagged % |
| :--- | ---: | ---: |
| SHAF-1 | 1.271 | 12.4 |
| n-gram per user (n=3) | 0.129 | 1.3 |
| step-up on every T1/T2 | 3.450 | 33.7 |
| static RBAC | 0.000 | 0.0 |
<!-- /table:benign_week -->

SHADOW poisoning was also measured: an off-book move made by 1 compromised account on 30 days, or by 3 accounts on 4 days, did not enter the book; 3 accounts on 5 days did. This reproduces the expected limit of the `k = 3`, `d = 5` thresholds.

### 6.2 Public datasets

**Protocol.** A dataset adapter maps each event to a move and tier. The first N days run in SHADOW; the book builder builds the book; the remaining days run in ENFORCE. Benign holds are approved and released through the engine; holds on labelled malicious events are not. One session per user-day. Engine parameters are the defaults of Section 5.4 (Novelty Budget 5 per 24 h, `DENY_LIMIT` 3) and are recorded in the result files. Neither dataset has HTTP routes, `T2` moves, delegation or Burst Guard profiles, so these replays test the book and the Novelty Budget only.

- **LANL** "Comprehensive, Multi-Source Cyber-Security Events" [Kent 2015]: real, de-identified authentication events with a labelled red-team. We use a seeded random sample of users plus every red-team user.
- **CERT** Insider Threat Test Dataset r4.2 [Lindauer 2020]: synthetic, with labelled insider scenarios and roles (used as actor classes).

![Friction versus catch](figures/friction_catch.svg)

**Figure 4.** Approval requests per user-day (log scale) against malicious events flagged: higher means more attacker events flagged, further left means fewer approvals asked of normal users. SHAF-1 counts own causes only; static RBAC asks for no approvals and is drawn at the left edge. Sources `results/fp_lanl.json`, `results/fp_cert.json`.

![User-days interrupted](figures/user_days_flagged.svg)

**Figure 5.** Share of normal user-days with at least one approval request or DROP (static RBAC: none). Sources `results/fp_lanl.json`, `results/fp_cert.json`.

**Table 6.** LANL. "Flagged" = approval request or DROP. For SHAF-1 the malicious columns count only own causes (Table 8). Source: `results/fp_lanl.json`.

<!-- table:fp_lanl -->
| run | method | approvals / user-day | user-days interrupted % | malicious events flagged % | malicious users flagged |
| :--- | :--- | ---: | ---: | ---: | ---: |
| N=7 | SHAF-1 | 1.74 | 40.3 | 45.2 | 78/94 |
| N=7 | n-gram per user (n=3) | 130.15 | 96.8 | 91.0 | 92/94 |
| N=7 | step-up on every T1/T2 | 267.39 | 98.3 | 100.0 | 94/94 |
| N=7 | static RBAC | 0.00 | 0.0 | 0.0 | 0/94 |
| N=7, prefix 1 | SHAF-1 | 2.12 | 51.6 | 42.9 | 70/94 |
| N=7, prefix 1 | n-gram per user (n=3) | 130.15 | 96.8 | 91.0 | 92/94 |
| N=7, prefix 1 | step-up on every T1/T2 | 267.39 | 98.3 | 100.0 | 94/94 |
| N=7, prefix 1 | static RBAC | 0.00 | 0.0 | 0.0 | 0/94 |
| N=30 | SHAF-1 | 0.28 | 8.6 | — | — |
| N=30 | n-gram per user (n=3) | 68.20 | 95.1 | — | — |
| N=30 | step-up on every T1/T2 | 275.55 | 98.4 | — | — |
| N=30 | static RBAC | 0.00 | 0.0 | — | — |
<!-- /table:fp_lanl -->

**Table 7.** CERT r4.2 (synthetic). Source: `results/fp_cert.json`.

<!-- table:fp_cert -->
| run | method | approvals / user-day | user-days interrupted % | malicious events flagged % | malicious users flagged |
| :--- | :--- | ---: | ---: | ---: | ---: |
| N=7 | SHAF-1 | 0.29 | 11.4 | 4.6 | 14/72 |
| N=7 | n-gram per user (n=3) | 1.96 | 49.8 | 62.1 | 72/72 |
| N=7 | step-up on every T1/T2 | 5.94 | 87.5 | 91.9 | 70/72 |
| N=7 | static RBAC | 0.00 | 0.0 | 0.0 | 0/72 |
| N=30 | SHAF-1 | 0.19 | 6.4 | 4.0 | 14/72 |
| N=30 | n-gram per user (n=3) | 0.85 | 23.3 | 40.9 | 72/72 |
| N=30 | step-up on every T1/T2 | 5.94 | 87.5 | 91.9 | 70/72 |
| N=30 | static RBAC | 0.00 | 0.0 | 0.0 | 0/72 |
| N=30, prefix 1 | SHAF-1 | 0.26 | 9.3 | 4.0 | 14/72 |
| N=30, prefix 1 | n-gram per user (n=3) | 0.85 | 23.3 | 40.9 | 72/72 |
| N=30, prefix 1 | step-up on every T1/T2 | 5.94 | 87.5 | 91.9 | 70/72 |
| N=30, prefix 1 | static RBAC | 0.00 | 0.0 | 0.0 | 0/72 |
<!-- /table:fp_cert -->

**Why the catch rate needs a split.** On LANL, a red-team user's session can be terminated by that user's *own normal* activity (more than five book misses in one day: the 6th, 7th and 8th are dropped, and the third drop ends the session), after which every later event, including red-team events, is dropped. Counting those drops as catches would credit SHAF-1 for a side effect of friction. Table 8 splits SHAF-1's outcome on each red-team event by cause. "Own causes" are a HOLD on the event, a DROP decided on the event itself, or a DROP in a session whose terminating event was a red-team event.

**Table 8.** SHAF-1 outcome per LANL red-team event, by cause.

<!-- table:lanl_causes -->
| run | red-team events | HOLD | DROP on the event | DROP, terminated by red-team event | DROP, terminated by benign event | PASS | flagged % (all causes) | flagged % (own causes) | users flagged (own causes) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| N=7, prefix 0 | 652 | 193 | 48 | 54 | 273 | 84 | 87.1 | 45.2 | 78/94 |
| N=7, prefix 1 | 652 | 178 | 53 | 49 | 333 | 39 | 94.0 | 42.9 | 70/94 |
<!-- /table:lanl_causes -->

**LANL reading.** With a 7-day book, 652 red-team events fall in the ENFORCE days. SHAF-1 held 193 of them, dropped 48 on the event itself and 54 in sessions that a red-team event had terminated; 273 were dropped only because the user's *normal* activity had already terminated the session, and 84 passed. Counting own causes, SHAF-1 flagged 45.2% of red-team events and 78 of 94 red-team users; 12 users appear "caught" only through friction. The all-causes figure (87.1%, 90 of 94 users) overstates detection and is not used. The friction behind it is visible in the termination counts: 8 397 sessions were terminated by benign events and 15 by red-team events. The baselines flag more red-team events (n-gram 91.0%, step-up 100%) but ask for 130 and 267 approvals per user-day respectively, against 1.74 for SHAF-1, and interrupt 96.8% and 98.3% of normal user-days. With a 30-day book SHAF-1 interrupted 8.6% of user-days, but every red-team event falls inside the SHADOW period, so no catch rate can be measured, and whether red-team patterns entered the book was not measured.

**CERT reading.** With 30 SHADOW days, SHAF-1 interrupted 6.4% of normal user-days, far fewer than n-gram (23.3%) or step-up (87.5%), but flagged only 4.0% of insider events (14 of 72 insiders; 5.4% counting all causes). The role-level book learns USB and file-copy activity as normal for the role, CERT has no `T2` move in our mapping, and the insiders stay inside the booked trajectory. This is the mimicry limit (Section 7), measured. In a bank the equivalent is a back-office employee who copies customer records a few at a time, within the volume their role normally handles.

### 6.3 Latency

![Latency](figures/latency.svg)

**Figure 6.** Decision latency per path: median, 95th and 99th percentile, one sequential client over loopback. Source `results/latency.json`.

**Table 9.** Latency, 100 000 measured requests per path after 5 000 warm-up, four request kinds in rotation. Source: `results/latency.json`.

<!-- table:latency -->
| path | n | p50 µs | p95 µs | p99 µs | per s | HTTP 5xx | wrong decisions |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| engine only, ENFORCE | 100 000 | 34.6 | 49.3 | 58.9 | 30 658 | — | 0 |
| HTTP to backend, no sentry | 100 000 | 77.8 | 88.6 | 131.2 | 12 388 | 0 | — |
| HTTP via sentry, check mode | 100 000 | 142.8 | 189.3 | 315.1 | 6 433 | 0 | 0 |
| HTTP via sentry, proxy mode | 100 000 | 223.1 | 272.0 | 477.5 | 4 393 | 0 | 0 |
<!-- /table:latency -->

The engine decides in 34.6 µs at the median and 58.9 µs at the 99th percentile, in a single Python process with 1 000 sessions and about 26 000 open challenges. The nginx check mode adds the HTTP hop: 142.8 µs median, 315.1 µs p99, against 77.8 µs median for a direct request to the stub backend. Proxy mode, which also forwards the request upstream, took 223.1 µs median and 477.5 µs p99 with 0 HTTP 5xx answers. An earlier version of the sentry opened a new upstream connection per request and returned 502 for about half of the requests under sustained load; the sentry now reuses upstream keep-alive connections. Rare maxima of tens of milliseconds occur in every path. These are loopback measurements with one sequential client; throughput under concurrency was not measured. For comparison of scale only: a human approval takes seconds to minutes, and a routine request that passes adds well under a millisecond.

## 7. Limitations

> **In plain words.** SHAF-1 is good at stopping a stranger who suddenly does unusual or critical things with a stolen login. It is weak against an insider who behaves exactly like a normal colleague. In our tests it also stopped some normal users too often when it had learned from only one week. It has not been tried in a real bank.

- **Mimicry and insiders.** An attacker who stays inside booked transitions passes. CERT shows this directly (4.0% of insider events flagged). Only `T2` actions are always held; their protection depends on classifying the right actions as `T2`.
- **Friction is not tuned.** With a 7-day book, SHAF-1 interrupted 40.3% of normal LANL user-days; with 30 days, 8.6%. A busy user who leaves the book eight times in one day (five holds, then three drops) is terminated; we did not tune `NOVELTY_BUDGET`, `DENY_LIMIT` or per-user books on these datasets, and we did not fix success thresholds before the runs.
- **Slow agents.** An attacker who issues one off-book request per day stays under the Novelty Budget and produces holds that a tired approver might approve. SHAF-1 converts the attack into approval requests; it does not decide them.
- **SHADOW poisoning.** A pattern used by enough compromised accounts on enough days during SHADOW enters the book candidate list (Section 6.1). Human review is the remaining control.
- **Friendly fire.** Book misses by legitimate users after a process change produce holds until the book is updated. Termination after three drops affects legitimate users too: on the first day of a new reconciliation procedure, a diligent operations team could lock itself out.
- **Client integration.** A held request returns `428` with a challenge id, and the client must wait and repeat the identical request with that id. Agents and SDKs can do this; existing browser-based applications need client changes, which v0.1 does not provide.
- **No ablation.** We did not measure what the `T1` book and the `R`/`C` state add over a simpler gate that only holds `T2` actions and applies Burst Guard. In the testbed most benign approval requests are `T2` (Section 6.1), so this comparison matters.
- **Only HTTP, only through the gateway.** Requests that bypass the gateway, non-HTTP channels and on-chain execution are invisible.
- **Evaluation limits.** CERT is synthetic. Neither dataset contains HTTP routes, `T2` moves, delegation or burst profiles. The adversarial testbed is synthetic and written by the author. There is no LLM-gate baseline. The approver channel in the demo is simulated. The reference implementation is a single Python process; throughput under concurrency was not measured.
- **Standards status.** The approval envelope is a proposal; it has not been discussed in any working group.

## 8. Toward a common approval format

> **In plain words.** If every bank built its own guard and its own approval app, the two would only work with each other. A standard is a shared rulebook, written by an industry group, that fixes what the message between the guard and the approver's phone must contain. With it, any approval app could work with any guard, the way any bank card works in any cash machine.

**Why a standard.** In practice the gateway, the identity provider and the approval app come from different vendors. They can only work together if they agree on what a held request looks like, what the approver is shown, and what a valid approval must contain. Writing that agreement down is what a standard does.

**What would be standardised.** Not SHAF-1's engine: how a gateway reaches its decision can differ between organisations. Three things cross organisational boundaries:

1. the challenge and approval envelope, between the gateway and the approval app: what the approver sees and what exactly the signature covers;
2. the book format, between an analytics tool that proposes patterns and the gateway that enforces them;
3. termination signals, between the gateway and the identity provider that ends the session.

**Where.** The OpenID Foundation's AuthZEN working group writes standards for authorization decisions [AuthZEN API]. Its Access Request and Approval Profile draft [AuthZEN ARA] already describes the flow "request denied → access requested → approved → re-evaluated". The draft already binds an approval to the request; SHAF-1's additional rules could be offered as input to it, through its extension points: the approval is also bound to the session's frozen state (`state_digest`), the bound parameters are fixed per route (`action_digest`), the approver can never be the requester or the represented user, and the release is single-use (Table 2). RAR `authorization_details` [RFC 9396] could carry the parameters shown to the approver, and session termination maps to the CAEP "session revoked" event [CAEP].

**Status.** Nothing has been submitted, and the working group's mailing list has not yet been read. Before a proposal is credible it needs peer review, a second independent implementation and at least one interested operator.

## 9. Future work

- Tune friction on more realistic data: per-user books, `T2` classification of exfiltration moves, and Novelty Budget and `DENY_LIMIT` values chosen before measurement (v0.2; not tuned on the datasets used here).
- A pilot with HTTP-level logs of a real critical service, including `T2` actions and real approver behaviour.
- A shared state store for several sentry instances; session purge and a per-session cap on open challenges.
- CAEP/SSF events on termination; an `EventSource` for non-HTTP channels.
- A second implementation (Go or Rust) checked against the test vectors; ML-DSA-65 known-answer vectors.
- An ablation: SHAF-1 against `T2`-only approval, `T2`-only approval with Burst Guard, and SHAF-1 without the `T1` book, on the same events.
- A stricter release option that re-checks the current session state, and its effect on legitimate parallel requests, measured with concurrent clients.
- An LLM-gate baseline, to measure what a natural-language gate adds or loses.

## 10. Reproducibility

Code, specification, test vectors and result files are in the code repository https://github.com/faithere1/shaf-1, release v0.1.0-draft (Apache-2.0). The SHA-256 of `spec/test_vectors.json` is listed in the release notes. The datasets are downloaded separately; see `eval/dataset_mapping.md`. The main commands:

- tests (unit, vector and end-to-end): `.venv/bin/python -m pytest tests/ -q`
- independent check of the test vectors: `python3 -I tools/verify_vectors_independent.py`
- measurements: `eval/latency.py`, `eval/sim_adversarial.py`, `eval/fp_public_datasets.py`
- tables and figures: `eval/report.py`, `eval/figures.py`, `eval/paper_tables.py`
- this document: `python3 -I paper/fetch_fonts.py`, then `python3 -I paper/build_paper.py --pdf`

## Acknowledgements

This paper was written with the assistance of Claude Opus 5.5 (Anthropic), used by the author as a participant in Anthropic's Cyber Verification Program (CVP). It is a defensive concept study: no system was attacked, and the evaluation uses synthetic scenarios and public datasets (LANL, CERT r4.2). The LANL data are provided by Los Alamos National Laboratory and the CERT data by Carnegie Mellon University. The views expressed are the author's own and do not represent Anthropic.

## References

- [AuthZEN API] OpenID Foundation AuthZEN WG. *Authorization API 1.0*, Final Specification, January 2026. https://openid.net/specs/authorization-api-1_0-final.html
- [AuthZEN ARA] K. McGuinness. *AuthZEN Access Request and Approval Profile 1.0*, Draft 1, 3 December 2026. https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html
- [Binance 2026] Binance. "29 October 2026 Binance Security Incident: Initial Findings and Response Update", 3 November 2026. https://www.binance.com/en/blog/community/3229153443759566763
- [CAEP] OpenID Foundation. *OpenID Continuous Access Evaluation Profile 1.0*, Final, 2025. https://openid.net/specs/openid-caep-1_0.html
- [DBIR 2026] Verizon. *2026 Data Breach Investigations Report*, pp. 15–16. https://www.verizon.com/business/resources/reports/dbir/
- [EU 2018/389] Commission Delegated Regulation (EU) 2018/389, Article 5 "Dynamic linking". https://www.legislation.gov.uk/eur/2018/389/article/5
- [FIDO UAF] FIDO Alliance. *UAF Protocol Specification v1.1*, Proposed Standard, 2017-02-02 (Transaction Confirmation). https://fidoalliance.org/specs/fido-uaf-v1.1-ps-20170202/fido-uaf-protocol-v1.1-ps-20170202.pdf
- [Forrest 1996] S. Forrest, S. A. Hofmeyr, A. Somayaji, T. A. Longstaff. "A Sense of Self for Unix Processes." IEEE Symposium on Security and Privacy, 1996, pp. 120–128. doi:10.1109/SECPRI.1996.502675
- [HSGAC 2021] U.S. Senate Committee on Homeland Security and Governmental Affairs. *Threats to Critical Infrastructure: Examining the Colonial Pipeline Cyberattack*, S. Hrg. 117-429, 8 June 2021. https://www.govinfo.gov/content/pkg/CHRG-117shrg46569/html/CHRG-117shrg46569.htm
- [Kent 2015] A. D. Kent. *Comprehensive, Multi-Source Cyber-Security Events*. Los Alamos National Laboratory, 2015. doi:10.17021/1179829
- [Lindauer 2020] B. Lindauer. *Insider Threat Test Dataset*. Carnegie Mellon University, 2020. doi:10.1184/R1/12841247.v1
- [Mandiant 2024] Mandiant (Google Cloud Threat Intelligence). "UNC5537 Targets Snowflake Customer Instances for Data Theft and Extortion", June 2024. https://cloud.google.com/blog/topics/threat-intelligence/unc5537-snowflake-data-theft-extortion
- [NYDFS 2020] New York State Department of Financial Services. *Twitter Investigation Report*, October 2020. https://www.dfs.ny.gov/Twitter_Report
- [Okta 2023] Okta Security. "Unauthorized Access to Okta's Support Case Management System: Root Cause and Remediation", 3 November 2023. https://sec.okta.com/articles/2023/11/unauthorized-access-oktas-support-case-management-system-root-cause/
- [RFC 8693] M. Jones et al. *OAuth 2.0 Token Exchange*. RFC 8693, 2020.
- [RFC 8785] A. Rundgren, B. Jordan, S. Erdtman. *JSON Canonicalization Scheme (JCS)*. RFC 8785 (Independent Submission), 2020.
- [RFC 9396] T. Lodderstedt, J. Richer, B. Campbell. *OAuth 2.0 Rich Authorization Requests*. RFC 9396, 2023.
- [RFC 9470] V. Bertocci, B. Campbell. *OAuth 2.0 Step Up Authentication Challenge Protocol*. RFC 9470, 2023.
- [SSF] OpenID Foundation. *OpenID Shared Signals Framework Specification 1.0*, Final, 2025. https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html
- [Uber 2022] Uber Technologies. "Security update", Uber Newsroom, September 2022. https://www.uber.com/newsroom/security-update/ ; Form 8-K, Exhibit 99.1. https://www.sec.gov/Archives/edgar/data/1543151/000155278122000558/e22427_ex99-1.htm
- [Ward 2014] R. Ward, B. Beyer. "BeyondCorp: A New Approach to Enterprise Security." *;login:* 39(6), 2014, pp. 6–11.
