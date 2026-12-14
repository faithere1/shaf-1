# SHAF-1 — Related Work and Positioning

Status: research notes. Sources verified on 2026-12-11. Update (2026-12-13): §1.6 AuthZEN Access Request and Approval Profile, §1.9 industry data (DBIR 2026), §3 standards venue re-assessed against the WG charters, §1.8 UEBA row dropped from the paper.

Rules: every entry has a verifiable identifier (DOI, RFC number, or official URL). Entries whose source could not be verified are listed in §4 as **missing** and are not cited in the spec or the paper until they are verified.

## 1. Entries

### 1.1 Sequence-based anomaly detection

**Forrest, S., Hofmeyr, S. A., Somayaji, A., Longstaff, T. A. "A Sense of Self for Unix Processes." Proc. 1996 IEEE Symposium on Security and Privacy, Oakland, CA, pp. 120–128. DOI: 10.1109/SECPRI.1996.502675.**

*Summary.* The paper defines "normal" behaviour of a privileged Unix process as the set of short system-call sequences (n-grams) seen during normal operation. At run time, sequences not in this database are counted as mismatches, and a high mismatch rate indicates an intrusion. It showed that a compact database of short-range correlations is stable for normal behaviour and distinctive for several known attacks. It is the origin of the sliding-window "sense of self" line of host-based anomaly detection.

*Difference from SHAF-1.* SHAF-1's ordered critical window `C` applies the same short-window idea to post-authentication **session moves** instead of system calls. Unlike Forrest et al., SHAF-1 (a) separates unordered routine context `R` from the ordered critical window, (b) stores **human-approved transition patterns** rather than every observed sequence, (c) issues an inline, deterministic decision per request instead of a mismatch score, and (d) always requires approval for irreversible (`T2`) actions, whatever the history. An n-gram detector of this kind is one of the evaluation baselines.

### 1.2 Step-up authentication

**RFC 9470 — Bertocci, V., Campbell, B. "OAuth 2.0 Step Up Authentication Challenge Protocol." IETF, Standards Track, September 2023. https://www.rfc-editor.org/rfc/rfc9470.html**

*Summary.* RFC 9470 lets a resource server reject a request whose access token reflects an authentication event that is too weak or too old. The rejection carries a challenge stating the required `acr_values` and/or `max_age`. The client then sends the user back to the authorization server to authenticate again and retries with a new token. Escalation is binary: re-authenticate, or be denied.

*Difference from SHAF-1.* SHAF-1's `HOLD` → retry flow (§5.8) has the same challenge shape. However: (a) the trigger is the session's **trajectory**, not the token's authentication strength; (b) the approval comes from a **separate approver over an independent channel**, so the possibly compromised user cannot satisfy it; (c) the approval is bound to **one request's parameters** (`action_digest`) and the frozen state, not to a fresher session. RFC 9470 re-establishes "who you are". SHAF-1 asks "should this specific action happen now".

### 1.3 Transaction-specific authorization

**RFC 9396 — Lodderstedt, T., Richer, J., Campbell, B. "OAuth 2.0 Rich Authorization Requests." IETF, Standards Track, May 2023. https://www.rfc-editor.org/rfc/rfc9396.html**

*Summary.* RAR adds the `authorization_details` parameter, a JSON array of typed objects, so a client can request fine-grained authorization (e.g. a payment of a given amount to a given creditor) instead of coarse scope strings. The authorization server can show these details to the user for consent, and resource servers can enforce them.

*Difference from SHAF-1.* `action_digest` (§5.7) has the same goal: binding authorization to the concrete parameters of an action. SHAF-1 differs in where the binding happens. RAR binds at **token issuance** at the request of the client, which may be compromised. SHAF-1 binds at the **gateway**, from the observed request, after a trajectory-based decision. `authorization_details` is a natural carrier for SHAF-1's `display` and `action_params` in a future OAuth profile (see §3).

### 1.4 Transaction signing / dynamic linking

**Commission Delegated Regulation (EU) 2018/389 (RTS on strong customer authentication and common and secure open standards of communication under PSD2), Article 5 "Dynamic linking". https://eur-lex.europa.eu/eli/reg_del/2018/389/oj** (consolidated UK-retained text: https://www.legislation.gov.uk/eur/2018/389/article/5)

*Summary.* For electronic remote payments, Article 5 requires that the payer is made aware of the amount and payee, that the authentication code is specific to that amount and payee, and that any change to either invalidates the code. Payment service providers must protect the confidentiality, authenticity and integrity of the amount and payee throughout authentication. For batches, authentication must cover the total amount and the specific payees.

*Difference from SHAF-1.* SHAF-1's OOB approval follows the same principle: the token is bound to `action_digest`, and any parameter change makes it invalid. Dynamic linking applies to **every** payment and is triggered by the transaction type. SHAF-1 generalises the binding to any HTTP/API action class (`T2` always, `T1` when off-book). It adds state binding (`state_digest`) and requires the approver to be someone other than the session owner.

**FIDO Alliance, UAF Protocol Specification v1.1 (Proposed Standard, 2017-02-02), "Transaction Confirmation" operation. https://fidoalliance.org/specs/fido-uaf-v1.1-ps-20170202/fido-uaf-protocol-v1.1-ps-20170202.pdf**; UAF Client API and Transport v1.2: https://fidoalliance.org/specs/fido-uaf-v1.2-id-20180220/fido-uaf-client-api-transport-v1.2-id-20180220.html

*Summary.* Besides registration and authentication, UAF defines a Transaction Confirmation operation. The relying party sends transaction text, the authenticator displays it to the user, and after local user verification it returns a signed assertion covering that transaction. With an authenticator that has a trusted display, this supports "What You See Is What You Sign" (WYSIWYS).

*Difference from SHAF-1.* SHAF-1's `display` field and signed approval token apply the WYSIWYS principle. In FIDO, the **same user** who initiated the transaction confirms it on their own authenticator. In SHAF-1, a **designated approver**, possibly two (`approvals_required: 2`), confirms it from a channel independent of the compromised endpoint. SHAF-1 also binds the approval to the session's frozen trajectory state, not only to the transaction text.

*Note:* the exact normative WYSIWYS display requirements were not located in the retrieved spec text. The paper will cite the Transaction Confirmation operation, not a "WYSIWYS specification". → §4.

### 1.5 Continuous authorization and zero trust

**OpenID Foundation. "OpenID Continuous Access Evaluation Profile 1.0" (Final, 2025). https://openid.net/specs/openid-caep-1_0.html** and **"OpenID Shared Signals Framework Specification 1.0" (Final, 2025). https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html**

*Summary.* The Shared Signals Framework (SSF) defines how cooperating parties (transmitters and receivers) exchange security events as Security Event Tokens over push or poll streams. CAEP is a profile of SSF. It defines event types such as session revoked, credential change and assurance-level change, so that a relying party can re-evaluate access during a session instead of only at login. Both reached Final status in 2025.

*Difference from SHAF-1.* CAEP/SSF is a **signalling** layer. It does not decide which in-session actions are suspicious. SHAF-1 is a **decision** point that can produce CAEP events (e.g. "session revoked" after `DROP`/`DENY_LIMIT`) and could consume them (e.g. a "credential change" event invalidating pending challenges). The CAEP mapping is a v0.2 item.

**Ward, R., Beyer, B. "BeyondCorp: A New Approach to Enterprise Security." ;login: 39(6), December 2014, pp. 6–11. https://www.usenix.org/publications/login/dec14/ward**

*Summary.* Describes Google's move away from a privileged corporate network. Access to internal applications is granted based on device and user credentials and inventory state, enforced by an access proxy, regardless of network location. It is a foundational description of the zero-trust access model.

*Difference from SHAF-1.* BeyondCorp decides **whether a device and user may reach an application**. SHAF-1 assumes that decision has already been made correctly, and then evaluates **what the authenticated session does**. SHAF-1 can run inside a BeyondCorp-style access proxy as an extra post-auth check.

### 1.6 Authorization decision APIs

**OpenID Foundation AuthZEN WG. "Authorization API 1.0" (Final Specification, approved January 2026). https://openid.net/specs/authorization-api-1_0-final.html**

*Summary.* Defines a transport-agnostic API, with a normative HTTPS binding, through which a Policy Enforcement Point (PEP) asks a Policy Decision Point (PDP) for an access decision about a subject, action, resource and context. It also defines search APIs that list allowed subjects, resources or actions. Final status was approved in January 2026.

*Difference from SHAF-1.* AuthZEN standardises the **PEP↔PDP question-and-answer interface**. It does not define trajectory state or out-of-band approvals. A SHAF-1 sentry can be modelled as a PDP. Its three-valued decision (`PASS`/`HOLD`/`DROP`) and its challenge are not part of the AuthZEN decision model and would need a profile or extension (see §3).

**OpenID AuthZEN WG. "AuthZEN Access Request and Approval Profile 1.0", Draft 1, 3 December 2026, author K. McGuinness (Independent), listed under "Working Group Drafts". https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html** (read in full and verbatim on 2026-12-13)

*Summary.* Extends the Authorization API so that a PEP can submit an *access request* after a "requestable denial". Its invariants include "A requestable denial is still a denial", "An approval does not itself grant access" and "An approval is bound to the Access Request it completed". After approval the PEP runs a new Access Evaluation carrying `context.approval`. Approvals are bound to the original subject, resource, action and authorization-relevant context; workflow engines and approver UIs are out of scope.

*Difference from SHAF-1 (corrected 2026-12-13 after a full reading).* This is the closest standards work to SHAF-1's `HOLD` → approval → release flow. It already covers more than an earlier reading assumed: approvals are bound to Subject, Resource, Action, Context, task and requester (§10.2), with an inline form or a base64url SHA-256 hash over RFC 8785 JCS (§14.3.1.3); Context binds only if the PDP marks it authorization-relevant (§10.1); approver eligibility "including self-approval restrictions" must be checked, but local policy may allow an exception (§13.4.1). What it leaves open or does differently: the trigger is the PDP's ("does not define an approval policy language", §13.4); tasks are bound "rather than to a specific access token, session, or PEP instance" (§13.3.3); approvals expire but may be reused within their scope (§11.9.1, §12.3.4), `jti` replay tracking is SHOULD (§14.3.1.1); JWS is required, no algorithm is fixed (§14); approver UI and out-of-band channel are out of scope (§1, §16); rate limits are SHOULD without values (§13.3.2); revocation is checked at re-evaluation, CAEP/SSF are not referenced (§12.3.3); extension points are listed in §17.2 (e.g. `context`, `result.mode`, profiles §17.6). The earlier statement that a canonical parameter digest is "left to the deployment" was wrong and is withdrawn. SHAF-1's distinct rules: binding to the session's frozen state, parameters fixed per route, single-use release, a strict ban on approval by the actor or represented user, display recomputation before signing, and a defined trigger. Paper §4 Table 2 states these with section numbers.

**Charters (read 2026-12-13).** AuthZEN WG charter, https://openid.net/wg/authzen/charter/: scope is "An API to communicate authorization requests and decisions between Policy Decision Points (PDPs) and Policy Enforcement Points (PEPs)"; approvals, step-up and transaction authorization are not named. IETF OAuth WG charter (charter-ietf-oauth-06), https://datatracker.ietf.org/wg/oauth/about/: names "authorization of automated agents working on behalf of users" as work, and a 2026-12-31 milestone for "Transaction Tokens"; RFC 9396 is not named.

### 1.7 Delegation and canonicalization (building blocks used by SHAF-1)

**RFC 8693 — Jones, M., Nadalin, A., Campbell, B., Bradley, J., Mortimore, C. "OAuth 2.0 Token Exchange." IETF, Standards Track, January 2020. https://www.rfc-editor.org/rfc/rfc8693.html**

*Summary.* Defines a token-exchange grant through which a client obtains a token for a different audience or with delegated rights. Its `act` (actor) claim represents a delegation chain: who is acting on behalf of whom.

*Use in SHAF-1.* SHAF-1 derives `on_behalf_of` for AI tools and agents from a trusted `act` claim, never from the request body.

**RFC 8785 — Rundgren, A., Jordan, B., Erdtman, S. "JSON Canonicalization Scheme (JCS)." Independent Submission, Informational, June 2020. https://www.rfc-editor.org/rfc/rfc8785.html**

*Summary.* Defines a deterministic serialisation of JSON for hashing and signing: I-JSON subset, ECMAScript serialisation of primitives (including numbers), and recursive lexicographic sorting of object properties by UTF-16 code units. Lone surrogates, NaN and Infinity must cause an error.

*Use in SHAF-1.* `action_digest` uses JCS (§5.7). **Caveat:** RFC 8785 is an Independent Submission, not an IETF standard. The paper and the spec say so.

### 1.8 User and Entity Behaviour Analytics (UEBA)

*Summary.* UEBA is a product category: statistical or machine-learning models of user and entity behaviour that produce risk scores, usually consumed by a SIEM/SOC out of band.

*Difference from SHAF-1.* SHAF-1 is deterministic, inline, explainable per decision (`book_entry_id`), and specified with test vectors. UEBA scores are probabilistic, vendor-specific and usually asynchronous.

*Source:* **missing.** No vendor-neutral, verifiable definition was found. The UEBA row is not cited in the paper.

### 1.9 Industry data (motivation only)

**Verizon. "2026 Data Breach Investigations Report (DBIR)". Official PDF from https://www.verizon.com/business/resources/reports/dbir/ (downloaded 2026-12-13, SHA-256 `4a2788bc5afb2ecd6dd8dbc8a32ae2b21dcf2517b36f0763560616ea1fc7241b`, 121 pages; the incidents took place 1 Nov 2024 – 31 Oct 2025 per the official FAQ).** Figures read from the report text:

- p. 15: "The exploitation of vulnerabilities is the most prominent initial access vector in our dataset this year, reaching the height of 31%" (Figure 10, non-Error, non-Misuse breaches, n=20,023).
- p. 16: "Credential abuse, previously our most common, has fallen steeply from 22% in the 2025 DBIR to 13%"; the drop is partly due to adding Pretexting as a tracked vector ("this value without the addition of Pretexting would have been 16%").
- p. 16: "if you consider all instances of credential abuse at any point in the breach progression, it still sits on top at 39%" (Figure 11, n for 2026 dataset = 19,905).

*Use in the paper.* Only these three statements, with page numbers. The motivation stays "credentials and sessions appear at some point in the attack chain"; SHAF-1 does not address vulnerability exploitation at the initial access step.

## 2. Claimed contribution

The individual building blocks exist: short-window sequence models (Forrest 1996), challenge-based step-up (RFC 9470), parameter-bound authorization and signing (RFC 9396, PSD2 RTS Art. 5, FIDO UAF Transaction Confirmation), continuous-access signalling (CAEP/SSF), and PEP/PDP decision APIs (AuthZEN). The narrow claim is their combination in **one post-authentication, inline, deterministic standard**:

1. a language-independent, test-vector-pinned **canonical state encoding** that separates the unordered routine context from the ordered critical window;
2. a **pattern-based transition book** over this encoding, built under support thresholds and human review;
3. a **single-use OOB approval envelope** bound to the frozen state and the request's parameters, issued by an approver other than the session owner.

Not claimed: a new detection paradigm, complete protection against AI agents, or measured "persuasion resistance". Resistance to natural-language persuasion is a **design property** (no NL processing), not an experimental result.

## 3. Standardisation venue: preliminary assessment

This section compares an OAuth profile (RFC 9470 + RFC 9396) with an AuthZEN profile as the home of the approval-envelope protocol. Preliminary reading, based only on the documents above:

| Criterion | OAuth WG (RFC 9470 + RFC 9396 profile) | OpenID AuthZEN (Authorization API 1.0 profile) |
| :--- | :--- | :--- |
| Matching architectural role | Resource server ↔ client ↔ AS. The approver is not a first-class role | PEP ↔ PDP. A SHAF-1 sentry maps naturally to a PDP and the gateway to a PEP |
| Challenge semantics | RFC 9470 already defines a challenge/retry pattern, but for re-authentication of the **same user** | No challenge/hold concept in 1.0. It would need an extension |
| Parameter binding | RAR `authorization_details` is a good carrier for `action_params` / `display` | The `context` object can carry them, with no standard semantics |
| Maturity / timing | Mature WG, many active drafts | 1.0 Final since Jan 2026. New profiles are being drafted (e.g. an MCP profile, 2026), so a new profile is likely to be welcome |

**Re-assessment (2026-12-13, after reading both charters and the Access Request and Approval Profile, see §1.6):** the AuthZEN charter covers the PEP↔PDP interface; the new AuthZEN Access Request and Approval Profile (Draft 1, Dec 2026) already defines "requestable denial → access request → approval → re-evaluation". The recommended direction is therefore narrower than the first reading below: bring SHAF-1's **binding rules** (`state_digest`, `action_digest`, independent approver, single-use release) to the AuthZEN WG as input to, or a profile of, that draft, and use RAR `authorization_details` only as a possible carrier of `display`/`action_params`. The OAuth WG's agent-delegation work item is a secondary venue for the delegation part. The mailing-list discussion was not read.

**First, tentative direction (kept for the record):** the gateway↔sentry decision interface fits **AuthZEN** best (`HOLD` as an extended decision carrying a challenge reference). The approver-side envelope (challenge display + signed approval bound to `action_digest`) could reuse **RAR `authorization_details`** for its content. The charters were read later (re-assessment above); the mailing-list discussions have not been read.

## 4. Missing or partially verified sources

| Item | Status | Needed action |
| :--- | :--- | :--- |
| UEBA vendor-neutral definition | **Missing**; not cited in the paper | Cite only if a survey or standards definition is found |
| FIDO WYSIWYS normative display requirements | Partially verified (Transaction Confirmation exists; WYSIWYS wording only seen in secondary text) | Read UAF Authenticator Commands / ASM specs, or cite only "Transaction Confirmation" |
| PSD2 RTS 2018/389 EUR-Lex text | Article content confirmed via the legislation.gov.uk retained copy and EBA Q&A. EUR-Lex ELI link not opened | Open the EUR-Lex text and confirm the Article 5 paragraph numbers |
| RFC 2119 / RFC 8174 (keywords for the spec) | Not searched (standard references) | Verify before the next spec revision |
| Candidate extra related work: NIST SP 800-207 (Zero Trust Architecture); academic work on session-hijack detection and transaction authorization | **Not verified, not cited** | Literature pass before the next revision |

## 5. Source list (all verified unless marked in §4)

- Forrest et al. 1996 — DOI 10.1109/SECPRI.1996.502675
- RFC 9470 — https://www.rfc-editor.org/rfc/rfc9470.html
- RFC 9396 — https://www.rfc-editor.org/rfc/rfc9396.html
- RFC 8693 — https://www.rfc-editor.org/rfc/rfc8693.html
- RFC 8785 — https://www.rfc-editor.org/rfc/rfc8785.html
- EU Delegated Regulation 2018/389, Art. 5 — https://www.legislation.gov.uk/eur/2018/389/article/5
- FIDO UAF Protocol v1.1 — https://fidoalliance.org/specs/fido-uaf-v1.1-ps-20170202/fido-uaf-protocol-v1.1-ps-20170202.pdf
- FIDO UAF Client API and Transport v1.2 — https://fidoalliance.org/specs/fido-uaf-v1.2-id-20180220/fido-uaf-client-api-transport-v1.2-id-20180220.html
- OpenID CAEP 1.0 — https://openid.net/specs/openid-caep-1_0.html
- OpenID SSF 1.0 — https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html
- BeyondCorp (Ward & Beyer 2014) — https://www.usenix.org/publications/login/dec14/ward
- OpenID AuthZEN Authorization API 1.0 — https://openid.net/specs/authorization-api-1_0-final.html
- OpenID AuthZEN Access Request and Approval Profile 1.0, Draft 1 — https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html
- AuthZEN WG charter — https://openid.net/wg/authzen/charter/; IETF OAuth WG charter — https://datatracker.ietf.org/wg/oauth/about/
- Verizon 2026 DBIR — https://www.verizon.com/business/resources/reports/dbir/ (pp. 15–16)
