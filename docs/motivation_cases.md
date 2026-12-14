# SHAF-1 — Motivation Cases

Status: research notes. Verified on 2026-12-11; Colonial Pipeline and DBIR updated on 2026-12-13.

## Method

- Each case is checked against a **primary source**: the victim's own incident report, a regulatory report, sworn testimony, or a report from the incident-response firm. Secondary reporting is used only where the primary source could not be retrieved, and such places are marked `[secondary]`.
- The claims in the initial project brief and in early press coverage were treated as hypotheses. Anything the primary source does not state is either removed or marked `[assumption]`.
- For each step of the attack chain we state which SHAF-1 decision **would** be produced, under which preconditions, or that the step is **out of scope**. We do not claim that SHAF-1 would have "prevented" any incident.
- The decision labels follow the specification: `T0`/`T1`/`T2` tiers, `PASS`/`HOLD`/`DROP` decisions, Burst Guard, Novelty Budget, `DENY_LIMIT`.

Summary of outcome:

| Case | Primary source verified | Kept | Relation to SHAF-1 v0.1 |
| :--- | :--- | :--- | :--- |
| Binance, 29 Oct 2026 | Yes (Binance initial report, 2026-11-03) | Yes, main case study | Directly relevant to the last steps of the chain |
| Uber, Sep 2022 | Yes (Uber newsroom update; Form 8-K exhibit) | Yes | Directly relevant (approval fatigue, internal tools) |
| Snowflake customers, 2024 | Yes (Mandiant UNC5537 report) | Yes | Directly relevant (bulk export = `T2`) |
| Okta support system, 2023 | Yes (Okta root-cause analysis) | Yes | Partially relevant |
| Twitter, Jul 2020 | Yes (NYDFS investigation report) | Yes | Directly relevant (internal admin tool) |
| Colonial Pipeline, 2021 | Yes (CEO Senate testimony, reported) `[secondary]` for wording | Yes, as an **out-of-scope** case | Largely out of scope (network/VPN, not HTTP/API) |

No candidate case had to be removed.

---

## 1. Binance, 29 October 2026 (main case study)

### 1.1 Sources

- **Primary:** Binance, "29 October 2026 Binance Security Incident: Initial Findings and Response Update", 2026-11-03. https://www.binance.com/en/blog/community/3229153443759566763. The report calls itself "our initial report". The word "preliminary" does not appear in it.
- **Primary (not retrievable):** FBI, "North Korea Responsible for $6 Billion+ Binance Attack", https://www.fbi.gov/investigate/cyber/alerts/2026/north-korea-responsible-for-6-billion-binance-attack. The page returned HTTP 403 to our fetcher. Its content is known here only through secondary reporting.
- **Secondary (attribution only):** The Record, https://therecord.media/fbi-blames-tradertraitor-for-binance-hack; BleepingComputer, https://www.bleepingcomputer.com/news/security/fbi-links-63-billion-binance-crypto-heist-to-north-korean-hackers/.
- **Earlier FBI attribution of Bybit 2025 to TraderTraitor:** FBI PSA I-022625-PSA, https://ic3.gov/psa/2025/psa250226.

### 1.2 Corrections to the initial account

The primary report disagrees with or does not support several statements in the initial project brief, which followed early press coverage:

| # | Initial account says | Primary report says | Action |
| :--- | :--- | :--- | :--- |
| C-1 | June: the engineer downloaded "malware disguised as a popular AI coding tool" | Engineer A (Wallet DevOps) downloaded **a tampered Homebrew installation** in order to install a popular AI coding tool found through a search engine. Security detected the anomaly, replaced the device and rotated credentials. The engineer's role and colleagues were nonetheless exposed to the attacker | Corrected |
| C-2 | September: malware "evades EDR and deletes its traces" | "The 0-day malware was not detected by the endpoint security protection tools at the time." The attacker "took steps to conceal the malicious activity and remove traces". The listed steps include replacing a `pyenv` binary with a malicious one | Wording aligned with the report |
| C-3 | 20 Oct: the internal AI tool was used to reach "the systems of two engineers on the wallet team" | Correct: Engineer B's compromised computer and an internal AI tool were used "to gain control over" Engineer A and Engineer C. The report **does not say** that a vulnerability in the tool was exploited, and it does not say the opposite either | Kept. The phrase "no vulnerability was exploited" is dropped as unsupported |
| C-4 | A **persistent** container deploy token on a laptop | Engineer A "had a container deployment permission token on his computer". Persistence and storage method are **not stated** | "Persistent" is dropped |
| C-5 | First ~$400M, then $1.4B in BTC, then ~50 more transactions | Not in the report. The report lists 233.46M XRP (20:05–20:09 UTC, five hot wallets), ~970,500 SOL, 44.2M OP, 18,270 BTC and a final 2,961.9 ETH transfer (finalised 23:56 UTC). The figure "50" refers to **50 signing transactions** used to manipulate the account nonce and set up malicious EIP-7702 delegations | Replaced with the report's figures |
| C-6 | Transactions were "pre-signed" | The word does not appear. The report says the attacker "used the signing service" to submit signing transactions | "Pre-signed" is dropped |
| C-7 | Outflow lasted "about 4 hours after detection" | The report gives no duration. First listed transfer 20:05 UTC, final transfer finalised 23:56 UTC: **≈ 3 h 51 min (our calculation)**. The report does not state the detection time | Recomputed and labelled as derived |
| C-8 | Binance "had to develop procedures on the fly" | Because the hot wallet used MPC, "there was no single private key that could be used to immediately revoke the malicious EIP-7702 authorizations. The team therefore developed and executed a specialized procedure to revoke these authorizations, which required additional time." Also: "suspending withdrawals alone could not stop all unauthorized asset movements" | Kept, now with the exact source |
| C-9 | FBI attributed it to TraderTraitor (same group as Bybit 2025) | Binance cites the FBI for DPRK responsibility but does not name TraderTraitor. The FBI alert naming TraderTraitor is confirmed by secondary reporting only `[secondary]`. The Bybit-to-TraderTraitor attribution is in FBI PSA I-022625-PSA | Kept, with source labels |

Also: the claim that the attacker used AI on their own side is **not** in the report. It stays excluded. The plan already marked it as unverified.

### 1.3 Verified attack chain and SHAF-1 analysis

Times are from the report. The 17:15–19:56 window on 29 Oct has no timezone in the report.

| # | Date | Step (per primary report) | SHAF-1 v0.1 decision | Preconditions / notes |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Jun 2026 | Engineer A installs a tampered Homebrew package while installing an AI coding tool. The device is replaced and credentials are rotated, but the team structure is exposed | **Out of scope** | Endpoint / supply-chain. EDR and application control are responsible |
| 2 | Sep 2026 | Engineer B is approached on a job platform (fake HR video interview, then a fake "CEO" on a chat app) and runs a malicious "assignment" repo on the work computer. The 0-day malware is not detected by endpoint protection. A `pyenv` binary is replaced and traces are removed | **Out of scope** | This is exactly SHAF-1's threat-model starting assumption: a compromised developer laptop with a valid session |
| 3 | 20 Oct 2026 | From Engineer B's machine, the attacker uses an **internal AI tool** to gain control over Engineers A and C. The attacker then discovers a container deployment token on A's computer | **`T1` → `HOLD`** if, and only if, the AI tool is itself an actor behind SHAF-1 | A request by `svc_ai_assist` on behalf of B (`on_behalf_of = sid_B`) to act on **another user's device** is `T1` or higher by default (§4.5). No book entry exists for "developer B → other engineers' machines", so the result is `HOLD`. If the tool reaches the machines over a non-HTTP channel, SHAF-1 v0.1 does not see it |
| 4 | 29 Oct, 17:15–19:56 | The attacker logs onto Engineer C's computer, uses **A's stolen credentials**, deploys a container and triggers a malicious script | **`T2` → `HOLD`** for the deploy, if the deployment API sits behind SHAF-1 and deploys to signing/wallet infrastructure are classed `T2` | A valid deploy token authenticates but **cannot open a `T2` action** (§5.1). A fresh OOB approval bound to this deploy's `action_digest` is needed. An approver would see an unscheduled deploy to the signing environment |
| 5 | 29 Oct | Through the deployed container, the attacker reaches an internal **wallet signing service** and initiates transactions "outside the normal withdrawal process", including **50 signing transactions** that manipulate the account nonce and set malicious EIP-7702 delegations | **`T2` → `HOLD`** per request; **`DROP`** after Burst Guard / `DENY_LIMIT` | Here the caller is the **container's service identity**, not a human session. SHAF-1 can only act if the signing service's **sole** entry point is the SHAF-1 gateway and the container's identity is an actor with its own `actor_class`. 50 `T2` requests in a short window exceed any Burst Guard profile, so the session is terminated (`DROP`, `denied_count ≥ DENY_LIMIT`) |
| 6 | 29 Oct, 20:05–23:56 UTC | Outflows: 233.46M XRP, ~970,500 SOL, 44.2M OP, 18,270 BTC, final 2,961.9 ETH. Total impact ≈ USD 6.34B | Depends on the path. See next column | **Important limit:** once an EIP-7702 delegation is on-chain, the attacker's contract has partial execution rights over the hot wallet and later transfers may **not pass through the signing service at all**. SHAF-1 cannot see on-chain execution. Its effect is limited to step 5, before the delegation is established. For the non-EVM chains (XRP, SOL, BTC), the report does not say how the transfers were signed `[assumption: via the same signing service]` |
| 7 | Response | MPC prevented immediate revocation; a special revocation procedure was developed and took additional time. Delegation cleared at 00:10 UTC, 30 Oct | **Automatic session termination** (`DROP` → terminate → CAEP signal) | SHAF-1 provides a pre-defined "emergency brake" for the **session/workload**. It does **not** solve on-chain revocation of an existing EIP-7702 delegation. That part is out of scope |

### 1.4 Honest limits

- Steps 1–2 are outside SHAF-1's scope. SHAF-1 would not have stopped the campaign from starting.
- SHAF-1's value depends on two deployment facts the report does not reveal: (a) whether the internal AI tool and the signing service were reachable **only** through an HTTP/API gateway, and (b) whether their callers had distinct, trustworthy identities. If the container called the signing service over an internal, ungated path, SHAF-1 would not have seen the requests.
- The decisive window is step 5: the signing requests that set up the EIP-7702 delegations. After delegation, on-chain execution is invisible to SHAF-1.
- The attacker worked slowly over months (June → October). This supports the `T2` rule and the Novelty Budget, not Burst Guard. Burst Guard matters only at step 5.
- Binance's remediation includes "rebuilt the affected internal AI tool and access controls". This independently shows that the AI tool was a control point.

### 1.5 Effect on the design

1. **Workload identities are actors.** Not only AI tools (§4.5) but also deployed containers and jobs that call critical services need an `actor_class` (e.g. `svc_workload`) and their own Burst Guard profile. The initial brief mentioned only AI tools and agents; workloads were added (spec §4).
2. **Sole-entry-point requirement.** The spec should say that a deployment claiming SHAF-1 protection for a `T2` service MUST route **every** caller of that service through the gateway. → spec §3.2.
3. **"B-2026" scenario** (evaluation) is rebuilt from the corrected chain: AI-tool lateral move (step 3) → deploy with a stolen token (step 4) → a burst of 50 signing requests from a workload identity (step 5). The fabricated "$400M / $1.4B" sequence is no longer used.

---

## 2. Uber, September 2022

**Primary sources:** Uber Newsroom, "Security update", https://www.uber.com/newsroom/security-update/. Uber Technologies Form 8-K exhibit 99.1, https://www.sec.gov/Archives/edgar/data/1543151/000155278122000558/e22427_ex99-1.htm.

| # | Step (per primary sources) | SHAF-1 v0.1 decision | Notes |
| :--- | :--- | :--- | :--- |
| 1 | An Uber EXT contractor's corporate password was likely bought on the dark web after malware infected the contractor's personal device | **Out of scope** | Credential theft |
| 2 | Repeated login attempts each triggered a 2FA prompt. The contractor rejected them at first, then accepted one | **Out of scope** for login MFA. **Relevant by design**: in SHAF-1 the approval for a `HOLD` comes from a **separate approver**, not the session owner, and is bound to one request (§5.8). The Novelty Budget caps repeated off-book `T1` attempts (§5.6) | SHAF-1 does not replace login MFA. It removes the "user approves their own request" pattern for post-auth critical actions |
| 3 | The attacker accessed other employee accounts and gained elevated permissions to tools including G-Suite and Slack | **`T1` → `HOLD`** for off-book transitions (e.g. contractor → admin consoles), if those tools' APIs are behind SHAF-1 | Requires the internal tools to be HTTP/API services behind the gateway |

## 3. Snowflake customer instances, 2024 (UNC5537)

**Primary source:** Mandiant / Google Cloud Threat Intelligence, "UNC5537 Targets Snowflake Customer Instances for Data Theft and Extortion", June 2024, https://cloud.google.com/blog/topics/threat-intelligence/unc5537-snowflake-data-theft-extortion.

| # | Step (per primary source) | SHAF-1 v0.1 decision | Notes |
| :--- | :--- | :--- | :--- |
| 1 | Credentials were stolen by infostealers (e.g. Vidar, RisePro, RedLine, Lumma, MetaStealer) on systems Snowflake did not own. Some credentials dated back to 2020 | **Out of scope** | Credential theft |
| 2 | Logins to customer instances that lacked MFA and network allow lists | **Out of scope** | Authentication layer |
| 3 | Reconnaissance and SQL queries (e.g. via DBeaver Ultimate). Data staged and exfiltrated | **`T2` → `HOLD`** for bulk export, regardless of the book (§5.1). Reconnaissance queries count toward the Novelty Budget | **Precondition:** the data platform's query/export API must be behind a SHAF-1 gateway, and "bulk export" must be identifiable from the HTTP request (route + parameters). SQL text inside a single permitted route is a payload, not a trajectory (§3.5). This is a real mapping limitation |

## 4. Okta support case management system, 2023

**Primary source:** Okta Security, "Unauthorized Access to Okta's Support Case Management System: Root Cause and Remediation", 2023-11-03, https://sec.okta.com/articles/2023/11/unauthorized-access-oktas-support-case-management-system-root-cause/. Earlier notice: https://sec.okta.com/articles/2023/10/tracking-unauthorized-access-oktas-support-system.

| # | Step (per primary source) | SHAF-1 v0.1 decision | Notes |
| :--- | :--- | :--- | :--- |
| 1 | A service account's username and password were saved to an employee's personal Google account on an Okta-managed laptop. The likely exposure is a compromise of that personal account or device | **Out of scope** | Credential hygiene |
| 2 | Using the service account (permissions to view/update support cases), the actor accessed files, including HAR files containing session tokens, from 28 Sep to 17 Oct 2023. 134 customers were affected | **`T1` → `HOLD`** if downloading customer-uploaded files outside the service account's book trajectory is `T1` | Partially relevant. A service account that normally updates cases but starts bulk-downloading attachments is an off-book trajectory. Downloading many HAR files could be classed `T2` (bulk export of credential material) |
| 3 | Session tokens from HAR files were used against customers | **Out of scope** for Okta's gateway. For customers, SHAF-1 at their own gateways treats the hijacked session like any other compromised session | — |

## 5. Twitter, July 2020

**Primary source:** New York State Department of Financial Services, "Twitter Investigation Report", October 2020. Executive summary: https://www.dfs.ny.gov/Twitter_Report. PDF: https://www.dfs.ny.gov/system/files/documents/2026/07/Twitter-Investigation-Report.pdf (the path contains "2026", likely a re-upload; the report is dated October 2020).

| # | Step (per primary source) | SHAF-1 v0.1 decision | Notes |
| :--- | :--- | :--- | :--- |
| 1 | Attackers called employees pretending to be the IT help desk (pretext: VPN problems) and obtained credentials | **Out of scope** | Social engineering |
| 2 | The first compromised employee had no access to the internal admin tools but could browse the intranet to find who did | **`T0`/`T1`**, depending on route classification. Intranet browsing is mostly `T0` and counts only toward Burst Guard | Low signal. Honest result: SHAF-1 adds little here |
| 3 | Accounts with admin-tool access were compromised. The tools could take over any user account and were protected by no more than SMS MFA | **`T2` → `HOLD`** for account-takeover actions (e.g. changing the email address on another user's account), if classified `T2` | Each takeover would need a separate approval bound to the target account (`action_digest`). An approver would see high-profile target accounts |
| 4 | Takeover of many high-profile accounts in a short time | **`DROP`** via Burst Guard / `DENY_LIMIT` | — |

## 6. Colonial Pipeline, May 2021 (out-of-scope case)

**Source:** Testimony of CEO Joseph Blount to the U.S. Senate Homeland Security and Governmental Affairs Committee, 8 June 2021. The official transcript was not retrieved in this session. The wording below comes from contemporaneous reporting `[secondary]`, e.g. Dark Reading, https://www.darkreading.com/attacks-breaches/colonial-pipeline-ceo-ransomware-attack-started-via-pilfered-legacy-vpn-account/d/d-id/1341237, and Insurance Journal, https://www.insurancejournal.com/news/national/2021/06/09/617870.htm.

| # | Step | SHAF-1 v0.1 decision | Notes |
| :--- | :--- | :--- | :--- |
| 1 | Access via a legacy VPN profile with single-factor authentication. How the password was obtained was still unknown at the time of testimony | **Out of scope** | Network access, not an HTTP/API session |
| 2 | Ransomware deployment and operational shutdown | **Out of scope** in v0.1 | Possible future relevance through v0.2 event sources |

This case stays in the paper as an **honest negative example**: a high-impact compromise that SHAF-1 v0.1 does not address.

**Update (2026-12-13): verified from the official hearing record.** U.S. Senate HSGAC, "Threats to Critical Infrastructure: Examining the Colonial Pipeline Cyberattack", S. Hrg. 117-429, 8 June 2021, https://www.govinfo.gov/content/pkg/CHRG-117shrg46569/html/CHRG-117shrg46569.htm (Blount testimony listed at p. 5). Verbatim: "we believe the attacker exploited the legacy VPN profile that was not intended to be in use"; "in the case of this particular legacy VPN, it did only have single-factor authentication"; on how the password was obtained: "The investigation is ongoing by Mandiant to try to determine how that material was compromised." The `[secondary]` label for this case's wording is no longer needed.

---

## 7. Industry-scale statistics (DBIR)

**Update (2026-12-13):** the 2026 DBIR PDF was read. Figures, page numbers and file checksum: `docs/related_work.md` §1.9. The paper cites three statements from pp. 15–16 (credential abuse 13% of initial access vectors; 39% "at any point in the breach progression"; vulnerability exploitation 31%).
