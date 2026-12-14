# SHAF-1 — Event Model and Session Binding

Status: design notes that preceded `spec/SHAF-1-v0.1.md`; where they differ, the specification is authoritative.
Keywords MUST/SHOULD/MAY are used in the RFC 2119 sense.

## 1. Scope

- In v0.1 the only event source is an **HTTP gateway** that calls the sentry for every authenticated request (Nginx `auth_request` or Envoy `ext_authz`).
- SSH, LDAP/AD, endpoint CLI telemetry and Kubernetes audit logs are **not observed** in v0.1. They are reserved for the `EventSource` interface (§8) and planned for v0.2.
- The sentry only sees requests the gateway forwards. A service is protected by SHAF-1 only if the gateway is its **sole entry point** (see `docs/motivation_cases.md` §1.4).

## 2. Move grammar

```text
move      := component ":" component ":" component     ; zone ":" resource ":" op
component := 1*32( %x61-7A / %x30-39 / "_" / "-" )     ; ^[a-z0-9_-]{1,32}$
```

- Each component MUST match `^[a-z0-9_-]{1,32}$`. Input that does not match MUST NOT be normalised (no lower-casing, no trimming, no Unicode folding). The request is rejected with `DROP` (fail-closed).
- A move has exactly two `:` separators. Missing or extra separators → `DROP`.
- `actor_class` follows the same component grammar and is fixed for the lifetime of a session.
- Moves are assigned by `routes.json`, not by the client. The grammar check therefore mainly protects against configuration errors and against future event sources that carry moves directly.

## 3. Event record

For every request, the gateway adapter produces one event and hands it to the engine:

| Field | Type | Source | Notes |
| :--- | :--- | :--- | :--- |
| `t` | integer, ns | gateway monotonic clock | Test vectors use logical integer timestamps |
| `sid` | 32 bytes | §6 | Raw session identifiers are never stored |
| `actor_class` | component | trusted identity attribute (§5) | |
| `on_behalf_of` | 32 bytes or absent | delegation (§7) | `sid` of the represented user |
| `method` | string | request line | Upper-case as received. Not normalised |
| `path_template` | string | matched route | Not the raw path |
| `move` | move | matched route | |
| `tier` | `T0`\|`T1`\|`T2` | matched route | |
| `route_id` | string | matched route | For logs and explainability |
| `action_params` | JSON object | §4.4 | Only the fields listed in the route |
| `coalesced` | boolean | §4.6 | |

Logged fields are limited to the table above plus digests. Raw cookies, tokens and bodies are never logged.

## 4. HTTP request → move mapping (`routes.json`)

### 4.1 File format

```json
{
  "version": 1,
  "unmatched_route_policy": "HOLD",
  "coalesce_ms": 2000,
  "routes": [
    {
      "id": "r_db_export",
      "method": "POST",
      "path_template": "/api/v1/db/{db}/export",
      "move": "data:db:export",
      "tier": "T2",
      "action_params": ["path.db", "query.format", "body./where"],
      "description": "optional, free text"
    }
  ]
}
```

- `unmatched_route_policy` MUST be present. Allowed values: `HOLD` (default and RECOMMENDED) and `DROP`. `PASS` is not allowed: the loader MUST reject a file containing it.
- `routes.json` is configuration with security impact. It MUST be versioned, reviewed and signed like the opening book (`routes.json` + `routes.sig`). If the signature does not verify, the file is not loaded and every request gets `HOLD` (the policy value inside an unverified file cannot be trusted).
- A loader error (invalid JSON, unknown field, grammar violation in any `move`, invalid `tier`, duplicate `id`) MUST reject the **whole file**. The sentry then behaves as if no route matched any request.

### 4.2 Path templates and matching

- A path template is a sequence of `/`-separated segments. A segment is either a literal or a parameter `{name}`, where `name` matches `^[a-z_][a-z0-9_]{0,31}$`. A parameter matches exactly one non-empty segment.
- Matching is done segment-by-segment on the request path **without the query string**.
- **Path hygiene (fail-closed).** Before matching, the sentry MUST reject with `DROP` any request path that:
  - contains a `.` or `..` segment;
  - contains an empty segment (`//`), except for a single trailing `/`, which is removed before matching (the path `/` itself is kept);
  - contains a percent-encoded `/`, `\`, `.` or NUL (`%2F`, `%5C`, `%2E`, `%00`, case-insensitive);
  - is not valid UTF-8 after percent-decoding.

  Other percent-encoded characters are decoded **after** splitting into segments, so parameter values may contain them. Rationale: gateway and backend path normalisation can differ. Refusing ambiguous paths removes route-confusion attacks.
- `method` matching is exact. `HEAD` does not match a `GET` rule. A deployment that wants `HEAD` must list it. CORS pre-flight `OPTIONS` requests carry no credentials and SHOULD be handled by the gateway before the sentry is called.

### 4.3 Precedence

- If more than one rule matches a request, the rule with the **highest tier** applies (`T2` > `T1` > `T0`).
- If several matching rules share the highest tier, the rule with **more literal segments** wins. If that still leaves more than one rule, the configuration is ambiguous. The loader MUST detect this statically (two rules with the same method and tier whose templates can match the same path with the same literal count) and reject the whole file.
- An unmatched request gets `unmatched_route_policy`, with `move = "unmatched:route:unknown"` and `tier = "T1"` for logging and Novelty Budget accounting. An unknown route MUST NEVER be `PASS`ed silently.

### 4.4 `action_params` extraction

Each entry in `action_params` is a reference:

| Reference | Value |
| :--- | :--- |
| `path.<name>` | The decoded path parameter, as a JSON string |
| `query.<name>` | The decoded query value as a JSON string. If the key repeats, a JSON array of strings in request order |
| `body.<json-pointer>` | The JSON value at that RFC 6901 pointer in a JSON request body (e.g. `body./amount`, `body./to`) |

- `action_params_object` is a JSON object whose **keys are the reference strings themselves** (e.g. `{"path.db": "prod", "body./amount": 100}`). Using the full reference as the key prevents collisions between path, query and body fields.
- A referenced field that is absent MUST be encoded as JSON `null`. An absent field and an empty string therefore give different digests.
- **Non-JSON bodies.** If a route references any `body.*` field and the request `Content-Type` is not `application/json` (or `+json`), the object instead receives `"_body_sha3": hex(SHA3-256(raw_body))` and `"_ctype": <Content-Type as received>`, and every `body.*` reference is `null`.
- If `Content-Type` claims JSON but the body is not valid I-JSON (RFC 7493) in the form required by JCS (RFC 8785), the request MUST get `DROP`. Rationale: a body the sentry cannot parse is a body whose meaning it cannot bind.
- The digest over this object is defined in spec §9.

### 4.5 Tier assignment guidance (informative)

| Tier | Examples |
| :--- | :--- |
| `T0` | Reading one's own resources, health checks, static UI data |
| `T1` | Production reads, ordinary deploys, IAM reads, new egress destinations, **acting on another user's device, session or repository** (including through an AI tool) |
| `T2` | Funds or crypto transfers, signing requests, withdrawals outside the normal process, root IAM changes, bulk exports, **deploys to critical infrastructure** (signing service, wallet, IAM root), account-takeover-capable admin actions (e.g. changing another user's email) |

### 4.6 Coalescing

- A `T0` event is **coalesced** if the same `(sid, move)` was last counted less than `coalesce_ms` ago (default 2000 ms). A coalesced event:
  - still goes through the decision procedure and is answered normally;
  - refreshes `last_seen` of that move in `R`;
  - is **not** counted by Burst Guard.
- `T1` and `T2` events are never coalesced. Each one is a separate decision and, if held, a separate challenge.
- Burst Guard therefore measures distinct, non-coalesced moves, not raw request count. An SPA page load with dozens of identical `T0` calls counts once.

## 5. Actor class binding

- `actor_class` MUST come from a trusted identity attribute established by the authentication layer, for example a group or role claim in an IdP-issued token, mapped by gateway configuration. It MUST NOT come from a request header or body that the client controls.
- If no `actor_class` can be determined, or it fails the grammar, the request gets `DROP`.
- `actor_class` selects the policy profile and book entries. It grants **no bypass**: the `T2` rule is identical for every class ("rank-blind").
- Non-human actors have their own classes: AI assistants and agents (e.g. `svc_ai_assist`, `agent_code`), and,, workloads such as deployed containers and jobs that call critical services (e.g. `svc_workload`). The Binance 2026 case shows that the final signing requests came from a deployed container, not from a human session.

## 6. Session binding (`sid`)

- An earlier draft defined `sid = SHA3-256("SHAF-1:SID:v1\x00" || session_identifier)`.
- To avoid collisions between identity providers and to keep the encoding consistent with the other structures (`lp()` everywhere), the specification defines:

  ```text
  sid = SHA3-256( b"SHAF-1:SID:v1\x00" || lp(issuer) || lp(session_id) )
  ```

  where `issuer` is the IdP issuer identifier and `session_id` is the IdP session identifier (e.g. an OIDC `sid` claim), or, if none exists, the gateway's own session handle. This replaces the earlier formula.
- The session identifier SHOULD be the IdP-level session, not the raw cookie value. Cookies may rotate within one logical session, and rotation must not reset `R`, `C`, `denied_count` or the Novelty Budget.
- The raw cookie, token or session identifier is never stored or logged. Only `sid` is kept.
- In v0.1, a `sid` covers only the HTTP session. Correlation across channels (SSH ↔ HTTP ↔ LDAP) is v0.2 work.

## 7. Delegation (`on_behalf_of`) for AI tools and agents

- When an AI tool or agent acts for a user, the gateway MUST obtain the delegation from the tool's authentication, not from the request body. The reference mechanism is an RFC 8693 token-exchange token: `sub` identifies the represented user, and the `act` claim identifies the acting tool.
- From such a token the gateway derives:
  - the **actor**: the tool's `actor_class` and the tool's own `sid` (from the tool's session or token);
  - `on_behalf_of`: the represented user's `sid`, computed as in §6 from the user's IdP session identifier carried in the token. If no user session identifier is available, the request gets `HOLD`.
- **Dual check:** the move is evaluated against both the tool's state/book and the user's state/book. The most restrictive decision wins (`DROP` > `HOLD` > `PASS`).
- On `PASS`, the move is applied to **both** states. The trajectory "user X, through the AI tool, reached Y's machine" is therefore visible in X's own history.
- Nested delegation (an `act` claim inside an `act` claim) is limited to depth 1 in v0.1. Deeper chains get `HOLD`.

## 8. `EventSource` interface (abstract, for v0.2)

```text
interface EventSource:
    name() -> component                   ; e.g. "http", later "ssh", "ldap", "k8s_audit"
    next_event() -> Event | EndOfStream   ; produces the record in §3
    respond(event, decision) -> None      ; enforcement hook; may be a no-op for log-only sources
```

- v0.1 provides only the HTTP gateway source.
- A source that cannot enforce (e.g. an audit-log reader) can only contribute to state and alarms, not hold or drop actions. The spec must state this explicitly for every future source.

## 9. Relation to the specification

- Decision procedure, state update and tiers: spec §6, §8.
- Canonical encodings (`STATE`, `BOOKKEY`, `ACTION`, `TOKEN`, `SID`): spec §9.
- Degraded mode when the sentry is unreachable: spec §3.4. This is proxy configuration, outside the engine.
- Example configuration: `adapters/routes.example.json`.
