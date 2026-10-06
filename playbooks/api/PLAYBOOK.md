# api - Security Playbook

Operational baseline, `29` owned checks. Built at 2026-10-02T08:41:06+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. API-01 - API discovery and route mapping  [API]

**Trigger conditions:**
- A JSON/REST host or spec exists

**Objectives:**
- Map every operation (method + path + params) and its auth requirement

**Tests:**
- Pull the OpenAPI/Swagger spec if present; otherwise crawl JS + fuzz paths
- Tag each route as authenticated/guest and note the identity model

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Impact indicators:**
- A route catalogue to activate every other API check against


### 2. API-02 - API authentication  [Authentication]

**Trigger conditions:**
- API operates with sessions, tokens, or API keys

**Objectives:**
- Confirm every sensitive operation actually enforces authentication

**Tests:**
- Replay protected operations with no/invalid/expired credentials
- Check credential handling between UI and API (cookie vs header vs body)

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Broken Access Control`

### 3. API-03 - API authorization  [Authorization]

**Trigger conditions:**
- API operations return or mutate per-user resources

**Objectives:**
- Verify function-level and object-level authorization on every mutation

**Tests:**
- Cross-account mutations and admin-only function access with two test identities
- Compare capability-before/after for each claim

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Broken Access Control`

### 4. API-04 - BOLA/IDOR on object reads  [Authorization]

**Trigger conditions:**
- Routes reference objects by id/uuid/uuid-in-path or body

**Objectives:**
- Read another tenant/user's objects by swapping the identifier

**Tests:**
- Replay the same read with a second test account's object id
- Document read capability (fields exposed) with before/after

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `IDOR/BOLA`

### 5. API-05 - BFLA on function writes  [Authorization]

**Trigger conditions:**
- Admin/privileged functions are documented or guessable

**Objectives:**
- Attack horizontal/vertical function-level access: create/update/delete beyond role

**Tests:**
- Call admin endpoints with a low-privilege token
- Try role-switch or impersonation headers

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `BFLA`

### 6. API-06 - BOPA (property-level) access control  [Authorization]

**Trigger conditions:**
- Patch/put operations accept partial objects

**Objectives:**
- Modify sensitive fields the role should not touch

**Tests:**
- Include privileged properties (role, isAdmin, verified, ownerId) in a PATCH on a test profile

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Privilege Escalation`

### 7. API-07 - Mass assignment  [API]

**Trigger conditions:**
- Server binds request fields directly to models (Node/Express, Rails, Laravel...)

**Objectives:**
- Persist fields the API surface never exposes via parameter injection

**Tests:**
- Add likely model fields (is_admin, role, status, owner) to create/update payloads
- Verify the field actually changed on a test account

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Mass Assignment`

### 8. API-08 - Excessive data exposure  [API]

**Trigger conditions:**
- Responses return more than the UI consumes

**Objectives:**
- Find endpoints leaking internal fields (hashes, tokens, PII, roles) to low-privilege identities

**Tests:**
- Compare full response vs UI-required fields; diff roles
- Check list endpoints for cross-user data in embedded objects

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Sensitive Data Exposure / Misconfiguration`

### 9. API-09 - Sensitive data exposure  [Sensitive Data Exposure]

**Trigger conditions:**
- API handles PII, payment, or credentials

**Objectives:**
- Confirm sensitive material is not echoed, cached, or logged to the client

**Tests:**
- Inspect responses for over-serialized secrets; check cache headers on sensitive routes

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Hardcoded/Leaked Secret`

### 10. API-10 - Rate limiting / brute force  [API]

**Trigger conditions:**
- Login, OTP, reset, token, or invite endpoints are reachable

**Objectives:**
- Determine whether critical endpoints can be brute-forced without a lockout

**Tests:**
- Burst N requests from distinct IP/header angles; observe 429/lockout/CAPTCHA/silent throttle
- Distinguish hard lockout from soft IP throttle from CAPTCHA from no control

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Missing/Bypassed Rate Limiting`

### 11. API-11 - Resource consumption / DoS  [API]

**Trigger conditions:**
- Endpoints accept large bodies, deep filters, or expensive expansions

**Objectives:**
- Find unbounded resource usage that a single actor can exhaust

**Tests:**
- Verify with small controlled increases (time/response size) on a test tenant
- Avoid real load; report only demonstrated exhaustion risk

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Missing/Bypassed Rate Limiting`

### 12. API-12 - SSRF via API parameters  [Server Security Attacks]

**Trigger conditions:**
- A URL, webhook, import, or fetch parameter exists in the API

**Objectives:**
- Reach internal/cloud-metadata services through API-supplied URLs

**Tests:**
- Point the parameter at an authorized callback and a loopback/internal URL
- Confirm OOB for blind cases

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `SSRF`

### 13. API-13 - Injection into API inputs  [Server-Side Injection]

**Trigger conditions:**
- API accepts string/JSON inputs reaching queries or executors

**Objectives:**
- Find SQLi/NoSQLi/Cmdi/SSTI/XXE where applicable to the backend

**Tests:**
- Promote from the web playbook checks against the API-hosted parameter
- Keep scope: only confirmed backend classes

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `SQL Injection`

### 14. API-14 - API CORS  [Security Misconfiguration]

**Trigger conditions:**
- API emits Access-Control-Allow-Origin

**Objectives:**
- Validate credential-bearing cross-origin read exposure

**Tests:**
- Reflect attacker/null origins; confirm credentialed read in a browser

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `CORS Misconfiguration`

### 15. API-15 - HTTP method confusion  [API]

**Trigger conditions:**
- API framework routes by method

**Objectives:**
- Find actions reachable via unintended verbs or bypassed middleware (GET/HEAD/OPTIONS)

**Tests:**
- Replay mutations as GET; try X-HTTP-Method-Override / X-Method-Override
- Check OPTIONS-mapped authz gaps

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Broken Access Control`

### 16. API-16 - Parameter manipulation  [API]

**Trigger conditions:**
- Identifiers, quantities, currencies, or flags are client-supplied

**Objectives:**
- Manipulate business/identity parameters the server should derive

**Tests:**
- Change id/ownerId/orgId/currency/qty/amount between requests and observe server-side effect

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Business Logic Flaw`

### 17. API-17 - API versioning / v1-v2 drift  [API]

**Trigger conditions:**
- Multiple API versions are reachable

**Objectives:**
- Find deprecated versions missing newer authz controls

**Tests:**
- Compare v1 and v2 authorization on the same endpoint; probe removed-but-routed versions

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Broken Access Control`

### 18. API-18 - Deprecated endpoints  [API]

**Trigger conditions:**
- Old routes still answer

**Objectives:**
- Enumerate and test endpoints the product considers retired

**Tests:**
- Wayback + JS + fuzz old prefixes; test authz like any live route

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Broken Access Control`

### 19. API-19 - Shadow/system endpoints  [API]

**Trigger conditions:**
- Internal or undocumented paths are discoverable

**Objectives:**
- Find undocumented/system endpoints that answer requests

**Tests:**
- Fuzz internal segments (/internal, /system, /worker, /queue, /migrate) with low-priv identity

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Broken Access Control`

### 20. API-20 - Debug/verbose endpoints  [API]

**Trigger conditions:**
- API attaches debug metadata (traces, stack, config)

**Objectives:**
- Expose debug endpoints leaking internals, then test them for authz

**Tests:**
- Probe /debug, /health, /metrics, /status, /info; test any findings for gated vs open

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Sensitive Data Exposure / Misconfiguration`

### 21. API-21 - GraphQL authorization  [API]

**Trigger conditions:**
- A /graphql or /api/graphql endpoint exists
- Introspection or schema is recoverable

**Objectives:**
- Find schema-level and resolver-level authz gaps

**Tests:**
- Enumerate schema; test each resolver's authz with two identities
- Probe aliasing for batching, node()/GID IDOR, and mutation IDOR

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `GraphQL Flaw`

### 22. API-22 - WebSocket API authorization  [API]

**Trigger conditions:**
- API exposes ws:// or socket.io/SignalR endpoints

**Objectives:**
- Verify message-level authz and namespace isolation

**Tests:**
- Connect with a low-priv token and request other users' rooms/events
- Probe CSWSH (Origin validation) jointly with client-side

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Broken Access Control`

### 23. API-23 - JWT handling  [Authentication]

**Trigger conditions:**
- API authenticates with JWT bearer tokens

**Objectives:**
- Find token-forgery or validation gaps (alg none, key confusion, weak secret, kid abuse)

**Tests:**
- Decode the token; check exp/aud/iss validation, alg:none acceptance, RS256->HS256 confusion on a test token
- Crack weak secrets only if rotation risk is acceptable within scope

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `JWT Attacks`

### 24. API-24 - OAuth/OIDC token handling  [Authentication]

**Trigger conditions:**
- API trusts OAuth/OIDC tokens

**Objectives:**
- Confirm audience/issuer/scope enforcement on API-held tokens

**Tests:**
- Replay a token from another client/audience; check scope-to-capability mapping

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `OAuth/OIDC Flaw`

### 25. API-25 - API key handling  [Authentication]

**Trigger conditions:**
- API issues or reads API keys

**Objectives:**
- Test key rotation, scope, exposure, and reusability

**Tests:**
- Verify a compromised key's scope vs the documented scope; check keys in URLs or logs

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Hardcoded/Leaked Secret`

### 26. API-26 - Server-to-server (S2S) auth  [Authentication]

**Trigger conditions:**
- Internal services call the API

**Objectives:**
- Confirm S2S callers are positively identified and not looped through public auth

**Tests:**
- Try the same S2S endpoint with a normal user token and no header

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Broken Access Control`

### 27. API-27 - Tenant/data isolation  [Authorization]

**Trigger conditions:**
- Multi-tenant API (orgs/workspaces/teams)

**Objectives:**
- Prove cross-tenant reads/writes via id, header, or host confusion

**Tests:**
- Cross-tenant object access and tenant-scoped list filtering with two test tenants

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `Cross-Tenant Access`

### 28. API-28 - Input validation depth  [API]

**Trigger conditions:**
- API accepts rich schema input (files, JSON, XML, CSV)

**Objectives:**
- Find parser-level flaws (XXE, zip-slip, CSV injection, prototype pollution) in API ingestion

**Tests:**
- Fuzz content-type/parser boundaries with safe payloads on test data

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Vulnerability key:** `XXE`
**KB items:** `KB-0002`

### 29. API-29 - Progressive API testing with object discipline  [Controlled Execution]

**Trigger conditions:**
- Any API mutation or enumeration

**Objectives:**
- Test a small representative set; expand only on evidence
- No blind ID iteration; use legitimately observed objects

**Tests:**
- Start with no more than ~3 representative objects/endpoints per class; expand only when a weakness signal appears
- Rate-limit probes stay bounded and require explicit go-ahead

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Baseline and modified responses differ ONLY by the intended change
- Requesting identity and its role/permission are verified
- Resource ownership is verified for the affected resource
- Reproduction is minimized
- False positives are ruled out using the always-rejected KB

**Impact indicators:**
- Matrix-driven minimal requests demonstrate the boundary

