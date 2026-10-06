# web - Security Playbook

Operational baseline, `26` owned checks. Built at 2026-10-02T08:41:06+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. WEB-01 - Reflected XSS  [Client-side Attacks]

**Trigger conditions:**
- Any parameter, header, path, or fragment is reflected in the response

**Objectives:**
- Find reflected, unencoded attacker input rendered into HTML/JS context

**Tests:**
- Probe each reflection point with context-breaking payloads (attr, JS string, comment)
- Verify in-browser execution, not just reflection

**Variations:**
- CSP/XSS filters present -> test polyglots and mutation XSS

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

**Vulnerability key:** `XSS`

### 2. WEB-02 - DOM XSS  [Client-side Attacks]

**Trigger conditions:**
- Client-side JS reads location/params/storage into DOM sinks

**Objectives:**
- Find script-controlled sinks (innerHTML, eval, location, document.write) reachable from attacker data

**Tests:**
- Trace each sink via DOM Invader/source-following
- Prove execution in a browser at the tested origin

**Variations:**
- postMessage data entering a sink (coordinate with client-side)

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

**Vulnerability key:** `XSS`

### 3. WEB-03 - Stored XSS  [Client-side Attacks]

**Trigger conditions:**
- User-generated content is rendered back (comments, profiles, uploads, messages)

**Objectives:**
- Persist attacker payload that executes for a victim/viewer

**Tests:**
- Store the payload in each content channel and render as the consumer role
- Prove execution context (admin viewer => session theft)

**Variations:**
- Markdown/HTML allows -> filter bypass
- SVG/HTML upload -> stored script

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

**Vulnerability key:** `XSS`

### 4. WEB-04 - CSRF on state-changing actions  [Client-side Attacks]

**Trigger conditions:**
- State-changing endpoints rely on cookies without CSRF tokens or strict origin checks

**Objectives:**
- Drive a victim's browser into performing a cross-site state change

**Tests:**
- Replay the action without token/origin; capture proxy (cookies auto-sent)
- Verify origin-omission / method-based token bypasses

**Variations:**
- SameSite=Lax sibling-subdomain bypass
- JSON CSRF via text/plain
- GET-CSRF on mutations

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

**Vulnerability key:** `CSRF`

### 5. WEB-05 - SQL injection  [Server-Side Injection]

**Trigger conditions:**
- Backend is relational (Postgres/MySQL/MSSQL/Oracle)

**Objectives:**
- Find injectable SQL in params, headers, and raw queries

**Tests:**
- Probe quote/comment/bool math in each data-bearing parameter
- Confirm via union/time/error signals before any sqlmap run

**Variations:**
- Second-order (stored input reaches a query later)
- GraphQL resolver SQLi (coordinate with api)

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

### 6. WEB-06 - NoSQL injection  [Server-Side Injection]

**Trigger conditions:**
- MongoDB/Mongoose, CouchDB, or Redis backend suspected

**Objectives:**
- Find operator injection ($where, $regex, $gt, $ne) in JSON API fields

**Tests:**
- Send `{"key":{"$ne":""}}` and `$where` payloads; observe auth bypass or timing
- Confirm on a controlled test account only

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

**Vulnerability key:** `NoSQL Injection`

### 7. WEB-07 - Command injection / RCE  [Server-Side Injection]

**Trigger conditions:**
- Backend shells out (ping, ffmpeg, zip, img magick, DNS lookups)

**Objectives:**
- Inject OS commands into parameters that reach a shell

**Tests:**
- Probe command separators and blind time/OOB markers in candidate params
- Confirm with out-of-band callback before describing impact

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

**Vulnerability key:** `Command Injection/RCE`

### 8. WEB-08 - SSTI  [Server-Side Injection]

**Trigger conditions:**
- Templates render user input (email/PDF/preview builders, error pages, markdown)

**Objectives:**
- Distinguish template evaluation from literal output and escalate to RCE

**Tests:**
- Send `{{7*7}}`, `${{7*7}}`, `${7*7}` math probes; watch for a synthesized number
- Fingerprint engine then use the engine's class-walker/exec utilities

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

**Vulnerability key:** `SSTI`

### 9. WEB-09 - SSRF  [Server Security Attacks]

**Trigger conditions:**
- Any URL/fetch/proxy/preview/import parameter hits the server-side network

**Objectives:**
- Force the server to request attacker-controlled or internal targets

**Tests:**
- Point the parameter at a Collaborator URL and a same-host internal URL; compare responses
- Probe cloud metadata (169.254.169.254) only within authorized scope
- Try scheme switches (file://, gopher://) and redirect-following

**Variations:**
- Blind SSRF via OOB only
- Open redirect chained as SSRF vector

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

### 10. WEB-10 - XXE  [Server-Side Injection]

**Trigger conditions:**
- XML is parsed (SOAP, SAML assertions, SVG/DOCX upload, config import)

**Objectives:**
- Read local files / reach internal services via external entities

**Tests:**
- Send a DOCTYPE with an external entity to a Collaborator DTD; confirm OOB read
- Check parameter-entity / blind-OOB patterns with an authorized OOB host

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

### 11. WEB-11 - Path traversal / file read  [Server Security Attacks]

**Trigger conditions:**
- File-serving parameters (download, view, language, template id)

**Objectives:**
- Read files outside the intended web root

**Tests:**
- Probe `../` sequences and encoded variants against a known file
- Check for write/delete primitives (rare, high value)

**Variations:**
- Wrapper abuse: php://filter chains, phar://
- Log/environ poisoning to RCE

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

**Vulnerability key:** `Path Traversal/LFI/RFI`

### 12. WEB-12 - Local/remote file inclusion  [Server Security Attacks]

**Trigger conditions:**
- A parameter selects a file or include path server-side

**Objectives:**
- Achieve source disclosure or RCE via include

**Tests:**
- php://filter chain to read source without uploads
- data:// / expect:// wrappers, RFI if allow_url_include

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

**Vulnerability key:** `Path Traversal/LFI/RFI`

### 13. WEB-13 - Unrestricted file upload  [Server Security Attacks]

**Trigger conditions:**
- Any upload endpoint (avatar, attachment, import, profile)

**Objectives:**
- Get an attacker-controlled file executed or stored-script content delivered

**Tests:**
- Upload a benign test file; inspect storage path + render behavior
- Try double-extension, magic-byte, case, .htaccess, SVG/HTML script, DOCX XXE

**Variations:**
- Zip-slip in archive imports
- Polyglot files for MIME confusion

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

**Vulnerability key:** `Unrestricted File Upload`

### 14. WEB-14 - Open redirect  [Client-side Attacks]

**Trigger conditions:**
- A `url`/`next`/`return`/`redirect` parameter returns a Location header

**Objectives:**
- Redirect the user to an attacker-controlled URL with same-user credentials context

**Tests:**
- fuzz the redirect param with absolute/`//`/encoded/whitelist-bypass inputs
- Note session cookie + redirect existence for OAuth theft chains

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

**Vulnerability key:** `Open Redirect`

### 15. WEB-15 - CORS misconfiguration  [Security Misconfiguration]

**Trigger conditions:**
- API responds with Access-Control-Allow-Origin

**Objectives:**
- Find credential-allowed reflection of attacker origins that enables cross-origin reads

**Tests:**
- Send Origin: https://evil.test and Origin: null; check ACAO + ACAC true
- Confirm a real cross-origin read in a browser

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

### 16. WEB-16 - Host header injection  [Server Security Attacks]

**Trigger conditions:**
- Absolute-URL construction, password-reset emails, or vhost routing depend on Host

**Objectives:**
- Poison links/emails/cache keys or redirect internal routing via the Host header

**Tests:**
- Send modified Host/X-Forwarded-Host; observe generated links
- Test password-reset poisoning on a test account and confirm token delivery to a controlled inbox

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

**Vulnerability key:** `Host Header Injection`

### 17. WEB-17 - HTTP request smuggling  [Server Security Attacks]

**Trigger conditions:**
- A CDN/LB/Balancer fronts a separate origin

**Objectives:**
- Detect CL.TE / TE.CL / H2 misframing to poison cache or capture next requests

**Tests:**
- Timing probe (smuggled 30s-delay GET) via the front-end
- If confirmed, chain to cache poisoning with a test payload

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

**Vulnerability key:** `HTTP Request Smuggling`

### 18. WEB-18 - Web cache poisoning / deception  [Server Security Attacks]

**Trigger conditions:**
- CDN cache-key ignores a header the origin uses (X-Forwarded-Host, cookies)

**Objectives:**
- Inject attacker-controlled content into cached pages served to other users

**Tests:**
- Identify unkeyed inputs; poison with a benign marker first
- Test Web Cache Deception path patterns against an authenticated test user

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

**Vulnerability key:** `Web Cache Poisoning/Deception`

### 19. WEB-19 - Race conditions / TOCTOU  [Business Logic]

**Trigger conditions:**
- A state transition depends on read-then-write (verify, redeem, transfer, signup)

**Objectives:**
- Win a TOCTOU window for duplicate or out-of-order state effects

**Tests:**
- HTTP/2 single-packet burst (or turbo-intruder) on the transition with two test accounts
- Compare outcome against sequential behavior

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

**Vulnerability key:** `Race Condition/TOCTOU`

### 20. WEB-20 - Prototype pollution  [Client-side Attacks]

**Trigger conditions:**
- JSON merge/assign of user input (lodash merge, Object.assign)

**Objectives:**
- Pollute Object.prototype to reach an RCE/XSS sink

**Tests:**
- Send `__proto__` payload in JSON bodies; observe sink behavior
- If a hit, chain to the client or Node sink in a controlled test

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

**Vulnerability key:** `Prototype Pollution`

### 21. WEB-21 - Insecure deserialization  [Server-Side Injection]

**Trigger conditions:**
- PHP/Java/Python/.NET/Ruby serialize cookies or inputs

**Objectives:**
- Achieve code execution or property tampering via crafted serialized objects

**Tests:**
- Evidence-based: find the deserialization point first, then craft gadgets
- Confirm RCE with a benign marker command within authorized boundaries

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

**Vulnerability key:** `Insecure Deserialization/Log4Shell`

### 22. WEB-22 - Security misconfiguration  [Security Misconfiguration]

**Trigger conditions:**
- Framework/debug/stack/verbose modes are reachable

**Objectives:**
- Find debug endpoints, verbose errors, default creds, and insecure headers with real impact

**Tests:**
- Probe actuator/heapdump/jolokia, trace.axd/elmah, debug routes per framework
- Judge each by demonstrated data exposure or auth bypass; never submit best-practice noise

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

### 23. WEB-23 - Sensitive data exposure  [Sensitive Data Exposure]

**Trigger conditions:**
- Responses or static files expose controls internal data

**Objectives:**
- Find PII, tokens, internal topology, or credentials exposed over authorized access

**Tests:**
- Diff responses for data beyond the requesting role's needs
- Grep JS/libs for surfaced secrets (validate against the exposed-data rules)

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

### 24. WEB-24 - Business logic in web flows  [Business Logic]

**Trigger conditions:**
- Web-driven stateful flows (cart, orders, approvals, entitlements) exist

**Objectives:**
- Find workflow manipulation, duplicate action, and trust-boundary holes in web flows

**Tests:**
- Repeat/reorder/replay actions and compare server state; verify step-skip shortcuts
- Hand off deeper state-machine analysis to business-logic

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

### 25. WEB-25 - Internal API / trust boundary  [Security Misconfiguration]

**Trigger conditions:**
- Same-origin internal API endpoints exist behind the web app

**Objectives:**
- Enumerate and test internal-facing endpoints for missing authz

**Tests:**
- Crawl JS/discovered routes for /internal, /admin-api, /v2 paths
- Probe each with the lowest-privilege test identity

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
- Internal endpoint answers without the internal trust marker


### 26. WEB-26 - Targeted injection testing, minimal payloads  [Controlled Execution]

**Trigger conditions:**
- Any injection test

**Objectives:**
- One parameter and one targeted payload set at a time; max ~5 per batch
- Reuse baseline responses; no large automated payload sweeps

**Tests:**
- Baseline first, then no more than ~5 payloads per batch_send; stop and analyze before expanding
- Record request count per endpoint in the result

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
- Payload volume justified per endpoint

