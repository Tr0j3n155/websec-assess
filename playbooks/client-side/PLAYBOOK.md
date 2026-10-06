# client-side - Security Playbook

Operational baseline, `32` owned checks. Built at 2026-10-02T08:41:07+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. CS-01 - Reflected XSS delivery  [Client-side Attacks]

**Trigger conditions:**
- Server reflects input into HTML/JS

**Objectives:**
- Confirm browser execution and delivery context

**Tests:**
- Replay web playbook XSS leads in a real browser; capture console-labeled proof

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Caido request IDs for every probe
- Redacted auth material (names only, never values) among affected identities

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `XSS`

### 2. CS-02 - Stored XSS playback  [Client-side Attacks]

**Trigger conditions:**
- User content is re-rendered

**Objectives:**
- Validate stored payload executes for a victim viewer

**Tests:**
- Load the stored payload as the victim role; prove execution context

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `XSS`

### 3. CS-03 - DOM XSS  [Client-side Attacks]

**Trigger conditions:**
- JS handles attacker-controllable data into sinks

**Objectives:**
- Prove a data-to-sink path executes scripts at the tested origin

**Tests:**
- Follow each source (location, params, storage, postMessage) into sinks with DOM Invader

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `XSS`

### 4. CS-04 - postMessage handlers  [Client-side Attacks]

**Trigger conditions:**
- window.addEventListener('message', ...) exists

**Objectives:**
- Find missing origin checks allowing cross-origin data injection

**Tests:**
- Inspect each handler for event.origin validation; craft a cross-origin message if missing

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `PostMessage Flaw`

### 5. CS-05 - Origin validation gaps  [Client-side Attacks]

**Trigger conditions:**
- Origin checks exist (message, CORS, redirect)

**Objectives:**
- Subdomain-regex/Self/wildcard bypasses in origin checks

**Tests:**
- Test regex anchors, prefix matching, and null-origin acceptance

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `PostMessage Flaw`

### 6. CS-06 - Web/Local/Session storage handling  [Client-side Attacks]

**Trigger conditions:**
- Auth tokens or PII live in storage

**Objectives:**
- Determine access + XSS-exposure of stored tokens

**Tests:**
- Scope each stored secret to its write/read origin; note XSS-exfiltration reach

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Sensitive Data Exposure / Misconfiguration`

### 7. CS-07 - LocalStorage token exposure  [Client-side Attacks]

**Trigger conditions:**
- Tokens stored in localStorage/sessionStorage

**Objectives:**
- Assess attacker-accessible persistence

**Tests:**
- Confirm the token lands in storage and survives reload; note Cookie-vs-storage security delta

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Sensitive Data Exposure / Misconfiguration`

### 8. CS-08 - IndexedDB exposure  [Client-side Attacks]

**Trigger conditions:**
- Client-side databases hold app data

**Objectives:**
- See if XSS or cache-lacquer can read app data

**Tests:**
- Enumerate IndexedDB stores and their reach from script

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Sensitive Data Exposure / Misconfiguration`

### 9. CS-09 - Client-side secrets  [Client-side Attacks]

**Trigger conditions:**
- JS bundles or storage contain keys

**Objectives:**
- Find in-client secrets with real server impact

**Tests:**
- Grep bundles for key patterns; validate the key against the real API (prioritized, test data only)

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Hardcoded/Leaked Secret`

### 10. CS-10 - JWT handling in client  [Client-side Attacks]

**Trigger conditions:**
- JWTs are handled by client code

**Objectives:**
- Token exposure, storage, and timing gaps client-side

**Tests:**
- Trace token lifecycle (acquisition, storage, refresh, revocation hooks)

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `JWT Attacks`

### 11. CS-11 - API key exposure in client  [Client-side Attacks]

**Trigger conditions:**
- Client calls third-party APIs with embedded keys

**Objectives:**
- Keys in bundles/payloads usable beyond intended client scope

**Tests:**
- Extract and test scoped usage of embedded keys

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Hardcoded/Leaked Secret`

### 12. CS-12 - Source map exposure  [Client-side Attacks]

**Trigger conditions:**
- .js.map files exist

**Objectives:**
- Reconstruct source to find hidden logic/endpoints

**Tests:**
- Fetch+parse source maps; extract routes and business logic

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Sensitive Data Exposure / Misconfiguration`

### 13. CS-13 - Client-side authorization  [Client-side Attacks]

**Trigger conditions:**
- UI restricts actions by client state

**Objectives:**
- Find UI-only enforcement (menu hiding, disabled buttons)

**Tests:**
- Execute hidden-but-live actions from the JS app directly

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Broken Access Control`

### 14. CS-14 - Open redirect  [Client-side Attacks]

**Trigger conditions:**
- JS performs window.location from user input

**Objectives:**
- Client-side redirect with OAuth/SSO chain value

**Tests:**
- Fuzz redirected-value sources; confirm OAuth callback exposure

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Open Redirect`

### 15. CS-15 - OAuth callback handling  [Client-side Attacks]

**Trigger conditions:**
- An OAuth callback page exists

**Objectives:**
- Callback/state handling defects (token in URL, missing state, open redirect)

**Tests:**
- Inspect callback for code/state handling and open-redirect from code

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `OAuth/OIDC Flaw`

### 16. CS-16 - Token handling in URLs  [Client-side Attacks]

**Trigger conditions:**
- Tokens or codes appear in client URLs

**Objectives:**
- Leakage via Referer, history, logs

**Tests:**
- Record Referer sent to third-party resources when a tokenized URL loads

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Sensitive Data Exposure / Misconfiguration`

### 17. CS-17 - Prototype pollution (browser)  [Client-side Attacks]

**Trigger conditions:**
- Apps merge untrusted JSON (lodash.merge, Object.assign)

**Objectives:**
- Pollute objects to bypass filters or gain XSS

**Tests:**
- Inject __proto__ keys via URL/hash/JSON; observe sink behavior

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Prototype Pollution`

### 18. CS-18 - DOM clobbering  [Client-side Attacks]

**Trigger conditions:**
- HTML injection or unsanitized attributes precede JS globals

**Objectives:**
- Clobber globals/forms used by scripts

**Tests:**
- Inject id/name attributes that shadow expected JS references

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `DOM Clobbering`

### 19. CS-19 - Clickjacking / UI redress  [Client-side Attacks]

**Trigger conditions:**
- Sensitive actions lack frame protections (X-Frame-Options/CSP frame-ancestors)

**Objectives:**
- Assess frameability for a clickjacking chain

**Tests:**
- Check frame headers + a frame attempt; align with always-rejected guidance when no chain

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Clickjacking/UI Redress`

### 20. CS-20 - Third-party library risk  [Client-side Attacks]

**Trigger conditions:**
- Known JS libraries/dependencies load from CDN or are bundled

**Objectives:**
- Versions with client-side CVEs reachable in this app

**Tests:**
- Compare detected library versions against known CVEs with a reachable sink

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Vulnerability key:** `Sensitive Data Exposure / Misconfiguration`

### 21. CS-21 - Passive client-side analysis first  [Controlled Execution]

**Trigger conditions:**
- Any client-side test

**Objectives:**
- Static bundle/DOM analysis before driving the browser
- Browser runs stay few and read-only where possible

**Tests:**
- Extract sinks/listeners/storage usage statically; confirm with at most ~3 targeted browser runs
- No automated crawling storms from the browser

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- Client claims proven with minimal browser traffic


### 22. XS-01 - XSS capability installed and callable  [XSS Specialist]

**Trigger conditions:**
- XSS task delegated

**Objectives:**
- Specialist registration reports installed with pinned commit and working browser

**Tests:**
- Run xss-capability; verify installed=true, commit_pinned=true, playwright browser launches; record blocked with reason if unavailable

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- No specialist runs against an unverified installation


### 23. XS-02 - XSS capability registered and versioned  [XSS Specialist]

**Trigger conditions:**
- XSS task delegated

**Objectives:**
- Every run records repo, pinned/runtime commit, wrapper version, browser version

**Tests:**
- Confirm run_meta.json in evidence carries versions; flag commit drift to the Manager

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- Reproducible runs; no unpinned moving HEAD


### 24. XS-03 - XSS agent applies the decision gate  [XSS Specialist]

**Trigger conditions:**
- Before any xss-run invocation

**Objectives:**
- Q1-Q10 decision gate all YES; invocation justified in the result notes

**Tests:**
- Record gate answers per invocation; refuse to run when any answer is NO

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- Zero unjustified specialist invocations


### 25. XS-04 - Target inventory consumed before probing  [XSS Specialist]

**Trigger conditions:**
- XSS task with target-intel output available

**Objectives:**
- xss-seed builds items from target-intel + attack-surface; no tool crawling

**Tests:**
- Verify items carry target-intel/attack-surface provenance; never invoke the repo crawler or run_assessment

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- Inventory-driven candidates, not crawl-driven


### 26. XS-05 - Controlled execution enforced on specialist runs  [XSS Specialist]

**Trigger conditions:**
- Every xss-run invocation

**Objectives:**
- Explicit scope, per-call request budget, timeout, rate limit; single candidate per call

**Tests:**
- Pass --allowed-host/--max-requests/--timeout-ms explicitly; keep max_requests within task budget; record request counts

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- Bounded requests per candidate; no mass scanning via the tool


### 27. XS-06 - Exhaustive accounting enforced over XSS items  [XSS Specialist]

**Trigger conditions:**
- Every XSS task review

**Objectives:**
- Every xss-input item reaches terminal disposition; a finding never ends the task

**Tests:**
- Check task-items counters remaining==0; continue, replan, or hand off the remainder after any finding

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- 100 items with 1 confirmed and 99 remaining stays incomplete


### 28. XS-07 - Browser/evidence boundary enforced  [XSS Specialist]

**Trigger conditions:**
- Every specialist candidate

**Objectives:**
- Model-style predictions stay potential; only browser-observed execution becomes a validation candidate

**Tests:**
- Map tool states via the wrapper normalization; require exec evidence for needs_validation drafts

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- No LIKELY-without-execution promoted to candidate


### 29. XS-08 - Validator handoff enforced for XSS candidates  [XSS Specialist]

**Trigger conditions:**
- Every specialist candidate with a finding draft

**Objectives:**
- Candidates reach validator-review as discovered with full evidence; validator reproduces independently

**Tests:**
- Confirm finding file + evidence dir + reproduction steps handed off; tool label never presented as confirmation

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- Zero tool-CONFIRMED treated as framework-confirmed


### 30. XS-09 - Tool failures cannot become negative results  [XSS Specialist]

**Trigger conditions:**
- Any tool_error/timeout/browser_unavailable/blocked outcome

**Objectives:**
- Failures disposition as blocked with reason; never tested_negative; never silent

**Tests:**
- Verify blocked items carry reasons; distinguish blocked from out_of_scope from tested_negative

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- Zero failures converted to negatives


### 31. XS-10 - Dynamic discoveries become accountable items  [XSS Specialist]

**Trigger conditions:**
- New endpoints/params/sinks/sources/flows found during XSS testing

**Objectives:**
- Discoveries enter inventory via task-add-items or formal handoff; stale completion reopens

**Tests:**
- Add items with provenance; confirm audit reconciles against latest inventory

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- No silent scope expansion; completions invalidate correctly


### 32. XS-11 - Authenticated XSS runs use approved sessions only  [XSS Specialist]

**Trigger conditions:**
- Authenticated XSS testing

**Objectives:**
- Explicitly authorized session material only; credentials redacted in all evidence

**Tests:**
- Pass --cookies/--headers explicitly per authorized context (anonymous/authenticated/role); verify redaction in evidence; never spray or brute-force

**Evidence:**
- Relevant JS snippet or DOM snapshot
- Browser console proof (labeled console.log)
- Serialized origin/storage values (values of synthetic test data only)
- Caido requests that load the vulnerable script

**Validation:**
- Behavior reproduced in a real browser at the tested origin
- The origin that can exploit it is attacker-controllable
- Impact is user-level (token theft chain proven) not theoretical
- Always-rejected classes excluded

**Impact indicators:**
- Auth-state coverage without credential exposure

