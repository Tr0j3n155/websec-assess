# target-intel - Security Playbook

Operational baseline, `15` owned checks. Built at 2026-10-02T08:41:06+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. TI-01 - Application architecture mapping  [Understanding]

**Trigger conditions:**
- Any web/API target is in scope

**Objectives:**
- Map frontend architecture, backend/API architecture, and how they communicate

**Tests:**
- Identify SPA/MPA/server-render split, API base URLs, versioning, and data-flow direction from traffic + bundles

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- Architecture section of target-intel.json names every tier the specialists must test


### 2. TI-02 - JavaScript inventory  [JS Intelligence]

**Trigger conditions:**
- A web app serves JavaScript

**Objectives:**
- List every script source: main bundles, lazy chunks, dynamic imports, feature bundles, inline scripts, manifests

**Tests:**
- Enumerate script URLs from pages + traffic; follow import() targets; record unanalyzed vs analyzed per bundle

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- No bundle left in unknown state without a blocked reason


### 3. TI-03 - Bundle and chunk analysis  [JS Intelligence]

**Trigger conditions:**
- JS bundles/chunks are reachable

**Objectives:**
- Extract endpoints, routes, params, flags, checks, and client security assumptions from code

**Tests:**
- Grep bundles for fetch/axios/api/graphql/wss/router/role/permission/tenant/admin patterns; save excerpts with file+line

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- Endpoint/param/flag tables grow beyond the recon baseline


### 4. TI-04 - Source map recovery  [JS Intelligence]

**Trigger conditions:**
- JS bundles are present

**Objectives:**
- Reconstruct original source via .js.map and mine it for hidden logic

**Tests:**
- Request <bundle>.map for each bundle; parse and list recovered routes/classes/endpoints

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- Full source reconstruction exposing internal logic when maps are public


### 5. TI-05 - Embedded config and API-client analysis  [JS Intelligence]

**Trigger conditions:**
- Inline config, env blobs, or API-client modules exist

**Objectives:**
- Recover base URLs, client defaults, flag objects, token handling, validation assumptions

**Tests:**
- Parse window.__* / __NEXT_DATA__ / client defaults; record each assumption for specialist verification

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Vulnerability key:** `Hardcoded/Leaked Secret`

### 6. TI-06 - Hidden endpoint discovery  [Surface Expansion]

**Trigger conditions:**
- JS, maps, configs, errors, redirects, docs, or agent findings hint at unseen routes

**Objectives:**
- Discover endpoints invisible to normal navigation and classify them with an owner agent

**Tests:**
- Cross-check JS/maps/configs/errors/redirects/HTML/docs for unlisted paths; probe each candidate once to confirm liveness

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- New attack surface handed to owners (never assumed complete)


### 7. TI-07 - GraphQL / WebSocket / SSE operation mapping  [Surface Expansion]

**Trigger conditions:**
- GQL ops, ws://wss://, or event-stream references appear

**Objectives:**
- Enumerate operations, namespaces, and event channels for the api/client-side agents

**Tests:**
- Extract queries/mutations/fragments/hashes and socket namespaces from bundles + traffic

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Vulnerability key:** `GraphQL Flaw`

### 8. TI-08 - Auth/authz model extraction  [Understanding]

**Trigger conditions:**
- Login, roles, permissions, tenants, orgs, or workspaces appear

**Objectives:**
- Map mechanisms, roles, permissions, tenant markers, and client-side gates

**Tests:**
- Record auth flows, role/permission checks, tenant/org scoping, and every client-only gate flagged for server verification

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- auth/authz agents receive a concrete boundary list, not guesses


### 9. TI-09 - Application flow mapping  [Flow Mapping]

**Trigger conditions:**
- Stateful flows exist (login, billing, invites, uploads, admin, integrations...)

**Objectives:**
- Map entry, preconditions, requests, roles, objects, transitions, controls, trust boundaries, abuse cases per flow

**Tests:**
- Walk each important flow in traffic/browser; record step sequences and client-vs-server controls

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Vulnerability key:** `Business Logic Flaw`

### 10. TI-10 - Trust boundary analysis  [Understanding]

**Trigger conditions:**
- Client/server, tenant/tenant, user/admin, first/third-party splits exist

**Objectives:**
- Name each boundary and which side enforces each control

**Tests:**
- For each control ask: client-only or server-enforced; record verification tasks for specialists

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- Client-only controls flagged for backend re-test


### 11. TI-11 - Integration and third-party mapping  [Understanding]

**Trigger conditions:**
- Third-party scripts, webhooks, callbacks, or service refs appear

**Objectives:**
- Map integrations, their data, and their callback/webhook surface

**Tests:**
- List third-party hosts, webhook URLs, redirect/callback chains, and internal service refs

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- Integration surface routed to web/api owners


### 12. TI-12 - Continuous re-analysis  [Orchestration]

**Trigger conditions:**
- Another agent reports a new endpoint/API/object/param/role/flow/integration/tech

**Objectives:**
- Merge the discovery, judge whether it expands surface, and emit owner handoffs

**Tests:**
- Update target-intel.json; emit handoffs with evidence refs; flag playbook re-activation

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- Discovery-to-retest loop closes within one round


### 13. TI-13 - Handoff delivery  [Delivery]

**Trigger conditions:**
- New attack surface is classified

**Objectives:**
- Every new item reaches the right specialist with why + evidence + suggested objective

**Tests:**
- Write handoffs (to_agent/what/why/evidence_ref/suggested_objective); confirm Manager queued them

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- No discovery unrouted at close-out


### 14. TI-14 - Model maintenance  [Delivery]

**Trigger conditions:**
- Assessment is ongoing or closing

**Objectives:**
- target-intel.json stays current, consistent, and usable by all agents

**Tests:**
- Validate model completeness (routes/endpoints/params/objects/roles/flows/boundaries/handoffs/needs-deeper-testing) each round

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- Specialists can plan from the model alone


### 15. TI-15 - Classify before routing; no auto-probing  [Controlled Execution]

**Trigger conditions:**
- JS-discovered endpoints exist

**Objectives:**
- Classify every candidate by function/auth/params/sensitivity/state-change before any request
- Discovery alone never triggers automated requests; specialists probe progressively

**Tests:**
- Tag each endpoint read-only vs state-changing; route with a suggested request budget
- Verify no bulk fetch of all discovered paths occurred

**Evidence:**
- target-intel.json model (architecture/routes/endpoints/params/objects/roles/flows/trust boundaries)
- JS inventory (bundles/chunks/maps analyzed vs pending)
- Hidden-endpoint table (method+path+source+classification+owner agent)
- Flow map entries (entry/preconditions/transitions/controls/abuse cases)
- Handoff list with evidence refs
- Burp/Caido request IDs or fetch records per claim

**Validation:**
- Every endpoint carries a source (traffic/map/string) and confidence (observed/reconstructed/inferred)
- Inferred-only candidates are test proposals, never findings
- Handoffs name an owner agent and a suggested objective
- Model updated on every new discovery (no stale snapshot)

**Impact indicators:**
- Handoffs carry classification + budget, not a bulk target list

