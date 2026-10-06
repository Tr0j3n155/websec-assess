# manager - Security Playbook

Operational baseline, `51` owned checks. Built at 2026-10-02T08:41:06+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. MGR-01 - Surface intake is complete and actionable  [Orchestration]

**Trigger conditions:**
- A new authorized target or asset list is in scope
- Manager receives the first surface handoff

**Objectives:**
- Assessment.json agrees with the authorized scope
- attack-surface.json lists hosts/endpoints/features and selected employees

**Tests:**
- Run `assess.py surface --check`; fix schema violations
- Verify selected agents match the surface summary
- Confirm no out-of-scope host is present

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
- Surface is complete enough to activate playbooks without ambiguity


### 2. MGR-02 - Agent work is delegated, never run by the Manager itself  [Orchestration]

**Trigger conditions:**
- Checks are applicable and need execution

**Objectives:**
- Every applicable playbook check is claimed by exactly one employee task

**Tests:**
- Create TASK-* entries with objective + agent via `assess.py mk-task`
- Keep `task: deny` on all employees; the Manager only inspects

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
- Task queue has one runnable unit per playbook activation


### 3. MGR-03 - Playbooks are loaded for every selected employee  [Orchestration]

**Trigger conditions:**
- New engagement or surface change

**Objectives:**
- Each selected employee loads its playbook before testing

**Tests:**
- Run `assess.py playbook-show --agent <name>` per selected employee
- Pass the aplaybook context to the employee prompt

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
- Employee knows its full check list at kickoff


### 4. MGR-04 - Employee checks are inspected for adherence  [Orchestration]

**Trigger conditions:**
- An employee reports task results or findings

**Objectives:**
- Completed checks map to real behavior on the surface
- Skipped/blocked checks carry concrete reasons

**Tests:**
- Run `assess.py playbook-check --agent <name>` after each result
- Reject claims without baseline-vs-modified evidence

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
- Coverage state reflects actual executed checks


### 5. MGR-05 - Work is sequenced by dependency, not convenience  [Orchestration]

**Trigger conditions:**
- Multiple checks are applicable

**Objectives:**
- Recon precedes exploitation; authz depends on recon; reporting depends on validation

**Tests:**
- Use `assess.py next` and `assess.py replan` to pick the next runnable task
- Set dependencies with `mk-task --dep`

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
- No employee waits on a producer that is still queued


### 6. MGR-06 - Progress is tracked at the check level  [Orchestration]

**Trigger conditions:**
- Tasks complete or findings are rejected

**Objectives:**
- applicable / completed / skipped / blocked / pending are accurate per agent

**Tests:**
- Run `assess.py playbook-coverage` and read gaps
- Record each completed/skipped/blocked check via playbook-record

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
- Coverage report shows remaining work for every agent


### 7. MGR-07 - Coverage gaps are converted into new tasks  [Orchestration]

**Trigger conditions:**
- Coverage shows pending applicable checks or unassigned surface

**Objectives:**
- No applicable check is left pending without a task
- Coverage gaps (categories with zero applicable checks against a matching feature) are documented

**Tests:**
- Compare playbook-coverage vs attack-surface features
- Create tasks for each gap or record an explicit skip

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
- Gap list is empty or every gap is justified


### 8. MGR-08 - Findings are correlated across employees  [Orchestration]

**Trigger conditions:**
- A finding from one employee shares endpoint/identity/root cause with another

**Objectives:**
- Duplicate findings are merged before reporting
- Related primitives are chained for severity

**Tests:**
- Run `assess.py correlate --field endpoint` and `--chains`
- Assign one owner to each merged group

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
- Correlation report precedes any report writing


### 9. MGR-09 - Attack chains from the chain table are considered  [Orchestration]

**Trigger conditions:**
- A low/medium primitive is confirmed

**Objectives:**
- Each confirmed primitive is checked against the conditional chain table for a higher-value chain

**Tests:**
- Read the chain-table KB reference
- Decide chain feasibility with the owning employee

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
- Chained findings carry the demonstrated end-state, not the primitive alone


### 10. MGR-10 - Validation is gate-kept before reporting  [Orchestration]

**Trigger conditions:**
- Every finding marked suspected/validation_pending

**Objectives:**
- No finding reaches reporter before a CONFIRMED validator decision

**Tests:**
- Run `assess.py validate <finding_id> CONFIRMED` only on reproduced evidence
- Check always-rejected KB classes are excluded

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
- Validation backlog is empty before reporting


### 11. MGR-11 - Only validated findings reach the reporter  [Orchestration]

**Trigger conditions:**
- Reporting phase starts

**Objectives:**
- Reporter input is only CONFIRMED findings
- Reporter playbook is complete before writing

**Tests:**
- Run `assess.py playbook-check --agent reporter`
- Verify workspace/report contains (FINDING-id).report.md + report.json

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
- Report source of truth is the validated/ directory


### 12. MGR-12 - Completeness is declared with evidence  [Orchestration]

**Trigger conditions:**
- Manager is asked to close the engagement or move on

**Objectives:**
- Zero pending applicable checks
- Zero validation backlog
- No blocked check without a clear un-block path

**Tests:**
- Run `assess.py playbook-coverage`; confirm every agent shows pending=0
- Confirm all discovered findings are confirmed/rejected/reported
- Document residual risk (justified skips and blocked checks)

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
- Completeness statement lists the coverage snapshot as its evidence


### 13. MGR-13 - Target Intelligence runs early and continuously  [Orchestration]

**Trigger conditions:**
- New engagement starts
- Any agent discovers a new endpoint/API/object/param/role/flow/integration/auth mechanism

**Objectives:**
- target-intel builds the app model right after recon (TASK-002)
- Every later discovery triggers target-intel re-analysis and new specialist tasks when surface expands

**Tests:**
- Verify target-intel.json exists and is newer than the last discovery
- Route new endpoints/flows/roles to owner agents; confirm follow-up tasks created or explicitly declined with reason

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
- No discovery sits unclassified; attack surface grows iteratively, never frozen at recon


### 14. MGR-14 - Finding lifecycle states are tracked distinctly  [Orchestration]

**Trigger conditions:**
- Tasks complete, findings move, coverage is reviewed

**Objectives:**
- Every item sits in exactly one state: not_tested / tested_negative / tested_blocked / needs_validation / potential / confirmed / duplicate / out_of_scope
- No stage marked complete merely because an agent produced output

**Tests:**
- Reconcile task results + findings + validation records against the 8 states each round
- Reject stage-complete claims that lack tested-endpoint/flow lists and remaining-work accounting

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
- Coverage report distinguishes negative from untested from blocked


### 15. MGR-15 - JS / flow / integration coverage is verified  [Orchestration]

**Trigger conditions:**
- JS bundles, app flows, or integrations exist on the surface

**Objectives:**
- All relevant bundles/chunks/maps analyzed (or blocked with reason)
- Important flows mapped with trust boundaries
- Integrations/webhooks/third-party surface routed to owners

**Tests:**
- Compare target-intel JS inventory + flow map against attack-surface features before closing
- Create follow-ups for unanalyzed bundles/flows or record explicit skip reasons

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
- No bundle/flow left in unknown state at close-out


### 16. MGR-16 - Skills and MCPs are selected per task, then recorded  [Orchestration]

**Trigger conditions:**
- Every delegation and every result review

**Objectives:**
- Each task names the skill/MCP capability it needs (not every MCP for every task)
- Results record which skill/MCP produced each discovery; missing-but-required usage is sent back

**Tests:**
- Check task prompts carry skill/MCP guidance; check results carry skill_used/mcp_used
- Re-task when an agent skipped a clearly-required skill/MCP (e.g. browser for SPA auth, burp for replay evidence)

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
- No required capability silently unused; no wasteful tool spam


### 17. MGR-17 - Controlled execution is enforced on every task  [Orchestration]

**Trigger conditions:**
- Every delegation and every result review

**Objectives:**
- No employee runs mass, blind, or destructive traffic
- Coverage is judged by evidence quality, never by request count

**Tests:**
- Scope each task with an explicit request budget and a read-only-first rule; reject mass-action plans before delegation
- On results, verify the mass-action prevention gate was applied and volume was justified; send back unjustified volume for re-scoping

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
- Zero unjustified high-volume operations; intelligent coverage per request


### 18. TASK-ACCOUNT-01 - Task manifest exists before execution  [Accountability]

**Trigger conditions:**
- Every delegation

**Objectives:**
- No task starts without a machine-readable manifest (phases, checks, scope, outputs, completion criteria)

**Tests:**
- Verify mk-task created a manifest; reject start on tasks with missing manifest fields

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
- 100% of new tasks carry manifests


### 19. TASK-ACCOUNT-02 - Assigned inventory is explicitly tracked  [Accountability]

**Trigger conditions:**
- Every task with assigned items

**Objectives:**
- Assigned inventory is enumerated in the task file and reconcilable

**Tests:**
- Seed or add items via task-seed-items/task-add-items; compare task-items counters against delegation scope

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
- Assigned count matches delegation scope


### 20. TASK-ACCOUNT-03 - Every assigned item receives a terminal disposition  [Accountability]

**Trigger conditions:**
- Every task result review and every audit

**Objectives:**
- No item remains pending/in_progress at completion; every terminal state carries its required refs

**Tests:**
- Run readiness; list remaining_ids; demand disposition or documented handoff for each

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
- remaining_items == 0 at ready_for_audit


### 21. TASK-ACCOUNT-04 - Partial coverage cannot produce COMPLETE  [Accountability]

**Trigger conditions:**
- Any completion claim with unresolved work

**Objectives:**
- Reject narrative completion while assigned work is unaccounted for

**Tests:**
- Refuse result completed/no_findings on manifest tasks; require ready_for_audit plus audit PASS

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
- Zero completions with remaining items


### 22. TASK-ACCOUNT-05 - Required checks cannot remain silently untested  [Accountability]

**Trigger conditions:**
- Every audit

**Objectives:**
- Distinguish not_tested from tested_negative; a missing record blocks completion

**Tests:**
- Verify each required check via task record or global playbook record; treat absent records as not_tested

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
- No required check left not_tested at complete


### 23. TASK-ACCOUNT-06 - Dynamic discoveries expand or formally hand off scope  [Accountability]

**Trigger conditions:**
- Any agent reports newly discovered in-scope items

**Objectives:**
- Inventory grows with provenance; completion always reconciles against the latest inventory

**Tests:**
- Add discoveries via task-add-items with source/parent_item; confirm snapshots track growth; reject completion against stale scope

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
- Latest snapshot matches live inventory at audit


### 24. TASK-ACCOUNT-07 - Unresolved child tasks block parent completion  [Accountability]

**Trigger conditions:**
- Any parent task approaching completion

**Objectives:**
- Parent stays non-terminal while any child is incomplete

**Tests:**
- List children_of(parent); fail readiness while any child is non-terminal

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
- Zero parents completed over open children


### 25. TASK-ACCOUNT-08 - Unresolved handoffs block dependent completion  [Accountability]

**Trigger conditions:**
- Any task with outbound handoffs approaching completion

**Objectives:**
- Handoffs resolve (completed/returned) before dependent completion; no orphaned handoffs

**Tests:**
- Track handoff pending->accepted->completed->returned; replan unresolved handoffs to the destination agent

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
- Zero completions over pending handoffs


### 26. TASK-ACCOUNT-09 - Manager independently reconciles completion  [Accountability]

**Trigger conditions:**
- Every ready_for_audit task

**Objectives:**
- Manifest vs agent state vs inventory vs checks vs handoffs vs dependencies vs evidence compared by the Manager, never trusted from narrative

**Tests:**
- Run audit; on FAIL move to needs_replan with reasons; never accept 'completed' as evidence by itself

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
- Every complete task has a PASS audit record


### 27. TASK-ACCOUNT-10 - Recovery resumes from persisted task state  [Accountability]

**Trigger conditions:**
- Interruption, restart, timeout, or tool failure

**Objectives:**
- Resume from remaining items; never reset to zero or complete a dead session

**Tests:**
- Run task-resume; continue remaining_ids; verify counters survive restarts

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
- Zero tasks reset or falsely completed after interruption


### 28. TASK-ACCOUNT-11 - Stale completion is invalidated after scope expansion  [Accountability]

**Trigger conditions:**
- New in-scope items discovered after a task completed

**Objectives:**
- Completion binds to the latest inventory; expansion reopens the task

**Tests:**
- Detect complete tasks with non-terminal items via check/status; task-reopen to needs_replan and reconcile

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
- Zero stale completions standing


### 29. TASK-ACCOUNT-12 - Completion is not based on request count  [Accountability]

**Trigger conditions:**
- Every audit

**Objectives:**
- request_count never substitutes for task_coverage; minimal necessary requests with full analysis can complete

**Tests:**
- Confirm audit Q12; flag volume anomalies as warnings/breaches, never as coverage proof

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
- Coverage judged by disposition, not volume


### 30. UNIVERSAL-01 - Every relevant endpoint receives semantic attacker analysis  [Universal Hunter]

**Trigger conditions:**
- Any endpoint assigned to a specialist

**Objectives:**
- Endpoint classified semantically; abuse-hypotheses generated before testing

**Tests:**
- Require abuse-hypotheses output (classification + dimensions) in the task result or notes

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
- No endpoint tested without a recorded semantic reading


### 31. UNIVERSAL-02 - Security-relevant dimensions are identified before testing  [Universal Hunter]

**Trigger conditions:**
- Any surface entering a hunt task

**Objectives:**
- Only semantically relevant dimensions drive hypotheses; irrelevant ones suppressed

**Tests:**
- Verify dimensions list on hypotheses; reject dimension-spray testing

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
- Hypotheses reference applicable dimensions only


### 32. UNIVERSAL-03 - Hypotheses are generated from semantics, not random mutation  [Universal Hunter]

**Trigger conditions:**
- Every hunt task plan

**Objectives:**
- Each probe traces to a named assumption + forbidden capability

**Tests:**
- Check result notes map probes to hypothesis pattern_ids; reject unjustified mutation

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
- Probe-to-hypothesis traceability complete


### 33. UNIVERSAL-04 - Forbidden capabilities are explicitly considered  [Universal Hunter]

**Trigger conditions:**
- Every hunt task plan

**Objectives:**
- The 'NO' is enumerated per surface (find_the_no) before testing

**Tests:**
- Require forbidden-capability statements in task planning notes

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
- Every surface has a recorded forbidden set


### 34. UNIVERSAL-05 - Security assumptions are identified  [Universal Hunter]

**Trigger conditions:**
- Every hunt task plan

**Objectives:**
- Assumptions under attack are named per hypothesis

**Tests:**
- Verify assumption field present on hypotheses and findings where applicable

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
- Assumptions auditable per claim


### 35. UNIVERSAL-06 - Relevant alternate paths are considered  [Universal Hunter]

**Trigger conditions:**
- Any capability reachable via multiple interfaces

**Objectives:**
- Alternate method/version/workflow/role paths tested with the same minimal-change discipline

**Tests:**
- Require alternate-path probes for multi-interface capabilities or a recorded reason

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
- No single-interface-only verdicts on multi-interface surface


### 36. UNIVERSAL-07 - Confirmed findings create capabilities  [Universal Hunter]

**Trigger conditions:**
- Every confirmed finding

**Objectives:**
- Machine-readable attacker capability recorded in the attack graph

**Tests:**
- Run abuse-capability; verify attack-graph node with evidence refs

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
- Capability node per confirmed finding


### 37. UNIVERSAL-08 - Confirmed capabilities trigger escalation analysis  [Universal Hunter]

**Trigger conditions:**
- Every recorded capability

**Objectives:**
- Escalation probes generated and dispositioned (tested or explicitly declined with reason)

**Tests:**
- Run abuse-escalate; create follow-up tasks or record decline rationale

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
- No capability without escalation disposition


### 38. UNIVERSAL-09 - Cross-agent capability routing is supported  [Universal Hunter]

**Trigger conditions:**
- Capability relevant to another agent's specialty

**Objectives:**
- Structured handoff creates a targeted task for the receiving agent

**Tests:**
- Verify handoff record with expected action; track result return to originator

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
- Cross-agent capabilities routed, never dropped


### 39. UNIVERSAL-10 - Causal chains are represented explicitly  [Universal Hunter]

**Trigger conditions:**
- Two or more related capabilities exist

**Objectives:**
- Chain edges recorded with causal basis; unconfirmed edges flagged needs_evidence

**Tests:**
- Run abuse-chains --record; validator confirms edges before impact claims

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
- Attack graph edges carry causal basis + confirmation state


### 40. UNIVERSAL-11 - Deduplication uses root-cause fingerprints  [Universal Hunter]

**Trigger conditions:**
- Every new finding before reporting

**Objectives:**
- Fingerprint (primitive+assumption+control+boundary+impact); classify NEW/VARIANT/ESCALATION/CHAIN/DUPLICATE

**Tests:**
- Run abuse-dedup; group same-root-cause surfaces; separate materially different boundaries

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
- No URL-based duplicates; no unrelated aggregation


### 41. UNIVERSAL-12 - Finding discovery does not terminate assigned coverage  [Universal Hunter]

**Trigger conditions:**
- Any task with a confirmed finding and remaining items

**Objectives:**
- Coverage continues to terminal disposition on all items

**Tests:**
- Verify readiness still gates on remaining items after findings land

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
- Findings never close tasks early


### 42. UNIVERSAL-13 - Dynamic discoveries expand task scope  [Universal Hunter]

**Trigger conditions:**
- New surface/object/state/control discovered mid-task

**Objectives:**
- Inventory grows with provenance; target-intel model updated; hypotheses regenerated

**Tests:**
- Require task-add-items + target-intel update + fresh abuse-hypotheses for the discovery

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
- Latest-inventory reconciliation holds


### 43. UNIVERSAL-14 - Controlled execution remains enforced  [Universal Hunter]

**Trigger conditions:**
- Every hypothesis test

**Objectives:**
- Minimal probes, bounded budgets, authorized scope; no fuzzing/spraying/brute force

**Tests:**
- Verify probe budgets in results; reject volume-as-coverage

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
- Zero mass-testing regressions


### 44. UNIVERSAL-15 - Target Intelligence is continuously updated  [Universal Hunter]

**Trigger conditions:**
- Any new endpoint/object/role/tenant/workflow/state/parameter/sink/source/API/integration/boundary/control

**Objectives:**
- Living model; new coverage evaluated against prior conclusions

**Tests:**
- Confirm target-intel update + re-analysis tasks where coverage impact exists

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
- No stale-model testing


### 45. UNIVERSAL-16 - Validator can reject unsupported impact claims  [Universal Hunter]

**Trigger conditions:**
- Every validation decision

**Objectives:**
- Impact beyond demonstrated evidence is rejected or downgraded with rationale

**Tests:**
- Verify validator_notes address impact scope; overclaims do not reach the reporter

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
- Reported impact == demonstrated impact


### 46. UNIVERSAL-17 - Reporter cannot bypass validation  [Universal Hunter]

**Trigger conditions:**
- Every reporting package

**Objectives:**
- Only validator-CONFIRMED findings reported; chains reported with confirmation state

**Tests:**
- Verify validated records precede report assembly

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
- Zero unvalidated findings reported


### 47. UNIVERSAL-18 - All mandatory post-finding questions are answered  [Universal Hunter]

**Trigger conditions:**
- Every confirmed finding before it is fully investigated

**Objectives:**
- Capability, boundary, escalation, scope, chain, and max provable impact recorded

**Tests:**
- Require post-finding answers in finding notes or linked escalation tasks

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
- No finding closed without escalation disposition


### 48. UNIVERSAL-19 - Relevant security dimensions are covered across vulnerability families  [Universal Hunter]

**Trigger conditions:**
- Assessment close-out review

**Objectives:**
- Auth, authz, injection, business logic, client-side, API/GraphQL/WS, SSRF, file, OAuth/SSO/JWT, cache/HTTP/host, cloud/config dimensions each judged applicable-or-negative with reason

**Tests:**
- Walk dimension groups against target-intel; record negatives explicitly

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
- No family left unjudged


### 49. UNIVERSAL-20 - No vulnerability family depends exclusively on a static checklist  [Universal Hunter]

**Trigger conditions:**
- Every family with applicable surface

**Objectives:**
- At least one semantic hypothesis per applicable family beyond checklist checks

**Tests:**
- Verify abuse-hypotheses output exists for each active family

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
- Hypothesis-driven coverage per family


### 50. UNIVERSAL-21 - Capability escalation is evidence-backed  [Universal Hunter]

**Trigger conditions:**
- Every escalation claim

**Objectives:**
- Each escalation step has its own minimal test + evidence; no assumed ladders

**Tests:**
- Verify evidence per escalation edge; reject assumed escalation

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
- Escalation edges proven step by step


### 51. UNIVERSAL-22 - Cross-agent chains require causal evidence  [Universal Hunter]

**Trigger conditions:**
- Every proposed cross-agent chain

**Objectives:**
- Causal A-enables-B evidence confirmed by validator before chain impact is claimed

**Tests:**
- Verify chain edge confirmation state in attack graph before reporting chain impact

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
- No correlational chains reported as causal

