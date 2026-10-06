# Hardening Gap Audit

Before implementation, per prompt #2. Traced against existing code (accountability.py, coverage_engine.py, operations.py, leads.py, triage_gate.py, threat_model.py, task_queue.py, findings.py, report_validate.py, assess.py).

## 1. Current task lifecycle

States observed:

- Creation: `mk-task` (assess.py) creates `workspace/tasks/TASK-<n>.json` via task_queue.create_task. For non-legacy path, `accountability.build_manifest()` seeded (phases/checks) and task gets `status` `created`/`assigned` (task_queue sets `assigned` when manifest present, otherwise legacy behavior). 
- Assignment: `assign <task>` sets assigned. `start <task>` sets in_progress (also sets started_at/attempts). 
- Execution: agent runs, writes `workspace/results/TASK-<n>.result.json`. Agent may add items via dynamic discoveries (accountability.add_items) and record phase/check/item dispositions (task-phase/task-check/task-item). 
- Completion request: agent/result flow uses `result <task> --status ready_for_audit` (manifest tasks only; completed/no_findings refused by CLI per spec). 
- Audit: `audit <task>` (accountability.audit_task) validates manifest (100% item terminal, 100% check terminal, phases terminal, children complete, handoffs resolved, no unexplained remaining) and marks `complete`. Legacy tasks follow older path (queued->running->completed) and are ignored by gates.
- Resume/reopen: `task-reopen`, `task-resume`, retry transitions (failed/blocked/cancelled/needs_replan/needs_handoff/awaiting_dependency -> queued).

**Classification:** ALREADY_ENFORCED (manifest + audit gate + dynamic items + terminal disposition enforcement). Gaps: coverage contract (§3) not a hard prerequisite at audit time for every required check (see #3/#5). 

## 2. Current task completion conditions

Audit checks (accountability.audit_task):
- is_legacy? allow legacy completion path (backward compat). 
- all required phases terminal (status in {complete, skipped, blocked} with reason if skipped/blocked). 
- all required_checks have record with non-terminal != true? check_records: terminal if record.status not in ITEM_NONTERMINAL and not pending? ITEM_NONTERMINAL = {pending, ...}; record terminal means status not in ITEM_NONTERMINAL (or explicitly terminal). 
- items: every item terminal (status not in ITEM_NONTERMINAL). Unexplained remaining = any item pending with no reason? or just pending count. Also counts remaining. 
- children complete (all child tasks in TERMINAL_TASK_STATUSES). 
- handoffs resolved (all handoffs from task in HANDOFF_RESOLVED). 
- dynamic discoveries reconciled (inventory exists). 
- snapshots tracked.

**Classification:** PARTIALLY_ENFORCED (machine checks exist). Missing: coverage contract binding (coverage_state vs required_checks/operations categories), evidence completeness tied to coverage state, and making coverage events themselves a required input for the audit to accept certain dispositions (see #3). Also “task claims completion but coverage events were never emitted” not explicitly rejected when using registry states.

## 3. Current coverage lifecycle

Components:
- operations.py: Operation registry (op-upsert, op-cover, set_coverage, events_for, orphans, stats). Coverage states on ops: PENDING, TESTED, BLOCKED, EXCLUDED (values). Evidence/reason stored per op-cover and in coverage ledger (events). 
- coverage_engine.py: cov-record(op, category, state, evidence, reason, agent, task_id, identity, auth_state, notes). Enforces vocab (TESTED needs evidence, BLOCKED/EXCLUDED need reason), writes event ledger (workspace/coverage/events/*.json), updates registry (op-cover), computes matrix, audit (orphans, untested ops, coverage_by_category). 
- replan/methodology_followups consume orphans, contracts_without_coverage, cov-audit. 
- closeout_audit checks orphans (report_validate.closeout_audit) and report validation; also leases/gates.

Emission: cov-record called by CLI (cmd_cov_record) and used conceptually; specialist emission is prompt-mandated (RUNTIME-WIRING-AUDIT §H). Consumption side is wired. Contract notion: sweep.build_contract has prior_coverage and operation_ids/categories; replan flags “contracts_without_coverage” (zero coverage events). 

**Gaps:** No explicit “required_coverage” per task (checks vs operation×category contract) attached to task manifest; audit_task does not require that every required check maps to a coverage event/state (or that registry coverage satisfies contract). Specialist DONE is not blocked by missing cov-record. 

**Classification:** PARTIALLY_ENFORCED (consumption strong, emission not code-gated at completion). PROMPT_ONLY for emission enforcement.

## 4. Current lead lifecycle

leads.py: states include LEAD, PRIMITIVE_PROVEN, IMPACT_UNPROVEN, CANDIDATE, PREREQUISITE_PROVEN, DIG, VALIDATED, REPORT_READY, terminal DEAD/NA/MERGED. TRANSITIONS enforced (no skip-a-step in some cases, terminal needs reason, MERGED needs canonical target). create/move/get/list/audit; history + provenance (agent/phase/operation/parent/tool). Promotion: no automatic lead→finding promotion (wired as manager step per audit). 

**Classification:** ALREADY_ENFORCED (state machine + transition rules + provenance). Need to bridge safe promotion (#11).

## 5. Current validator lifecycle

validate (assess.py cmd_validate): moves finding discovered→suspected→validation_pending→confirmed/rejected/inconclusive via findings.transition_finding; writes `workspace/validated/<id>.validated.json`. triage_gate.evaluate runs P09 (13 checks) → PASS/REJECTED/NEEDS-EVIDENCE; gate-independent stores separate JSON. Primitive≠impact split is prompt doctrine + impact-proof check (no separate code fields) — accepted partial. 

**Classification:** PARTIALLY_ENFORCED. PROMPT_ONLY for primitive/impact separation fields; code enforces P09 verdict and separation of independent escalation.

## 6. Current reporter eligibility

gate-eligible (assess.py): returns only findings with status confirmed AND triage_gate.reporter_eligible(fid) is true (P09 PASS). Reporter prompt bound to gate-eligible package. No alternate direct path enforced in code except package consumption. Residual hand-pick possibility at orchestration level (documented). 

**Classification:** ALREADY_ENFORCED at package boundary; PARTIALLY_ENFORCED against arbitrary CLI selection outside that package (process control). 

## 7. Current evidence/provenance model

Provenance present: op-upsert has source/discovery_agent; leads have provenance fields; coverage events have agent/task_id; items have discovered_by/discovered_during_task/source/timestamp; findings have relations/capability refs; handoffs tracked. Evidence references are paths/IDs (not secrets). However, traceability to full tuple (asset/op/request/response/identity/session/object/coverage/lead/validation/gate) is not a single enforced schema link across all — many fields optional, links by IDs exist but not all required. No global invariant requiring provenance chain for validated findings. 

**Classification:** PARTIALLY_ENFORCED. PROMPT_ONLY for completeness; need minimal code checks.

## 8. Current threat-model consumption

threat_model.py: derive/amend/validate; replan presence-gate proposes target-intel derive when missing; hunter context file can be written; Universal Hunter context exists. No automatic task generation from boundaries (boundaries listed but proposals are replan suggestions, manager decides). No coverage-requirement derivation from boundaries. 

**Classification:** PARTIALLY_ENFORCED. Consumption is gating/prioritization (not execution-driving). PROMPT_ONLY for deriving checks from boundaries.

## 9. Current specialist completion behavior

Accountability audit requires all items/checks/phases terminal; coverage emission not required. cov-record not enforced at audit. contracts_without_coverage flagged in replan/closeout but not blocking audit_task. Legacy path bypasses. 

**Classification:** PROMPT_ONLY (emission), PARTIALLY_ENFORCED (disposition). MISSING: coverage-contract satisfaction gate at completion.

## 10. Legacy compatibility requirements

is_legacy() skips manifest gates; existing task records preserved; schemas additive; prompts mirrored; tests unchanged in expectations. Must keep this. 

**Classification:** ALREADY_ENFORCED. Must not weaken new guarantees for new tasks.

## Summary of gaps (by priority)

High (must enforce): coverage contract + task completion guards (#3,#4,#5). Medium: lead→finding promotion safety (#11), evidence provenance invariant (#7), reporter bypass hardening (#10), threat-model execution hooks (#8), validator state machine code fields (#6). 

Key: avoid new subsystem; extend existing (accountability + coverage_engine + leads + triage_gate + threat_model + findings). 
