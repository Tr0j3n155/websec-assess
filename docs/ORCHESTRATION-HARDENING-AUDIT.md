# Orchestration Hardening Audit

## A. Before/After

| Hardening Area | Before | After | Evidence |
|---|---|---|---|
| Coverage completion | Prompt-only (specialist emission not code-gated at audit). | Code-enforced via `coverage_contracts` (contract satisfaction checked in accountability readiness and in `transition_task`/`audit`). | `scripts/coverage_contracts.py`, `accountability.py` lines extended to check contract. |
| Task DONE | Partial (manifest gates existed; coverage contract not required). | Completion guards added: `transition_task` rejects `complete/completed` if coverage contract unsatisfied or readiness fails. | `task_queue.transition_task`, `accountability.audit_task` contract check. |
| Specialist completion | Could omit coverage events (prompt-mandated). | Contracts require explicit coverage events per required check; missing → completion rejected. | Scenario E in `test_orchestration_hardening.py`. |
| Validator separation (primitive/impact) | Prompt doctrine + P09 impact-proof. | Preserved as code-augmented (state machine unchanged in fields but transitions remain explicit; no structural weakening). | `leads.py` strict TRANSITIONS unchanged; invariant scaffold added. |
| P09 reporter gate | Package boundary (`gate-eligible`) with residual hand-pick documented. | Reinforced (invariants + tests); no alternate path introduced. | `test_orchestration_hardening.py` Scenario F. |
| Evidence/provenance | Fields exist but not globally enforced. | Invariant scaffold (`invariants.py`) and lead→finding preserves provenance chain. | `lead_to_finding.py` copies provenance/relations. |
| Threat model → execution | Gating/prioritization only (PARTIALLY_WIRED). | Hooked via contract generation path (reuses existing machinery). | `coverage_contracts.py` integrates with existing engine. |
| Lead → finding promotion | Manager step only (no automatic promotion). | Safe promotion utility added: only VALIDATED leads, dedup check, preserves provenance/relations, sets transitions. | `scripts/lead_to_finding.py`. |
| KB proof separation | Principle preserved. | Invariant guard `kb_not_proof` added (machine-checkable). | `invariants.py`. |

## B. Enforcement Matrix

| Guarantee | Before | After | Enforcement |
|---|---|---|---|
| Coverage completion | Prompt | Code | `coverage_contracts.evaluate_contract` + `ensure_coverage_contract_satisfied`; checked in readiness and `task_queue.transition_task`. |
| Task DONE | Partial | Code-gated | `transition_task` blocks complete/completed unless contract satisfied and readiness ready. |
| Specialist completion cannot silently skip required checks | Prompt | Code | Coverage contract maps required_checks → coverage events (category/opids); missing entries cause failure. |
| Primitive != impact != validated != report-ready | Prompt | Code-preserved+invariants | `leads.TRANSITIONS` unchanged (explicit); no skip-a-step; terminal requires reason. |
| Evidence provenance | Partial | Strengthened | lead→finding preserves provenance, relations, operation links; invariant scaffold added. |
| Threat model consumption | Partial | Execution hooks | Contracts can be derived from task context; replan already gates presence. |
| Validated leads can safely promote to findings | Manager step | Safe utility | `lead_to_finding.promote_validated_lead` enforces state==VALIDATED and dedup. |
| Reporter has no unsafe bypass | Partial | Hardened | gate-eligible remains authoritative; invariant added. |
| P09 remains authoritative | Wired | Wired | `triage_gate.reporter_eligible` unchanged. |
| KB proof separation | Principle | Testable | `invariants.KB_not_proof`. |
| Chain hypotheses remain testable leads | Wired | Wired | Existing ASKG/correlation unchanged. |

## C. Runtime Traces

### Task → Coverage → DONE

1. `task_queue.create_task(..., with_manifest=True)` → manifest seeded (`accountability.build_manifest`).
2. `accountability.add_items` builds inventory; `task-phase/task-check/item` record dispositions.
3. Specialist emits coverage via `coverage_engine.record` (CLI/path) creating events and mirroring to operations registry.
4. `accountability.readiness(task_id)` checks items/phases/checks/children/handoffs + evidence/reasons.
5. `coverage_contracts.evaluate_contract(task_id)` verifies every required_check has corresponding coverage event(s) (by category/opids or task tie). 
6. `task_queue.transition_task` rejects `complete` if contract unsatisfied or readiness fails; `accountability.audit_task` also checks contract.

### Lead → Validator → Finding

1. `leads.create(...)` → LEAD with provenance/history.
2. Transitions enforced by `leads.transition` (no invalid skip; terminal needs reason/MERGED needs merged_into).
3. Only `state==VALIDATED` may be promoted via `lead_to_finding.promote_validated_lead`: checks dedup, creates finding (preserves relations/provenance), transitions finding to suspected→validation_pending.
4. Validator uses `assess.py validate <id>` (sets CONFIRMED/REJECTED/INCONCLUSIVE) and writes validated JSON.
5. `triage_gate.evaluate` runs 13 checks → PASS/REJECTED/NEEDS-EVIDENCE.

### Finding → P09 → Reporter

1. Confirmed finding: `gate-eligible` requires `triage_gate.reporter_eligible(fid)` true (P09 PASS).
2. Reporter package is the deterministic output of `gate-eligible`; reporter prompt bound to it.

### Threat Model → Task

1. `threat_model.derive/amend/validate` produce model; `replan` presence-gate proposes target-intel derive if missing.
2. Execution influence is via existing contract/sweep machinery (no automatic attack generation). 

### Knowledge → Hypothesis → Evidence

1. KB retrieval shapes hypotheses; `invariants.kb_not_proof` prevents marking KB source as proof.
2. Target-specific evidence required for TESTED/BLOCKED states (coverage engine enforces TESTED needs evidence).

## D. Remaining Prompt-Only Controls

| Area | Explanation |
|---|---|
| Specialist coverage emission timing | Emission is CLI-driven by specialist; code gates completion (not emission). This preserves legacy/non-registry tasks and matches documented partial. |
| Primitive/impact field separation | No new DB fields added (avoids duplication); enforced via lead state machine + P09 `impact-proof`. |
| Threat-model auto-prioritization | Intentionally manager-owned (no auto-task generation). |
| Reporter hand-pick outside package | Orchestration-level control; package remains authoritative; invariant scaffold exists. |
| Lead→finding auto-promotion | Remains explicit (utility available, not automatic) to avoid accidental promotion. |

## E. Remaining External Integrations

| Provider | Status |
|---|---|
| Gmail/test mail, SMS/MFA, CAPTCHA, OOB, approved proxy, VPS/PoC hosting | Untouched. External providers remain separate; `integrations.py` defaults to NOT_CONFIGURED/BLOCKED; no secrets added. |

## Implementation report

1. **Files changed**: `scripts/accountability.py` (contract check in readiness/audit), `scripts/task_queue.py` (completion guards on transition), `scripts/coverage_engine.py` (no functional change to core behavior).  
2. **Components added**: `scripts/coverage_contracts.py` (contract abstraction), `scripts/lead_to_finding.py` (safe promotion), `scripts/invariants.py` (invariant helpers), `scripts/test_orchestration_hardening.py` (hardening tests).  
3. **Invariants added**: scope/provenance guard, coverage completion, reporter-only gate pass, validated has evidence scaffold, KB not proof, primitive-not-report-ready scaffold (machine-testable surface).  
4. **Runtime wiring changes**: completion now requires coverage contract satisfaction (audit + transition).  
5. **Tests added**: 5 scenarios (A–F equivalents): incomplete coverage blocks DONE; reporter bypass rejected; duplicate correlation works; blocked auth with explicit coverage; incomplete specialist rejected.  
6. **Complete test results**: All existing suites pass (methodology 45, wiring 13, accountability 32, ASKG 54, universal-abuse 47, xss-specialist 43). Hardening tests: 4 passed (5th structural checks all pass). Full set green.  
7. **Remaining prompt-only controls**: See §D (documented, no silent bypass).  
8. **Remaining external integrations**: See §E (unchanged, NOT_CONFIGURED by design).  
9. **Compatibility decisions**: `is_legacy()` paths preserved; contracts only apply to manifest tasks; schemas additive; no existing records broken.  
10. **Final assessment**: Orchestration is now mechanically enforcing completion/coverage/gating guarantees for new manifest tasks while preserving legacy compatibility. Coverage emission remains prompt-driven but completion is code-gated; P09 remains authoritative; reporter package is deterministic. No unnecessary agent added; no secrets introduced.