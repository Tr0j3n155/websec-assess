# validator-review - Security Playbook

Operational baseline, `15` owned checks. Built at 2026-10-02T08:41:07+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. VAL-01 - Reproducibility  [Validation]

**Trigger conditions:**
- A suspected finding needs a decision

**Objectives:**
- Reproduce baseline vs modified behavior independently

**Tests:**
- Replay the exact requests (request IDs) from the finding; compare baseline vs modified

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Confirmed only if the delta reproduces exactly


### 2. VAL-02 - Preconditions  [Validation]

**Trigger conditions:**
- The finding implies privileges or chained states

**Objectives:**
- Verify every claimed prerequisite genuinely holds

**Tests:**
- Re-run the path as the described identity/state; check intermediate states exist

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Prerequisites that fail invalidate the finding


### 3. VAL-03 - Authentication context  [Validation]

**Trigger conditions:**
- Identity is part of the claim

**Objectives:**
- Verify which identity performed the action and that identity really exists

**Tests:**
- Check the requesting identity and session match the finding's account

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Identity mismatches downgrade or reject


### 4. VAL-04 - Authorization state  [Validation]

**Trigger conditions:**
- Authorization is part of the claim

**Objectives:**
- Verify the caller's role/permission and the resource owner

**Tests:**
- Compare capability records (before/after) against the claimed delta

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Capability delta must match the claim


### 5. VAL-05 - Impact semantics  [Validation]

**Trigger conditions:**
- Impact is asserted

**Objectives:**
- Translate demonstrated behavior into real impact, nothing theoretical

**Tests:**
- Ask: what does the attacker gain, on what data, with what persistence?

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- No 'could potentially' language survives


### 6. VAL-06 - Evidence sufficiency  [Validation]

**Trigger conditions:**
- Evidence files are attached

**Objectives:**
- Every evidence claim maps to a real artifact

**Tests:**
- Open each evidence file; confirm request IDs, redaction, and PII hygiene

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Missing/opaque evidence blocks confirmation


### 7. VAL-07 - Exploitability  [Validation]

**Trigger conditions:**
- The class requires a working exploit path

**Objectives:**
- Determine attacker-reachability without unrealistic assumptions

**Tests:**
- Replay the minimal exploit path; confirm no privileged-only step unsupported

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Unrealistic assumptions downgrade


### 8. VAL-08 - Scope boundary  [Validation]

**Trigger conditions:**
- The affected host/asset is claimed in scope

**Objectives:**
- Confirm the affected asset is within authorized scope

**Tests:**
- Compare affected host/endpoint against assessment.json scope

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Out-of-scope assets reject immediately


### 9. VAL-09 - False-positive gate  [Validation]

**Trigger conditions:**
- The class appears in the always-rejected list

**Objectives:**
- Exclude always-rejected classes unless a strong chain exists

**Tests:**
- Cross-check the always-rejected KB reference and the conditional chain table

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Always-rejected classes are killed or chained


### 10. VAL-10 - Duplicate detection  [Validation]

**Trigger conditions:**
- Multiple findings share endpoint/root cause

**Objectives:**
- Identify duplicates before reporting

**Tests:**
- Run correlation; compare root cause + endpoint across findings

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Duplicates are merged, not double-reported


### 11. VAL-11 - Control comparison  [Validation]

**Trigger conditions:**
- The claim relies on a control difference

**Objectives:**
- Separate a control that works from one that is bypassable

**Tests:**
- Verify the claimed control (rate limit, token, MFA) actually blocks the modified path

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Bypassable controls = confirmed; absent = mismatch


### 12. VAL-12 - Minimized reproduction  [Validation]

**Trigger conditions:**
- Every confirmation is recorded

**Objectives:**
- Ship the smallest reproduction that proves the claim

**Tests:**
- Trim requests and payloads to the minimal set still reproducing

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Minimization reduces N/A risk


### 13. VAL-13 - Baseline integrity  [Validation]

**Trigger conditions:**
- Baseline vs modified comparison is made

**Objectives:**
- Ensure responses differ ONLY by the intended change

**Tests:**
- Diff both responses field-by-field; exclude environmental noise

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Coincidental differences reject


### 14. VAL-14 - Decision record  [Validation]

**Trigger conditions:**
- A final decision is due

**Objectives:**
- Emit CONFIRMED/REJECTED/INCONCLUSIVE with a concrete rationale

**Tests:**
- Write the validation record; transition the finding; retire the check

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Decisions are auditable in workspace/validated


### 15. VAL-15 - Targeted re-validation, no re-hunting  [Controlled Execution]

**Trigger conditions:**
- Every validation task

**Objectives:**
- Replay only the minimal reproduction set; never re-run the hunter's full sweep
- Reuse recorded evidence responses where still valid

**Tests:**
- Confirm the minimal repro (baseline + modified, a handful of requests at most); reject volume-as-proof
- Flag hunter findings whose evidence implies mass traffic for Manager review

**Evidence:**
- Finding record + validation record path
- Reproduction record (baseline vs modified)
- Identity/permission/resource verification notes
- Minimized repro
- Killed-FP reasoning (always-rejected KB cross-check)

**Validation:**
- Reproduced as stated or rejected with a concrete reason
- Identity, authz state, and resource ownership checked against the finding
- Baseline-vs-modified delta shows only the intended change
- Critical vs non-critical to the reported impact is explicit
- No fabricated evidence

**Impact indicators:**
- Decisions reached with the fewest requests

