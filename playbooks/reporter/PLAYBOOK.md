# reporter - Security Playbook

Operational baseline, `10` owned checks. Built at 2026-10-02T08:41:07+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. REP-01 - Report format compliance  [Reporting]

**Trigger conditions:**
- A finding is ready to report

**Objectives:**
- Every report matches the required structure exactly

**Tests:**
- Follow report-structure KB: Title / VRT / CVSS / Description / PoC / Impact x3 / Fix x3 / References

**Evidence:**
- finding_id
- CONFIRMED validation record
- Evidence file list per finding
- CWE + CVSS source references

**Validation:**
- Only CONFIRMED findings are included
- Format matches report-structure exactly
- Impact is demonstrated, not hypothetical
- References resolve to real sources
- QC checklist completed before delivery

**Impact indicators:**
- Format deviations are the top QC reject reason


### 2. REP-02 - VRT classification  [Reporting]

**Trigger conditions:**
- Vuln class is identified

**Objectives:**
- Classify under the closest Bugcrowd VRT node

**Tests:**
- Search VRT KB for the class; note node + id + severity default

**Evidence:**
- finding_id
- CONFIRMED validation record
- Evidence file list per finding
- CWE + CVSS source references

**Validation:**
- Only CONFIRMED findings are included
- Format matches report-structure exactly
- Impact is demonstrated, not hypothetical
- References resolve to real sources
- QC checklist completed before delivery

**Impact indicators:**
- No invented taxonomy; fallback documented


### 3. REP-03 - CVSS scoring  [Reporting]

**Trigger conditions:**
- Severity must be justified

**Objectives:**
- Score with CVSS 3.1/4 using demonstrated factors

**Tests:**
- Apply cvss-guidance; derive vector; note C/I/A from the demonstrated impact only

**Evidence:**
- finding_id
- CONFIRMED validation record
- Evidence file list per finding
- CWE + CVSS source references

**Validation:**
- Only CONFIRMED findings are included
- Format matches report-structure exactly
- Impact is demonstrated, not hypothetical
- References resolve to real sources
- QC checklist completed before delivery

**Impact indicators:**
- Score follows from proof, not desire


### 4. REP-04 - Impact description  [Reporting]

**Trigger conditions:**
- Impact is asserted

**Objectives:**
- State the real-world impact without exaggeration

**Tests:**
- Describe what an attacker gains, on what data/assets, with what proof

**Evidence:**
- finding_id
- CONFIRMED validation record
- Evidence file list per finding
- CWE + CVSS source references

**Validation:**
- Only CONFIRMED findings are included
- Format matches report-structure exactly
- Impact is demonstrated, not hypothetical
- References resolve to real sources
- QC checklist completed before delivery

**Impact indicators:**
- Impact-first; never 'could potentially'


### 5. REP-05 - PoC traceability  [Reporting]

**Trigger conditions:**
- PoC is written

**Objectives:**
- Steps to reproduce map to evidence request IDs

**Tests:**
- Every repro step references the recorded request IDs in evidence

**Evidence:**
- finding_id
- CONFIRMED validation record
- Evidence file list per finding
- CWE + CVSS source references

**Validation:**
- Only CONFIRMED findings are included
- Format matches report-structure exactly
- Impact is demonstrated, not hypothetical
- References resolve to real sources
- QC checklist completed before delivery

**Impact indicators:**
- Reproducer can replay from the report alone


### 6. REP-06 - Evidence linkage  [Reporting]

**Trigger conditions:**
- Evidence exists per finding

**Objectives:**
- Attach validated evidence files; reference validation records

**Tests:**
- Link workspace/validated/<id>.validated.json and evidence files; verify redaction

**Evidence:**
- finding_id
- CONFIRMED validation record
- Evidence file list per finding
- CWE + CVSS source references

**Validation:**
- Only CONFIRMED findings are included
- Format matches report-structure exactly
- Impact is demonstrated, not hypothetical
- References resolve to real sources
- QC checklist completed before delivery

**Impact indicators:**
- Evidence hygiene (no cookies/PII values) holds


### 7. REP-07 - Remediation quality  [Reporting]

**Trigger conditions:**
- Fix guidance is written

**Objectives:**
- Provide actionable, targeted fixes, not generic advice

**Tests:**
- Map each fix to the root cause demonstrated

**Evidence:**
- finding_id
- CONFIRMED validation record
- Evidence file list per finding
- CWE + CVSS source references

**Validation:**
- Only CONFIRMED findings are included
- Format matches report-structure exactly
- Impact is demonstrated, not hypothetical
- References resolve to real sources
- QC checklist completed before delivery

**Impact indicators:**
- Three concrete fix suggestions minimum


### 8. REP-08 - References  [Reporting]

**Trigger conditions:**
- References are beneficial

**Objectives:**
- Cite real sources (CVEs, writeups, vendor docs)

**Tests:**
- Reference the KB items used and authoritative external sources only

**Evidence:**
- finding_id
- CONFIRMED validation record
- Evidence file list per finding
- CWE + CVSS source references

**Validation:**
- Only CONFIRMED findings are included
- Format matches report-structure exactly
- Impact is demonstrated, not hypothetical
- References resolve to real sources
- QC checklist completed before delivery

**Impact indicators:**
- No broken or guessed URLs


### 9. REP-09 - Quality control gate  [Reporting]

**Trigger conditions:**
- Report draft exists

**Objectives:**
- Self-review before delivery

**Tests:**
- Run the QC checklist: format, VRT, CVSS, PoC replayability, redaction, duplicates

**Evidence:**
- finding_id
- CONFIRMED validation record
- Evidence file list per finding
- CWE + CVSS source references

**Validation:**
- Only CONFIRMED findings are included
- Format matches report-structure exactly
- Impact is demonstrated, not hypothetical
- References resolve to real sources
- QC checklist completed before delivery

**Impact indicators:**
- QC failures are fixed before delivery


### 10. REP-10 - Final report assembly  [Reporting]

**Trigger conditions:**
- All findings are confirmed

**Objectives:**
- Assemble report/final-report.md + report.json from validated findings only

**Tests:**
- Confirm every finding in the report is CONFIRMED; write report.json + final-report.md

**Evidence:**
- finding_id
- CONFIRMED validation record
- Evidence file list per finding
- CWE + CVSS source references

**Validation:**
- Only CONFIRMED findings are included
- Format matches report-structure exactly
- Impact is demonstrated, not hypothetical
- References resolve to real sources
- QC checklist completed before delivery

**Impact indicators:**
- Report source of truth is the validated/ directory

