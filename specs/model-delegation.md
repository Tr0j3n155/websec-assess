---
name: model-delegation
description: Persistent flash-first AUTO delegation contract. Centralized controller enforced by the Manager for every task. Loaded at startup and in every session. Specialists consume it; they never route independently.
mode: reference
---

# Model Delegation Contract (binding, persistent, v2.0.0)

Authoritative controller: `scripts/model_delegation.py` (policy v2.0.0).
Instruction surface: this file. Enforcement engine: the script.
Loaded at Manager startup via `manager_start.py` validation and before every task.
Config: `~/.config/opencode/state/delegation.json` (AUTO default; survives new
sessions, restarts, compactions, handoffs).

## Priority (binding)

DETERMINISTIC tool > T0 free (comms only) > T1 flash (default) > T2
normal/medium (escalation only) > T3 pro/heavy (escalation only).
Cheapest demonstrably sufficient model wins. Never use GPT-5.6 Luna.

## Flash-first (binding)

`decide()` ALWAYS returns T1 flash for substantive work (T0 for comms-only,
DETERMINISTIC hint for mechanical extraction). No T2/T3 initial defaults exist.
Task category, complexity labels, severity, and Pro availability NEVER escalate
the initial route — not auth bypass, cross-tenant, complex JS/API, business
logic, architecture, attack chains, or critical severity.

- DeepSeek V4.1 Flash: recon, endpoints, auth/authz matrices, API, business logic, triage, validation.
- GLM-5.3-Flash: JS, client-side flows, endpoint extraction, data flow, XSS, code-heavy work.
- Qwen3.8 / MiMo-V2.6 / Vision-Exp Flash: when task traits demonstrably favor them.
- Kimi K3: only after Flash proves insufficient for large-context architectural
  or cross-component chain reasoning; record why.

## Escalation (evidence-driven, task-scoped)

Flow: task → cheapest Flash → execute → evaluate evidence/result → sufficient?
finish : record valid `escalation_reason` → lowest stronger tier (one rung,
never Flash→Pro direct) → re-evaluate → repeat only if independently justified.
Next independent task returns to Flash; escalation never sticks.

Valid reasons: insufficient_reasoning, contradictory_conclusions,
evidence_unreconcilable, reproducibility_uncertain, exploitability_unestablished,
impact_unestablished, multistep_unresolved, independent_validation_required,
stronger_validation_required, context_capacity_exceeded,
model_reported_limitation_confirmed.
Invalid: security_related, important, large, sounds_complex, stronger_available,
pro_expected_better, max_quality_requested, manager_prefers_stronger, critical_category.

Mandatory security conditions (confirmed bypass/ATO/privesc/x-tenant/RCE/SSRF/
credential/token/session/payment/trust-boundary/chain) mean "strong validation
required" — Stage 1 still starts Flash, Stage 2 validates stronger. Two stages
max unless disagreement/incomplete evidence forces a third.

## Manager duty (every task)

Classify kind → `decide()` → record full audit (`task_id,parent_task,
originating_agent,task_type,required_tier,selected_model,actual_model,provider,
selection_reason,confidence,evidence_sufficiency,escalated,escalation_reason,
escalation_level,fallback_used,fallback_reason,user_model_lock,timestamp`) into
`workspace/tasks/TASK-<n>.json` + `workspace/report/delegation-audit.json` →
spawn with `actual_model` → escalate only via `escalate()/redelegate()` with a
valid reason. Critical with no stronger provider → blocked, ask user, never
silent-downgrade to free. Fallback is separate (provider exhaustion only).

## Specialist duty

Consume the decided model. Never switch silently. Request escalation with
reason + evidence + confidence through the Manager/Controller.

## Communication bus (free models)

Agent → bus → free model → structured handoff → receiver. Handoff carries
source/destination agents, parent task, phase, original observations + evidence
refs (verbatim), endpoints, identities/roles, objects, hypothesis, confirmed
facts, open questions, next action, confidence, escalation recommendation.
Summaries never overwrite evidence. Free models never decide validity, bypass,
x-tenant, exploitability, severity, impact, sufficiency, chain validity, or
confirmation.

## User locks / startup

Explicit lock ("use X", "do not use Y") wins; if the locked model cannot safely
do mandatory critical work, stop and report instead of switching. Startup gate
`delegation-check` must show `loaded:true` with `flash_first:true` and T2/T3
as escalation-only before any task runs.
