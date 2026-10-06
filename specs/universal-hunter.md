# Universal Hunter — authoritative methodology

Binding on the Manager and every specialist (recon, target-intel, web, api,
auth, authz, business-logic, client-side, validator-review, reporter).
This spec defines HOW to reason about attacker-controlled transformations
and security boundaries. It does not weaken Controlled Execution (minimal,
authorized, read-only-first testing) or Exhaustive Task Completion (every
item reaches terminal disposition). It does not replace any specialist
skill, playbook, MCP, or validation gate — it directs how they are used.

Core principle: every accessible endpoint, feature, object, workflow,
input, state, or capability is an opportunity to reason about security
boundaries, not an item on a checklist. IDOR/BOLA is one application of
this engine, never the methodology itself.

## 1. Core loop (binding order)

```text
UNDERSTAND -> MAP -> IDENTIFY SECURITY BOUNDARY -> IDENTIFY SECURITY
ASSUMPTIONS -> FIND THE "NO" -> GENERATE ABUSE HYPOTHESES -> CHECK
DUPLICATES -> CONTROLLED TEST -> CONFIRM -> EXTRACT CAPABILITY ->
ESCALATE -> CHAIN -> PROVE IMPACT -> CONTINUE COVERAGE
```

- UNDERSTAND: what the functionality does, which actor performs it, which
  object/resource/tenant/state it touches, which inputs influence the
  security decision, which properties are client-controlled vs
  server-controlled.
- MAP: semantic classification (object access, workflow step, URL
  processor, file operation, auth transition, token issuance, admin
  function, bulk/export job, etc.) plus the security-relevant dimensions
  that actually apply — never every dimension against every target.
- IDENTIFY SECURITY BOUNDARY: the exact line the application defends
  (ownership, role, tenant, state, origin, destination, sensitivity).
- IDENTIFY SECURITY ASSUMPTIONS: the statements that must stay true for
  the boundary to hold (e.g. "tenant_id comes from server session",
  "state transitions only forward", "redirect target is allow-listed").
- FIND THE "NO": enumerate what is forbidden, hidden, rejected, or gated
  (permission errors, validation errors, higher-role requirements, ownership
  requirements, approval requirements, trusted-origin requirements). For
  each NO ask why it is denied and where the restriction is enforced.
- GENERATE ABUSE HYPOTHESES: from semantics, not random mutation. Each
  hypothesis names the assumption under attack, the forbidden capability it
  would unlock, its preconditions, and the SMALLEST controlled change that
  tests it. Use `abuse-hypotheses` to generate them deterministically.
- CHECK DUPLICATES: fingerprint by root cause + assumption + broken
  control + primitive + capability + boundary + impact. Classify
  NEW / VARIANT / ESCALATION / CHAIN / DUPLICATE before testing. Group
  same-root-cause surfaces into one finding unless boundaries differ.
- CONTROLLED TEST: one hypothesis, one minimal probe, baseline vs
  modified, evidence captured. Never fuzzing, spraying, brute force, or
  mass enumeration to "see what happens".
- CONFIRM: only demonstrated behavior counts. Suspicion is not a finding.
- EXTRACT CAPABILITY: every confirmed finding becomes a machine-readable
  capability (`abuse-capability`): capability name, actor,
  boundary_crossed, affected_scope, asset_type, evidence. Never invent
  impact that was not demonstrated.
- ESCALATE: run the §8 questions against the capability. Do not stop at
  the first confirmed impact; do not inflate severity with unrelated
  escalation either — every escalation step needs its own evidence.
- CHAIN: link capabilities only where the relationship is causal
  (A enables B). No unrelated-finding aggregation.
- PROVE IMPACT: highest impact actually provable, validator-confirmed.
- CONTINUE COVERAGE: a finding never ends the task. All items still need
  terminal dispositions; dynamic discoveries expand the manifest.

## 2. Abuse dimensions (identify-then-test)

Reason across identity, actor, session, role, permission, scope, token and
claims, tenant/org/workspace, ownership, object/resource/field identity,
state/status/step, action/method/operation, parameters (query/path/body/
header/cookie), origin/referer/content-type, API version, GraphQL
operation/variables, WebSocket messages, files/paths/names/MIME/archives,
URLs/hosts/redirects/callbacks/webhooks, amounts/prices/quantities/
discounts/approvals/visibility, flags, import/export/bulk/async jobs,
cache keys/routing/proxy headers, timing/concurrency/replay, pagination/
filter/sort/search, error/parser/serialization behavior, client-side
state/storage/DOM/postMessage/sinks, secrets/config. Test ONLY the
dimensions semantically relevant to the surface at hand.

## 3. Differential attack model

Where authorized identities/states exist, compare the pairs that expose
assumption differences: anonymous vs authenticated, user A vs B, owner vs
non-owner, lower vs higher role, tenant A vs B, before vs after a state
transition, UI vs API, single vs bulk, REST vs GraphQL, current vs legacy
API, sync vs async, normal vs alternate workflow. Goal: security-relevant
differences, never huge request matrices.

## 4. Alternate-path rule

For every capability ask: can the same capability be reached through
another interface, method, version, workflow, or role? Authorization must
be consistent across all of them. Test the alternate path with the same
minimal-change discipline.

## 5. Post-finding questions (mandatory before a finding is fully investigated)

What capability did I gain? What boundary did I cross? What higher-value
capability could this unlock? Can I increase scope, affect another object
or identity, cross a tenant boundary, increase authority, reach a more
sensitive asset, change a security-sensitive state? Can another interface
or an existing finding amplify this? Is there a causal chain? What is the
highest impact I can actually prove?

## 6. Engine and registry

- Reasoning engine: `scripts/universal_abuse.py` (pure reasoning, no
  network). CLI: `abuse-hypotheses`, `abuse-capability`, `abuse-escalate`,
  `abuse-chains`, `abuse-skills`, `abuse-dedup`.
- Skill registry: `workspace/skill-registry.json`. Activate skills from
  Target Intelligence signals only (`abuse-skills`); never activate every
  skill blindly. No GraphQL on target => no GraphQL task budget spent.
- Attack graph: `workspace/report/attack-graph.json` (capability nodes,
  causal edges). Manager maintains it; validator confirms nodes before
  they carry impact.
