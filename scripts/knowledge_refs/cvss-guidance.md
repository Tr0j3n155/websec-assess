# CVSS scoring guidance

Normalized from the system Report-Writer agent. The required bug-bounty report
must state: CVSS version, vector, score, and a short justification. The score
must match the actual DEMONSTRATED impact — never inflate to the class maximum.

## CVSS 3.1 (base metrics)

- AV (Attack Vector): N=Network, A=Adjacent, L=Local, P=Physical
- AC (Attack Complexity): L=Low, H=High
- PR (Privileges Required): N=None, L=Low (user), H=High (admin)
- UI (User Interaction): N=None, R=Required
- S (Scope): U=Unchanged, C=Changed
- C/I/A: H=High, L=Low, N=None
- Severity bands: 0.0 None, 0.1–3.9 Low, 4.0–6.9 Medium, 7.0–8.9 High, 9.0–10.0 Critical

Common 3.1 patterns (auth not required unless stated):
- IDOR read PII (authenticated): AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N → ~7.1 High
- Auth bypass unauthenticated → admin: AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H → 9.8/10.0 Critical
- SSRF → cloud metadata: AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N → ~9.3 Critical
- Stored XSS → ATO: AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N → ~8.7 High
- Reflected XSS: AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N → ~8.2 High

## CVSS 4.0

Replaces scope with two impact groups on the Vulnerable System (VC/VI/VA) and
the Subsequent System (SC/SI/SA). UI becomes None(P)/Passive/Active. AT
(Attack Requirements): N/P.

- IDOR read PII (auth): AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N → ~7.1 High
- Auth bypass → admin (no auth): AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H → 10.0 Critical
- SSRF → cloud metadata: AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:H/SA:N → ~9.3 Critical
- Stored XSS → ATO: AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:H/SI:H/SA:N → ~8.8 High

## Rules

1. Score the demonstrated behavior, not the theoretical class maximum.
2. PR reflects who the PoC required (None if only an anonymous or free
   low-privilege account was used and that is the realistic attacker baseline).
3. UI:R only when the victim must perform an action.
4. Scope=Changed / SC+SI only when the impact crosses to a different
   security authority.
5. State version explicitly (3.1 or 4.0), the full vector, the derived score,
   and one sentence tying the metrics to the evidence.

Verify with a CVSS calculator (first.org) before submission.