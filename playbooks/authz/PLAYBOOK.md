# authz - Security Playbook

Operational baseline, `40` owned checks. Built at 2026-10-02T08:41:06+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. AUTHZ-01 - Registration  [Authentication]

**Trigger conditions:**
- A public registration flow exists

**Objectives:**
- Abuse registration: mass/spoof accounts, role injection, duplicate activation, auto-login

**Tests:**
- Register with role/verified fields injected; replay activation/verification; check rate limits on new accounts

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

**Vulnerability key:** `Business Logic Flaw`

### 2. AUTHZ-02 - Login  [Authentication]

**Trigger conditions:**
- Username/password login exists

**Objectives:**
- Bypass or brute the login path: enum, spray, parameter injection, race, session handling

**Tests:**
- Probe username enumeration and login rate limiting; test NoSQL/operator auth bypass
- Confirm any bypass against a test account with baseline vs modified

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

**Vulnerability key:** `Missing/Bypassed Rate Limiting`

### 3. AUTHZ-03 - Logout / session invalidation  [Session Management]

**Trigger conditions:**
- A logout endpoint or session lifecycle exists

**Objectives:**
- Confirm logout invalidates server-side session + tokens everywhere

**Tests:**
- Logout then replay the session/token on sensitive endpoints; check invalidation after password change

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

**Vulnerability key:** `Session Management Flaw`

### 4. AUTHZ-04 - Password reset  [Account Recovery]

**Trigger conditions:**
- Forgot-password flow exists

**Objectives:**
- Hijack reset tokens: leakage, predictability, no-expiry, host-header poisoning, race

**Tests:**
- Probe token entropy, Referer leakage, host-header poisoning (deliver to test inbox), token reuse window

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

**Vulnerability key:** `Password Reset Flaw`

### 5. AUTHZ-05 - Password change  [Account Recovery]

**Trigger conditions:**
- A password-change endpoint exists

**Objectives:**
- Change another user's password or bypass verification on change

**Tests:**
- Check current-password verification is required and bound to the session
- Probe step-up requirement gaps (MFA not enforced)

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

**Vulnerability key:** `Password Reset Flaw`

### 6. AUTHZ-06 - Email change  [Account Recovery]

**Trigger conditions:**
- An email-change flow exists

**Objectives:**
- Take over an account via email change without/with broken verification

**Tests:**
- Verify old-email confirmation + re-auth before email swap; race the confirmation
- Check email-update without completing old-email verification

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

**Vulnerability key:** `Account Recovery/Email Change Flaw`

### 7. AUTHZ-07 - Email verification  [Account Recovery]

**Trigger conditions:**
- Verification links/tokens are emailed

**Objectives:**
- Verification-bypass or reuse on test accounts

**Tests:**
- Replay verification tokens; try null/empty code; swap the target email mid-flow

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

**Vulnerability key:** `Account Recovery/Email Change Flaw`

### 8. AUTHZ-08 - Account recovery chain  [Account Recovery]

**Trigger conditions:**
- Recovery via phone/security questions/backup codes exists

**Objectives:**
- Recover another account through weak or bypassable recovery

**Tests:**
- Enumerate recovery answers/codes; brute backup codes; test SMS/in-app factor downgrade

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

**Vulnerability key:** `Account Recovery/Email Change Flaw`

### 9. AUTHZ-09 - MFA/2FA enforcement  [MFA]

**Trigger conditions:**
- MFA exists (TOTP/SMS/authenticator)

**Objectives:**
- Determine whether MFA is required on sensitive endpoints and token flows

**Tests:**
- Access password-change/email-change/API with only a primary session
- Check step-up enforcement deficits on high-value actions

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

**Vulnerability key:** `MFA/2FA Bypass`

### 10. AUTHZ-10 - MFA challenge bypass  [MFA]

**Trigger conditions:**
- A challenge (OTP/app push) is issued after login

**Objectives:**
- Skip, brute, or replay the MFA challenge

**Tests:**
- Direct-navigate post-MFA URLs; brute OTP without lockout; replay accepted codes; race the check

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

**Vulnerability key:** `MFA/2FA Bypass`

### 11. AUTHZ-11 - MFA recovery / backup codes  [MFA]

**Trigger conditions:**
- MFA recovery path exists

**Objectives:**
- Downgrade or bypass MFA through its recovery path

**Tests:**
- Enumerate/brute backup codes; test recovery-factor removal without step-up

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

**Vulnerability key:** `MFA/2FA Bypass`

### 12. AUTHZ-12 - Session management  [Session Management]

**Trigger conditions:**
- Session cookies or tokens are issued

**Objectives:**
- Fixation, low-entropy, missing attributes, or no-regeneration flaws

**Tests:**
- Check session ID regeneration on login; entropy; Secure/HttpOnly/SameSite/__Host- attributes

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

**Vulnerability key:** `Session Management Flaw`

### 13. AUTHZ-13 - Session invalidation completeness  [Session Management]

**Trigger conditions:**
- Password/email changes, logout, or device revoke exist

**Objectives:**
- Confirm old sessions/tokens die on the security-relevant events

**Tests:**
- Change password then replay pre-change token/session on sensitive ops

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

**Vulnerability key:** `Session Management Flaw`

### 14. AUTHZ-14 - Remember-me devices  [Session Management]

**Trigger conditions:**
- Remember-me/device registration exists

**Objectives:**
- Steal or reuse persistent device tokens without re-auth

**Tests:**
- Replay the remember-me cookie from a different device/IP; inspect device token binding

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

**Vulnerability key:** `Session Management Flaw`

### 15. AUTHZ-15 - OAuth flow  [SSO]

**Trigger conditions:**
- OAuth/OIDC login exists

**Objectives:**
- Abuse redirect_uri, scope, state, and code handling

**Tests:**
- Tamper redirect_uri; drop/ommit state; swap authorization codes between clients; scope escalation on a test account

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

**Vulnerability key:** `OAuth/OIDC Flaw`

### 16. AUTHZ-16 - OIDC claims/token handling  [SSO]

**Trigger conditions:**
- OIDC tokens carry claims used for authz

**Objectives:**
- Forge or confuse identity/role/email claims via mis-trust

**Tests:**
- Replay tokens across audiences; check email-verification flag respected; test claim-based authz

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

**Vulnerability key:** `OAuth/OIDC Flaw`

### 17. AUTHZ-17 - SSO/IdP enforcement  [SSO]

**Trigger conditions:**
- SSO is the primary login

**Objectives:**
- Check whether non-SSO paths bypass SSO or IdP policy

**Tests:**
- Attack legacy/native/branded-UI paths that may skip SSO middleware
- Probe account-linking between IdP and local auth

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

**Vulnerability key:** `SAML/SSO Flaw`

### 18. AUTHZ-18 - SAML assertion handling  [SSO]

**Trigger conditions:**
- SAML ACS endpoints exist

**Objectives:**
- Signature stripping/wrapping, comment injection, replay, audience confusion

**Tests:**
- Remove/reposition Signature in a crafted assertion; inject comment into NameID on a test IdP assertion
- Confirm parser-accepted identity change vs baseline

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

**Vulnerability key:** `SAML/SSO Flaw`

### 19. AUTHZ-19 - Account linking  [SSO]

**Trigger conditions:**
- Social/sso accounts can be linked to local accounts

**Objectives:**
- Link an attacker social account onto a victim account or vice versa

**Tests:**
- Attempt linking while logged into the victim context; check CSRF on the link endpoint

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

**Vulnerability key:** `OAuth/OIDC Flaw`

### 20. AUTHZ-20 - Magic links  [Authentication]

**Trigger conditions:**
- Passwordless magic-link login exists

**Objectives:**
- Token leakage, brute-force, replay, or scope confusion in magic links

**Tests:**
- Replay delivered links; brute static/numeric tokens; check link-per-request binding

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

**Vulnerability key:** `Password Reset Flaw`

### 21. AUTHZ-21 - Invitations  [Authorization]

**Trigger conditions:**
- Invite-join flows exist

**Objectives:**
- Abuse invitation tokens: reuse, scope, role escalation, invariant bugs

**Tests:**
- Replay invitation codes; invite without authorization; escalate invited role; cross-tenant invite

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

**Vulnerability key:** `Business Logic Flaw`

### 22. AUTHZ-22 - Account takeover chains  [Authorization]

**Trigger conditions:**
- Multiple auth primitives stack (cookie theft, reset oracle, no step-up)

**Objectives:**
- Combine primitives into a full ATO with clean evidence

**Tests:**
- Chain a confirmed primitive set on two test accounts and show the takeover end-state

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

**Vulnerability key:** `Privilege Escalation`

### 23. AUTHZ-23 - Horizontal privilege escalation (IDOR)  [Authorization]

**Trigger conditions:**
- User-controlled object IDs exist

**Objectives:**
- Access a same-role user's objects (reads and writes)

**Tests:**
- Swap the object identifier with a second test account's; verify read AND write capability
- Record capability-before and capability-after for every claim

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

**Vulnerability key:** `IDOR/BOLA`

### 24. AUTHZ-24 - Object-property level authz  [Authorization]

**Trigger conditions:**
- Partial updates expose nested fields

**Objectives:**
- Modify properties outside the caller's authority

**Tests:**
- PATCH sensitive nested fields (owner, role, permissions) and confirm server persistence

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

**Vulnerability key:** `Privilege Escalation`

### 25. AUTHZ-25 - Horizontal privilege escalation (functional)  [Authorization]

**Trigger conditions:**
- Same-role functions accept a target identity argument

**Objectives:**
- Perform a function as/on another user of the same role

**Tests:**
- Supply `userId`/`accountId`/`asUser` to functional endpoints across two test accounts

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

**Vulnerability key:** `BFLA`

### 26. AUTHZ-26 - Vertical privilege escalation  [Authorization]

**Trigger conditions:**
- Role/permission-bearing functions exist (admin paths)

**Objectives:**
- Reach higher-role functions and privileged data with a low-privilege identity

**Tests:**
- Call admin/owner endpoints with a user token; verify missing function-level authz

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

**Vulnerability key:** `Privilege Escalation`

### 27. AUTHZ-27 - Cross-tenant authorization  [Authorization]

**Trigger conditions:**
- Multi-tenant orgs/workspaces/teams exist

**Objectives:**
- Cross-tenant object and function access with per-tenant isolation broken

**Tests:**
- Cross-tenant id swaps, shared-resource access by foreign tenant, tenant-via-header confusion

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

**Vulnerability key:** `Cross-Tenant Access`

### 28. AUTHZ-28 - Role manipulation  [Authorization]

**Trigger conditions:**
- Role assignment/change flows exist

**Objectives:**
- Obtain or modify roles beyond the caller's authority

**Tests:**
- Mass-assign role fields; replay role-change without permission; self-admin flows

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

**Vulnerability key:** `Privilege Escalation`

### 29. AUTHZ-29 - Permission enforcement  [Authorization]

**Trigger conditions:**
- Feature-level permissions gate UI and API

**Objectives:**
- Find paths where permissions are checked on UI only

**Tests:**
- Call each feature API directly with a token lacking the UI-granted permission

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

**Vulnerability key:** `Broken Access Control`

### 30. AUTHZ-30 - Admin/hidden endpoint authorization  [Authorization]

**Trigger conditions:**
- An admin area or admin-scoped API surface exists

**Objectives:**
- Access admin endpoints with non-admin identities

**Tests:**
- Enumerate admin routes; test each with a user and guest identity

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

**Vulnerability key:** `BFLA`

### 31. AUTHZ-31 - API/UI authorization mismatch  [Authorization]

**Trigger conditions:**
- A UI hides actions its API still serves

**Objectives:**
- Find API operations the UI disables but the server accepts

**Tests:**
- Execute UI-hidden mutations via direct API calls with the same user session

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

**Vulnerability key:** `Broken Access Control`

### 32. AUTHZ-32 - Method/verb authorization mismatch  [Authorization]

**Trigger conditions:**
- REST verbs map differently to authz

**Objectives:**
- Bypass authz by switching verbs or override headers

**Tests:**
- Replay protected ops as GET/HEAD/OPTIONS; X-HTTP-Method-Override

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

**Vulnerability key:** `Broken Access Control`

### 33. AUTHZ-33 - GraphQL authorization  [Authorization]

**Trigger conditions:**
- GraphQL endpoint exists

**Objectives:**
- Resolver-level authz and cross-field data access gaps

**Tests:**
- Probe unscoped queries/mutations and node()/GID IDOR with two identities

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

**Vulnerability key:** `GraphQL Flaw`

### 34. AUTHZ-34 - WebSocket authorization  [Authorization]

**Trigger conditions:**
- Socket endpoints carry a session/token

**Objectives:**
- Room/namespace isolation and message-level authz defects

**Tests:**
- Join another user's room; send privileged events with a weak token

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

**Vulnerability key:** `Broken Access Control`

### 35. AUTHZ-35 - Invitation authorization  [Authorization]

**Trigger conditions:**
- Invites can be issued by members

**Objectives:**
- Invite without permission, into other teams, or with escalated role

**Tests:**
- Replay invite links; send invites from non-owner context; assign admin via invite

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

**Vulnerability key:** `Business Logic Flaw`

### 36. AUTHZ-36 - Organization authorization  [Authorization]

**Trigger conditions:**
- Orgs/groups/shared resources exist

**Objectives:**
- Access or mutate resources across organization boundaries

**Tests:**
- Org-scoped list/object access with members of different orgs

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

**Vulnerability key:** `Cross-Tenant Access`

### 37. AUTHZ-37 - Privilege escalation primitives  [Authorization]

**Trigger conditions:**
- A single-step authz bug is impossible but primitives exist

**Objectives:**
- Combine two+ primitives into a verified escalation

**Tests:**
- Build the chain on test accounts; record each transition with capability before/after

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

**Vulnerability key:** `Privilege Escalation`

### 38. AUTHZ-38 - Authorization trust boundary  [Authorization]

**Trigger conditions:**
- Internal/trust headers or tokens are recognized

**Objectives:**
- Confirm identity is established from untrusted input (headers, referer, body)

**Tests:**
- Send X-Forwarded-For/fabricated internal headers as a guest; observe identity/permission shifts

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

**Vulnerability key:** `Broken Access Control`

### 39. AUTHZ-39 - Capability before/after evidence  [Delivery]

**Trigger conditions:**
- Every authz claim is made

**Objectives:**
- Every finding has documented capability-before and capability-after

**Tests:**
- Record capability records for the attacking and victim identities before/after each claim
- Attach both records to the finding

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
- All authz findings carry capability_delta evidence


### 40. AUTHZ-40 - Matrix-driven authorization testing  [Controlled Execution]

**Trigger conditions:**
- Any cross-identity test

**Objectives:**
- Build the user x role x org x tenant x object x action matrix first; test the smallest demonstrating set
- Expand only when a meaningful difference appears

**Tests:**
- Select at most ~2 objects per boundary type initially; reuse sessions instead of re-authenticating
- Document the matrix and request count per claim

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
- Boundary proven with minimal cross-identity requests

