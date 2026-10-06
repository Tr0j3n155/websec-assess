# auth - Security Playbook

Operational baseline, `23` owned checks. Built at 2026-10-02T08:41:06+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. AUTHN-01 - Registration  [Authentication]

**Trigger conditions:**
- A public registration flow exists

**Objectives:**
- Abuse registration: mass/spoof accounts, role injection, duplicate activation, auto-login

**Tests:**
- Register with role/verified fields injected; replay activation; check rate limits on new accounts

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Business Logic Flaw`

### 2. AUTHN-02 - Login  [Authentication]

**Trigger conditions:**
- Username/password login exists

**Objectives:**
- Probe enumeration, spray discipline, operator injection, race, session issuance

**Tests:**
- Probe username enumeration and login rate limiting; test NoSQL/operator auth bypass on test accounts

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Missing/Bypassed Rate Limiting`

### 3. AUTHN-03 - Logout / session invalidation  [Session Management]

**Trigger conditions:**
- A logout endpoint or session lifecycle exists

**Objectives:**
- Confirm logout invalidates server-side session + tokens everywhere

**Tests:**
- Logout then replay the session/token on sensitive endpoints; check invalidation after password change

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Session Management Flaw`

### 4. AUTHN-04 - Password reset  [Account Recovery]

**Trigger conditions:**
- Forgot-password flow exists

**Objectives:**
- Hijack reset tokens: leakage, predictability, no-expiry, host-header poisoning, race

**Tests:**
- Probe token entropy/binding/expiry/reuse, Referer leakage, host-header poisoning to test inbox

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Password Reset Flaw`

### 5. AUTHN-05 - Password change  [Account Recovery]

**Trigger conditions:**
- A password-change endpoint exists

**Objectives:**
- Detect change without current-password proof or step-up

**Tests:**
- Check current-password verification is bound to the session; probe step-up gaps

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Password Reset Flaw`

### 6. AUTHN-06 - Email change  [Account Recovery]

**Trigger conditions:**
- An email-change flow exists

**Objectives:**
- Detect takeover via email change without/with broken verification

**Tests:**
- Verify old-email confirmation + re-auth before swap; race the confirmation

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Account Recovery/Email Change Flaw`

### 7. AUTHN-07 - Email verification  [Account Recovery]

**Trigger conditions:**
- Verification links/tokens are emailed

**Objectives:**
- Verification-bypass or reuse on test accounts

**Tests:**
- Replay verification tokens; try null/empty code; swap the target email mid-flow

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Account Recovery/Email Change Flaw`

### 8. AUTHN-08 - Account recovery chain  [Account Recovery]

**Trigger conditions:**
- Recovery via phone/security questions/backup codes exists

**Objectives:**
- Detect weak or bypassable recovery to another account

**Tests:**
- Enumerate recovery answers/codes; test SMS/in-app factor downgrade on test accounts

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Account Recovery/Email Change Flaw`

### 9. AUTHN-09 - MFA/2FA enforcement  [MFA]

**Trigger conditions:**
- MFA exists (TOTP/SMS/push/authenticator)

**Objectives:**
- Determine whether MFA is required on sensitive endpoints and token flows

**Tests:**
- Access password-change/email-change/API with only a primary session; check step-up deficits

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `MFA/2FA Bypass`

### 10. AUTHN-10 - MFA challenge bypass  [MFA]

**Trigger conditions:**
- A challenge (OTP/app push) is issued after login

**Objectives:**
- Skip, brute, or replay the MFA challenge

**Tests:**
- Direct-navigate post-MFA URLs; bounded OTP probes; replay accepted codes; race the check

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `MFA/2FA Bypass`

### 11. AUTHN-11 - MFA recovery / backup codes  [MFA]

**Trigger conditions:**
- MFA recovery path exists

**Objectives:**
- Detect downgrade or bypass through the recovery path

**Tests:**
- Probe backup-code entropy/reuse; test recovery-factor removal without step-up

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `MFA/2FA Bypass`

### 12. AUTHN-12 - Session management  [Session Management]

**Trigger conditions:**
- Session cookies or tokens are issued

**Objectives:**
- Fixation, low-entropy, missing attributes, or no-regeneration flaws

**Tests:**
- Check regeneration on login; entropy; Secure/HttpOnly/SameSite/__Host- attributes

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Session Management Flaw`

### 13. AUTHN-13 - Remember-me devices  [Session Management]

**Trigger conditions:**
- Remember-me/device registration exists

**Objectives:**
- Detect stealable or reusable persistent device tokens

**Tests:**
- Replay remember-me cookie cross-device/IP on test accounts; inspect binding and revocation

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Session Management Flaw`

### 14. AUTHN-14 - OAuth flow  [SSO]

**Trigger conditions:**
- OAuth/OIDC login exists

**Objectives:**
- Abuse redirect_uri, scope, state, and code handling

**Tests:**
- Tamper redirect_uri; drop state; swap codes between clients; scope escalation on test accounts

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `OAuth/OIDC Flaw`

### 15. AUTHN-15 - OIDC claims/token handling  [SSO]

**Trigger conditions:**
- OIDC tokens carry claims used for authn

**Objectives:**
- Detect forged or confused identity claims

**Tests:**
- Replay tokens across audiences; check email-verified flag; test claim-based decisions

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `OAuth/OIDC Flaw`

### 16. AUTHN-16 - SSO/IdP enforcement  [SSO]

**Trigger conditions:**
- SSO is the primary login

**Objectives:**
- Check whether non-SSO paths bypass SSO or IdP policy

**Tests:**
- Probe legacy/native paths that may skip SSO middleware; check account-linking flows

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `SAML/SSO Flaw`

### 17. AUTHN-17 - SAML assertion handling  [SSO]

**Trigger conditions:**
- SAML ACS endpoints exist

**Objectives:**
- Signature stripping/wrapping, comment injection, replay, audience confusion

**Tests:**
- Manipulate test-IdP assertions (remove/reposition Signature; NameID comment); confirm parser behavior vs baseline

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `SAML/SSO Flaw`

### 18. AUTHN-18 - Account linking  [SSO]

**Trigger conditions:**
- Social/SSO accounts can link to local accounts

**Objectives:**
- Detect attacker-victim link confusion or CSRF on link

**Tests:**
- Attempt linking across test-account contexts; check CSRF on the link endpoint

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `OAuth/OIDC Flaw`

### 19. AUTHN-19 - Magic links  [Authentication]

**Trigger conditions:**
- Passwordless magic-link login exists

**Objectives:**
- Token leakage, brute-force, replay, or scope confusion in magic links

**Tests:**
- Replay delivered links; probe token entropy; check link-per-request binding

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Password Reset Flaw`

### 20. AUTHN-20 - JWT handling  [Authentication]

**Trigger conditions:**
- API authenticates with JWT bearer tokens

**Objectives:**
- Token-forgery or validation gaps (alg none, key confusion, weak secret, kid abuse)

**Tests:**
- Decode test tokens; check exp/aud/iss, alg:none, RS256->HS256 confusion; crack weak secrets only when rotation-safe

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `JWT Attacks`

### 21. AUTHN-21 - Auth state-transition mapping  [Authentication]

**Trigger conditions:**
- Multi-step auth flows exist

**Objectives:**
- Map anon -> pre-auth -> challenged -> authenticated -> stepped-up -> logged-out and test each transition

**Tests:**
- Replay/skip/reorder each transition; verify server-side state, not just UI gating

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Vulnerability key:** `Session Management Flaw`

### 22. AUTHN-22 - Auth evidence package  [Delivery]

**Trigger conditions:**
- An authentication claim is made

**Objectives:**
- Every claim carries identities, transitions, and replayable evidence

**Tests:**
- Attach identity/state before-after, request IDs, baseline-vs-modified diff; hand escalation halves to authz

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Impact indicators:**
- No auth claim without a transition pair


### 23. AUTHN-23 - Authentication safety: minimal attempts, no spraying  [Controlled Execution]

**Trigger conditions:**
- Any login/reset/OTP/recovery test

**Objectives:**
- No credential/password spraying or large-scale brute/OTP/recovery attempts without explicit authorization
- Use controlled test accounts with minimal attempts

**Tests:**
- Cap enumeration/OTP probes to single-digit attempts; stop on lockout signals
- Record attempts per flow; require explicit Manager authorization for anything broader

**Evidence:**
- Baseline request + response (status, headers, body fingerprint)
- Modified request showing the delta
- Burp/Caido request IDs for every probe
- Identity + state-transition pair (before -> after) for session/MFA/OAuth claims
- Redacted auth material (names only, never values)

**Validation:**
- Requesting identity and auth state verified per probe
- Authn vs authz failure distinguished in every note
- Second-identity gaps lower confidence instead of inflating severity
- False positives ruled out using the always-rejected KB

**Impact indicators:**
- Auth properties proven without account-impact risk

