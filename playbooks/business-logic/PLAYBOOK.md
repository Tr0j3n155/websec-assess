# business-logic - Security Playbook

Operational baseline, `19` owned checks. Built at 2026-10-02T08:41:06+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. BL-01 - Registration-state logic  [Business Logic]

**Trigger conditions:**
- Multi-step registration (verify, invite, approve) exists

**Objectives:**
- Registration workflow abuse: activation skipping, duplicate, race, privilege injection

**Tests:**
- Skip verification steps; race activation; inject role/credits at signup on a test account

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

### 2. BL-02 - Subscription lifecycle  [Business Logic]

**Trigger conditions:**
- Paid subscription plans exist

**Objectives:**
- Plan/entitlement confusion: downgrade while keeping features, metadata tampering

**Tests:**
- Change plan metadata mid-cycle on a test account; verify entitlement checks are server-side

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

### 3. BL-03 - Payment / checkout  [Business Logic]

**Trigger conditions:**
- Orders or checkout flows exist

**Objectives:**
- Price, quantity, currency, or fee tampering that the server accepts

**Tests:**
- Mutate amount/qty/currency/price fields and complete a controlled test checkout
- Proof: a payment intent paid less than the order total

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

### 4. BL-04 - Refund / reversal flow  [Business Logic]

**Trigger conditions:**
- Refunds or order reversals exist

**Objectives:**
- Refund abuse: unlimited, reversed entitlements, negative amounts

**Tests:**
- Repeat refunds; refund after entitlement revoked; negative quantity refund paths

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

### 5. BL-05 - Invitation abuse  [Business Logic]

**Trigger conditions:**
- Teams/orgs can invite

**Objectives:**
- Invitation reuse, mass invite, role escalation, cross-org

**Tests:**
- Replay invitations unexpired; invite beyond limit; assign higher role via invite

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

### 6. BL-06 - Approval workflow  [Business Logic]

**Trigger conditions:**
- Two+ party approval flows exist

**Objectives:**
- Self-approve, bypass approver, or act before approval

**Tests:**
- Submit and approve from the same identity; invoke approval as non-approver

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

### 7. BL-07 - Role / ownership transfer  [Business Logic]

**Trigger conditions:**
- Ownership or role transfer exists (org owner, project admin)

**Objectives:**
- Transfer, steal, or self-grant ownership via flow manipulation

**Tests:**
- Self-transfer ownership mid-org; transfer to attacker-controlled member then escalate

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

### 8. BL-08 - Sharing / collaboration  [Business Logic]

**Trigger conditions:**
- Resources can be shared/collaborated

**Objectives:**
- Share escalation, access-control bypass via shared links/paths

**Tests:**
- Leak counts/visibility through shared session or unguessable-but-enumerable links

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

### 9. BL-09 - Limits and quotas  [Business Logic]

**Trigger conditions:**
- Per-user/per-plan limits (files, seats, requests) exist

**Objectives:**
- Exceed limits via identity/plan/timing manipulation

**Tests:**
- Growth-limited feature across user sessions/tenants with the same underlying entitlement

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

### 10. BL-10 - Credits / account balance  [Business Logic]

**Trigger conditions:**
- Credits, balances, or wallets exist

**Objectives:**
- Balance inflation, double-spend, negative balances

**Tests:**
- Controlled credit transactions with race and negative-value probes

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

**Vulnerability key:** `Race Condition/TOCTOU`

### 11. BL-11 - Coupon / promo application  [Business Logic]

**Trigger conditions:**
- Coupons or promo codes exist

**Objectives:**
- Stack, reuse, brute-force, or self-apply coupons beyond policy

**Tests:**
- Coupon stacking across carts; single-use reuse; code enumeration at scale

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

### 12. BL-12 - Usage / consumption controls  [Business Logic]

**Trigger conditions:**
- Usage metering (calls, minutes, storage) exists

**Objectives:**
- Bypass consumption limits via reset or metric confusion

**Tests:**
- Reset counters with identity changes; use un-metered endpoints for the billed capability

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

### 13. BL-13 - State transitions  [Business Logic]

**Trigger conditions:**
- Objects have lifecycle states (draft->submitted->approved->shipped)

**Objectives:**
- Illegal transitions the client permits but the server should reject

**Tests:**
- Move objects forward/backward beyond valid states via direct API calls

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

### 14. BL-14 - Workflow step skipping  [Business Logic]

**Trigger conditions:**
- Multi-step workflows exist

**Objectives:**
- Skip prerequisite steps (payment, verification, agreement) and still reach the end state

**Tests:**
- Call the terminal step directly with no prior state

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

### 15. BL-15 - Workflow reorder / reversal  [Business Logic]

**Trigger conditions:**
- Stateful flows with ordered steps

**Objectives:**
- Reorder or replay steps to get state the product never allows

**Tests:**
- Reorder the transition sequence on a test object and observe final state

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

### 16. BL-16 - Race duplication  [Business Logic]

**Trigger conditions:**
- Double-spend/coupon/redemption/approval targets exist

**Objectives:**
- Duplicate a single-use effect (redeem, mint, claim, rent)

**Tests:**
- HTTP/2 single-packet burst the redeem/claim endpoint on two test accounts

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

**Vulnerability key:** `Race Condition/TOCTOU`

### 17. BL-17 - Single-use token reuse  [Business Logic]

**Trigger conditions:**
- One-time codes/links/invites exist

**Objectives:**
- Reuse consumed tokens for repeated effect

**Tests:**
- Consume a token, then replay it after state commit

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

### 18. BL-18 - Logic evidence package  [Delivery]

**Trigger conditions:**
- A business-logic claim is confirmed

**Objectives:**
- Demonstrate financial/entitlement impact with capacity proof

**Tests:**
- Complete a controlled end-to-end proof (paid less, got more, used twice) on test data
- Record every request with request IDs and cross-account results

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
- Impact is demonstrated, not theoretical


### 19. BL-19 - Minimal workflow execution  [Controlled Execution]

**Trigger conditions:**
- Any stateful workflow test

**Objectives:**
- Understand the invariant first; run the minimum sequence; vary one condition at a time
- No mass replay; races only with explicit go-ahead and minimal counts

**Tests:**
- One happy-path run, then one modified run per hypothesis; no loops beyond proof
- Race probes bounded to single digits and Manager-approved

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
- Invariant proven with the smallest run set

