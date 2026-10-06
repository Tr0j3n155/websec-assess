# Always-rejected / never-submit bug classes

Normalized from the system Validator agent (validators' decision framework).
Items on this list are NOT standalone findings. Some become valid when chained
with a deeper primitive — the chain must be built and proven before reporting.

## Never-submit list (instant kill if no chain)

- Missing headers (CSP/HSTS/X-Frame-Options)
- Missing SPF/DKIM/DMARC (unless delivered-to-inbox spoof proof)
- GraphQL introspection alone
- Banner/version disclosure without a working CVE exploit
- Clickjacking without a sensitive-action PoC
- Tabnabbing
- CSV injection without code execution
- CORS wildcard without credentialed exfiltration PoC
- Logout CSRF
- Self-XSS
- Open redirect alone
- OAuth client_secret in mobile app
- SSRF DNS-only (no data / no internal access)
- Host header injection alone
- Rate limit on non-critical forms
- Session not invalidated on logout
- Concurrent sessions
- Internal IP in error message
- Missing cookie flags alone

## Conditionally valid (chain required)

- Open redirect → OAuth authorization-code theft → ATO
- SSRF DNS-only → internal data / cloud metadata
- CORS wildcard → credentialed data exfiltration
- Prompt injection → cross-user data access (IDOR via AI)
- S3 bucket listing → secrets in JS bundles → OAuth credentials
- Subdomain takeover → OAuth redirect_uri at the claimed host

## Fast kill signals

- "Could theoretically..." (no PoC) → kill
- Admin-only action reported as a bug → kill
- "Might be chained with..." without a built chain → kill
- Three or more simultaneous preconditions → kill
- Extra API response fields with no sensitivity → kill

## Validation gate (report must pass all)

1. Reproduced with a real request/response (baseline vs modified).
2. In scope and owned by the target org.
3. Achievable by a realistic attacker (privilege is not the exploit).
4. Not documented/known behavior.
5. Impact proven with actual data (not merely "could").