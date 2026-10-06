# Conditional chain table (A-to-B escalation map)

Normalized from the system Chain-Builder agent and the Assessment Manager's
correlation guidance. Use for attack-chain correlation: when a finding matches
a chain head (A), look for the linked component (B) on the same target.

## Chain table

| Finding A | Look for B | Combined impact |
|---|---|---|
| IDOR/BOLA (read) | IDOR on PUT/DELETE on the same resource | Write primitive → high |
| BOLA cross-tenant | cross-tenant mutation endpoint | tenant takeover |
| Privilege escalation | sibling admin endpoints in same controller | full admin |
| Stored XSS | admin review surface | admin session hijack → ATO |
| Reflected/DOM XSS | session mechanism, CSRF token source | ATO |
| SSRF DNS callback | cloud metadata (169.254.169.254 / IMDS / Azure IMDS; GCP metadata) | IAM credential theft |
| SSRF (any) | gopher/http to redis or internal admin | RCE arbitrary request |
| Open redirect | OAuth redirect_uri handler | authorization-code theft → ATO |
| S3/GCS bucket listing | JS bundles → grep secrets → OAuth/API creds | API takeover |
| GraphQL introspection | authz gaps on mutations/resolvers | cross-tenant read/write |
| LLM prompt injection | chatbot IDOR (cross-user data via AI) | data breach |
| Path traversal | /proc/self/environ, log files, include chains | RCE |
| PHP filter-chain/LFI | iconv filter chain, session file inclusion | RCE no-upload |
| Subdomain takeover | OAuth redirect_uri at claimed host, cookie scope | ATO |
| JWT weak secret | forge admin token | full ATO |
| JWT alg confusion | admin/session token | full ATO |
| File upload (SVG/HTML) | stored XSS on admin views | ATO |
| File upload (.php, polyglot) | webshell execution | RCE |
| Password-reset poisoning | host-header injection → token in attacker email | ATO |
| Missing re-auth on email change | swap victim into attacker-controlled email | ATO |
| Invitation replay/escalation | role escalation through accepted invite | account takeover |
| Cache poisoning | reflected/stored XSS cached for victims | mass XSS |
| Web cache deception | session token / account data in cached page | ATO |
| Request smuggling | cache poisoning / credential theft | mass impact |
| Race condition | coupon/redeem/approve double-spend | financial |
| Business-logic workflow skip | paid state without payment | entitlement bypass |

## Matching rules

1. B must differ from A (different endpoint, mechanism, or impact).
2. Confirm A is real (exact request + response) before hunting B.
3. Build and prove the chain end-to-end; never report "A could chain with B".
4. A and B may be reported separately if each stands alone; report as one chain
   when the combined severity is what matters.