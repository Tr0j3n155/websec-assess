# Bugcrowd Vulnerability Rating Taxonomy (VRT) — reference

Public taxonomy (github.com/bugcrowd/vulnerability-rating-taxonomy). Normalized
reference. When writing a report you MUST select a category that already exists
below — never invent a VRT category. If no perfect match exists, use the closest
existing family and record the mapping.

## Top-level categories and common subcategories

### Server Security Attacks
- Server-Side Request Forgery (SSRF)
- Server-Side Template Injection (SSTI)
- XML External Entity (XXE) Processing
- Subdomain Takeover
- Command Injection
- Local File Inclusion / Remote File Inclusion / Path Traversal
- Format String
- Unrestricted File Upload
- HTTP Request Smuggling
- Web Cache Poisoning / Web Cache Deception
- Host Header Injection
- CRLF Injection
- Insecure Deserialization
- Malformed input / input validation

### Server-Side Injection
- SQL Injection (classic, blind, second-order, ORM)
- NoSQL Injection (MongoDB/Redis operator injection)
- LDAP Injection
- XPath Injection
- Command Injection
- Template Injection (SSTI)
- XXE

### Cross-Site Scripting (XSS)
- Reflected XSS
- Stored / Persistent XSS
- DOM-Based XSS

### Client-side Attacks
- Cross-Site Request Forgery (CSRF)
- Clickjacking / UI Redress
- DOM-Based Attacks
- Open Redirect
- Tabnabbing
- Cross-Site WebSocket Hijacking (CSWSH)
- CSS Injection
- Prototype Pollution / DOM Clobbering

### Authentication
- OAuth / OIDC flaws (redirect_uri, scope enforcement, code binding)
- SAML / SSO flaws (XML Signature Wrapping, signature stripping, NameID confusion)
- Multi-Factor Authentication bypass / 2FA skip / OTP brute force
- Password Reset / password change flaws
- Email Change / Account Recovery
- Session Management (fixation, invalidation, prediction)
- JWT / Token handling (alg:none, RS256→HS256 confusion, weak secret, kid injection)

### Authorization (Broken Access Control)
- Insecure Direct Object Reference (IDOR)
- Broken Object Level Authorization (BOLA)
- Broken Function Level Authorization (BFLA)
- Privilege Escalation (horizontal / vertical)
- Path Traversal / Forced Browsing
- Cross-Tenant Access / Tenant Isolation failure
- Invitation / Membership / Role mishandling

### Business Logic
- Workflow / state-machine bypass
- Coupon / redemption / voucher abuse
- Payment / billing / pricing tampering
- Race conditions / TOCTOU / double spend
- Entitlement bypass
- Duplicate action / replay

### Sensitive Data Exposure
- Data exposure via API/verbose responses
- Hardcoded / leaked secrets and keys
- Debug / error disclosure (stack traces, heap dumps)
- Source map / build artifact leakage

### Cryptographic Failures
- Weak / broken algorithms
- JWT / token cryptographic flaws
- Missing/broken TLS or improper key management

### Security Misconfiguration
- CORS misconfiguration
- HTTP methods / TRACE
- Missing security headers (only as part of a real impact chain)
- Exposed admin / debug / actuator endpoints
- Open database / storage

### Server / Framework Specific
- Spring Boot Actuator, Laravel debug, ASP.NET ViewState / trace.axd,
  Next.js Server Actions, WordPress plugin exposure, SharePoint, etc.

### Infrastructure
- DNS (zone transfer, dangling records, subdomain takeover)
- Email spoofing (SPF/DKIM/DMARC) — only with delivered-to-inbox proof
- Cloud storage / bucket misconfiguration
- Container / Kubernetes exposure

### Others / Default
- Use only when nothing above fits and the report justifies the choice.

> Rule: map the demonstrated vulnerability to exactly one VRT path. Subcategory
> granularity should match evidence — do not widen a finding to fit a bigger
> category.