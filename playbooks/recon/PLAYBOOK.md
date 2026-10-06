# recon - Security Playbook

Operational baseline, `23` owned checks. Built at 2026-10-02T08:41:06+00:00.

Loop: inspect surface -> match functionality to trigger_conditions -> activate
checks -> execute checks -> record completed/skipped/blocked (with reasons) ->
record candidate findings -> validate -> confirm to Manager.

RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,
methodology, tech variations, false-positive examples) retrieve from the Knowledge
Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live
target always comes from Caido traffic, never from the KB.

## Checks

### 1. RECON-01 - Subdomain enumeration  [Asset Discovery]

**Trigger conditions:**
- An authorized root domain is in scope

**Objectives:**
- Enumerate all live subdomains and wildcard hosts under the in-scope root

**Tests:**
- Run subfinder/chaos/assetfinder on the root; merge and dedupe
- Resolve the candidates with dnsx and keep only in-scope live hosts

**Variations:**
- Alternate sources: certificate transparency, wayback, brute-force common names

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Discovery of hosts the app ownership forgot (staging, admin, CI)


### 2. RECON-02 - DNS enumeration and records  [Asset Discovery]

**Trigger conditions:**
- An authorized root domain is in scope
- A *.x host is observed

**Objectives:**
- Map A/AAAA/CNAME/NS/MX/TXT records that reveal infrastructure and takeover candidates

**Tests:**
- Resolve every CNAME and flag dangling targets
- Check for zone transfer (AXFR) and wildcard DNS

**Variations:**
- SPF/DKIM/DMARC evaluation for email spoofing surface

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Dangling CNAME -> potential subdomain takeover
- AXFR reveals internal hosts


### 3. RECON-03 - Certificate transparency scan  [Asset Discovery]

**Trigger conditions:**
- Root domain is in scope

**Objectives:**
- Find subdomains only present in TLS certificates

**Tests:**
- Query crt.sh / certspotter for the root
- Map new names back to live hosts

**Variations:**
- Transparency across corp/legacy variants of the root

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Previously unseen internal/admin hosts


### 4. RECON-04 - Asset inventory and ownership  [Asset Discovery]

**Trigger conditions:**
- Organization-wide scope includes many roots

**Objectives:**
- Produce a consolidated host->tech->service inventory for the playbook

**Tests:**
- httpx fingerprint all live hosts (status, title, tech, TLS)
- Record which hosts map to which app/feature

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Complete asset graph the other employees can Activate against


### 5. RECON-05 - Cloud asset discovery  [Asset Discovery]

**Trigger conditions:**
- Hosts or JS reference cloud providers (AWS/GCP/Azure)

**Objectives:**
- Find public buckets, exposed CloudFront/S3 origins, cloud APIs, and serverless URLs

**Tests:**
- Mine JS bundles and dns to enumerate bucket/endpoint names
- Check bucket listing and object ACLs read-only

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Publicly listable/writable bucket
- Exposed serverless endpoint not on the app map


### 6. RECON-06 - Staging/internal host discovery  [Asset Discovery]

**Trigger conditions:**
- Root domain in scope
- Naming patterns suggest envs

**Objectives:**
- Find staging/preview/UAT/QA hosts commonly the weakest copy of production

**Tests:**
- Brute common prefixes (staging-, preview-, dev., qa., test., uat.)
- Cross-check wayback and CT for env names

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Staging host with debug panels or weaker auth


### 7. RECON-07 - Forgotten and old hosts  [Asset Discovery]

**Trigger conditions:**
- Organization has been public for a while

**Objectives:**
- Surface end-of-life/vacated hosts still resolving

**Tests:**
- Historical DNS (securitytrails, wayback) for removed services
- httpx for still-live decommissioned names

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Deprecated services exposing old vulns


### 8. RECON-08 - API discovery from JS and SPA  [API Surface]

**Trigger conditions:**
- A web app loads JavaScript bundles

**Objectives:**
- Recover API endpoints, base URLs, and hidden routes from JS

**Tests:**
- Run katana/LinkFinder over crawled JS
- Cluster discovered routes by host and auth requirement

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Internal/deprecated API paths the UI never exposes


### 9. RECON-09 - OpenAPI/Swagger discovery  [API Surface]

**Trigger conditions:**
- API hosts are identified

**Objectives:**
- Find /swagger, /openapi.json, /api-docs and other spec endpoints

**Tests:**
- ffuf common spec paths; grep JS for spec URLs
- Download the spec and enumerate operations for the api agent

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Documented endpoints that are not auth-gated


### 10. RECON-10 - GraphQL endpoint discovery  [API Surface]

**Trigger conditions:**
- API host present
- JS references GraphQL

**Objectives:**
- Locate /graphql or /api/graphql and probe introspection

**Tests:**
- ffuf gql paths; try POST with an introspection query
- Check for `__typename` reflection

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Introspection-enabled endpoint enumerating the full schema


### 11. RECON-11 - WebSocket endpoint discovery  [API Surface]

**Trigger conditions:**
- Real-time features (chat, dashboards, notifications) exist

**Objectives:**
- Find ws:// or wss:// endpoints and identify the socket protocol

**Tests:**
- Grep JS for WebSocket/new WebSocket and wss URLs
- Enumerate socket.io/SignalR namespaces from bundles

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Unauthenticated socket namespace exposing events


### 12. RECON-12 - JavaScript endpoint and secret sweep  [API Surface]

**Trigger conditions:**
- A web app serves JS

**Objectives:**
- Mine JS for endpoints, API keys, tokens, and internal hostnames

**Tests:**
- SecretFinder/gitleaks over every bundle
- Record any regex-matched secret-like strings as candidates ONLY

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Hardcoded credential or internal endpoint leaked to the client


### 13. RECON-13 - Source map recovery  [API Surface]

**Trigger conditions:**
- JS bundles are present

**Objectives:**
- Locate .js.map files to reconstruct original TypeScript/ES6 source

**Tests:**
- Request each bundle URL + .map; parse and list recovered routes/classes

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Full source reconstruction exposing internal logic and endpoints


### 14. RECON-14 - Fingerprinting and versions  [Fingerprinting]

**Trigger conditions:**
- Live hosts are identified

**Objectives:**
- Identify frameworks (Next.js, Spring, Rails, Laravel, ASP.NET...) and versions for CVE targeting

**Tests:**
- httpx tech detection + header inspection (X-Powered-By, Server, cookie shapes)
- Extract version hints from error pages and asset names

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- EOL framework version matching known CVEs


### 15. RECON-15 - Admin and panel discovery  [Fingerprinting]

**Trigger conditions:**
- Hosts expose access panels

**Objectives:**
- Find admin/login/panels (admin, dashboard, phpmyadmin, grafana, jenkins, kibana, actuator...)

**Tests:**
- ffuf a panel wordlist against each live host
- Probe default/unauthenticated access

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Unauthenticated admin panel reaching the app


### 16. RECON-16 - Backup and archive files  [Sensitive File Discovery]

**Trigger conditions:**
- Web or API host in scope

**Objectives:**
- Find backup archives, .git/.env residues, and old snapshots

**Tests:**
- Check common names (.git/HEAD, .env, .DS_Store, .bak, .tar.gz, download/backup paths)
- ffuf backup wordlist; inspect any directory listing

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Dumped source/config/credentials package


### 17. RECON-17 - Configuration and metadata files  [Sensitive File Discovery]

**Trigger conditions:**
- Web or API host in scope

**Objectives:**
- Expose config files leaking secrets or service topology

**Tests:**
- Probe robots.txt, sitemap.xml, security.txt, build-info, asset-manifest.json, package metadata
- Parse any returned file for endpoints/keys

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Config disclosing API keys, internal URLs, or third-party service names


### 18. RECON-18 - Sensitive endpoint probing  [Sensitive File Discovery]

**Trigger conditions:**
- Framework fingerprints present

**Objectives:**
- Probe framework-specific sensitive endpoints (actuator, trace.axd, elmah, _api, debug routes)

**Tests:**
- nuclei/ffuf the framework-specific list per detected tech

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Actuator env/heapdump or debug endpoint readable


### 19. RECON-19 - Dangling DNS detection  [Infrastructure]

**Trigger conditions:**
- CNAME records exist to external providers

**Objectives:**
- Identify CNAMEs pointing at provisionable/expired services

**Tests:**
- Resolve each CNAME target; mark unclaimed provider records (S3, Azure, Fastly, Vercel, Zendesk-like)

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- CNAME to a service that can be re-attached/subscribed


### 20. RECON-20 - Subdomain takeover indicators  [Infrastructure]

**Trigger conditions:**
- A CNAME points at an unclaimed service

**Objectives:**
- Confirm the host is reachable and unclaimed, so takeover can be demonstrated in a sandbox

**Tests:**
- Combined with scope rules, document resolution + provider fingerprint + non-404 responses

**Variations:**
- Cookie scope / OAuth redirect_uri impact of the taken host is noted for chaining

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Confirmed dangling CNAME -> takeover primitive for a chain


### 21. RECON-21 - CDN/WAF and origin discovery  [Infrastructure]

**Trigger conditions:**
- Hosts sit behind Cloudflare/Fastly/Akamai or similar

**Objectives:**
- Find the origin IP to bypass WAF/CDN for testing

**Tests:**
- Check DNS history, mail records, TLS cert SANs for origin IPs
- Only passive/authorized checks; respect scope

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Origin reachable directly with different security posture


### 22. RECON-22 - Recon output handoff  [Delivery]

**Trigger conditions:**
- Recon phase needs to end

**Objectives:**
- Produce an attack-surface.json the other playbooks can activate against

**Tests:**
- Write structured host/feature/tech/API/socket/enum output
- Report candidates separately from confirmed artifacts

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Every other employee has a concrete surface to Activate


### 23. RECON-23 - Controlled passive-first discovery  [Controlled Execution]

**Trigger conditions:**
- Any discovery activity

**Objectives:**
- Exhaust passive sources before any active probing
- Active probing stays minimal, paced, and read-only

**Tests:**
- Prefer CT/wayback/dnsx/httpx silent modes and existing proxy history over fuzzing
- Cap directory/parameter fuzzing to small wordlists and low concurrency; document request volume per phase

**Evidence:**
- Host/subdomain list with resolution records
- httpx status + tech fingerprints per host
- Nuclei/scan output for the covered surface
- Dorking/CT/wayback results used
- screenshots of panels/interesting pages
- tool invocation record

**Validation:**
- Results are limited to in-scope roots
- Each reported host is confirmed reachable/resolving (no speculative assets)
- Disclosures are verified (e.g. activated panel vs placeholder)
- No active scanning beyond authorized scope

**Impact indicators:**
- Surface discovered without request floods

