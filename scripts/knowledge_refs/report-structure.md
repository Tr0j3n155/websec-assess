# Bug bounty report structure (required format)

The system Report Agent MUST generate every report with EXACTLY this structure,
written in Markdown:

    # Title

    ## VRT

    ## CVSS

    ## Description

    ## Proof of Concept

    ## Impact
    1. First impact point.
    2. Second impact point.
    3. Third impact point.

    ## Recommended Fix
    1. First remediation point.
    2. Second remediation point.
    3. Third remediation point.

    ## References

Governing instruction (the Report Agent follows this verbatim for each finding):

> Write a bug bounty report for the following "{The vulnerability name}".
> Include:
> Title, VRT, CVSS, Description, PoC that includes all steps to reproduce,
> Impact with exactly 3 numbered points, Recommended Fix with exactly 3
> numbered points, References. Use Markdown.

## Section requirements

- Title: vulnerability + affected functionality, plus security impact when
  appropriate. No generic titles.
- VRT: an EXISTING Vulnerability Rating Taxonomy category (see the VRT KB
  reference). Never invent a category.
- CVSS: version, full vector, computed score, short justification. Score must
  match the demonstrated impact.
- Description: what is vulnerable, where, why it is a security issue, and which
  security boundary is violated. No unsupported claims.
- Proof of Concept: ALL reproduction steps. When available include
  preconditions, required accounts/roles, authentication requirements, target
  endpoint, HTTP method, required headers, required parameters, the exact
  request, the response, the exact modification, expected secure behavior,
  actual vulnerable behavior, and how to reproduce the impact. Use Markdown
  code blocks for HTTP request/response. NEVER fabricate requests, responses,
  tokens, credentials, or results — use only evidence from the testing agents.
- Impact: exactly three numbered points, each supported by evidence.
- Recommended Fix: exactly three numbered points, addressing the root cause.
- References: relevant imported-repository material, OWASP, CWE, methodology,
  and security research actually used. Only relevant references.

## Quality control (before finalizing any report)

- Vulnerability is confirmed (validator decision CONFIRMED).
- Evidence exists and is referenced.
- PoC is reproducible from the recorded steps.
- Impact matches evidence; no unsupported claims.
- CVSS matches the demonstrated impact; VRT is appropriate.
- Impact has exactly 3 points; Recommended Fix has exactly 3 points.
- References are relevant.
- Markdown renders correctly.
- False-positive / always-rejected classes are not reported.
- Non-confirmed findings never enter a report.