"""Universal Abuse Engine — reusable attacker-oriented reasoning capability.

Pure reasoning module: no network, no traffic, no side effects beyond
reading/writing workspace JSON state. Every specialist (recon,
target-intel, web, api, auth, authz, business-logic, client-side,
validator-review) uses it the same way:

    surface -> semantic classification -> relevant dimensions ->
    assumptions + forbidden capabilities -> hypotheses -> minimal tests

Followed after confirmation by: capability extraction -> escalation probes
-> causal chain proposals -> root-cause fingerprint dedup.

Controlled execution is structural here: the engine emits at most a bounded
ranked hypothesis list per surface, each hypothesis carrying exactly one
minimal test. It cannot fuzz, spray, or enumerate.
"""

from __future__ import annotations

import hashlib
import json
import re

from common import REPORT_DIR, WS, fail, now_iso, read_json, write_json

ENGINE_VERSION = "1.0.0"
MAX_HYPOTHESES_PER_SURFACE = 25

GRAPH_PATH = REPORT_DIR / "attack-graph.json"
REGISTRY_PATH = WS / "skill-registry.json"

# ---------------------------------------------------------------------------
# Security-relevant dimensions: name -> {group, match: [regex]}.
# A dimension applies only when a matcher hits the surface text/fields.
# ---------------------------------------------------------------------------

DIMENSIONS: dict[str, dict] = {
    "identity": {"group": "actor", "match": [r"user_id", r"account_id", r"login", r"identity", r"actor"]},
    "actor": {"group": "actor", "match": [r"actor", r"on behalf", r"as user", r"impersonat"]},
    "session": {"group": "actor", "match": [r"session", r"cookie", r"remember"]},
    "role": {"group": "actor", "match": [r"\brole\b", r"is_admin", r"admin", r"privilege"]},
    "permission": {"group": "actor", "match": [r"permission", r"scope\b", r"grant", r"claim"]},
    "token": {"group": "actor", "match": [r"token", r"jwt", r"bearer", r"api[-_ ]?key", r"auth"]},
    "token_claims": {"group": "actor", "match": [r"claim", r"jwt", r"\bsub\b", r"\baud\b", r"\biss\b"]},
    "tenant": {"group": "scope", "match": [r"tenant", r"org_id", r"organization", r"workspace", r"team_id"]},
    "ownership": {"group": "scope", "match": [r"owner", r"user_id", r"author", r"created_by", r"belongs"]},
    "object_id": {"group": "scope", "match": [r"\{id\}", r"/\d+", r"object_id", r"resource_id", r"[a-z_]+_id\b", r"uuid", r"guid"]},
    "object_type": {"group": "scope", "match": [r"/(users|orders|invoices|files|documents|tickets|messages|projects)/"]},
    "field": {"group": "scope", "match": [r"\bfield\b", r"property", r"attribute"]},
    "state": {"group": "state", "match": [r"\bstate\b", r"\bstatus\b", r"workflow", r"step", r"transition", r"approv", r"draft", r"publish"]},
    "action": {"group": "operation", "match": [r"\baction\b", r"operation", r"verb", r"method"]},
    "http_method": {"group": "operation", "match": [r"\b(GET|POST|PUT|PATCH|DELETE)\b"]},
    "parameter": {"group": "input", "match": [r"\bparam", r"query", r"\bbody\b", r"field", r"argument"]},
    "header": {"group": "input", "match": [r"\bheader\b", r"origin", r"referer", r"content-type", r"host\b", r"cookie", r"csrf"]},
    "origin": {"group": "input", "match": [r"\borigin\b", r"postmessage", r"referer"]},
    "api_version": {"group": "operation", "match": [r"/v\d+/", r"version", r"legacy"]},
    "graphql": {"group": "operation", "match": [r"graphql", r"query\s*\{", r"mutation", r"node\s*\("]},
    "websocket": {"group": "operation", "match": [r"websocket", r"\bws://", r"wss://", r"socket\.io", r"subscription"]},
    "file": {"group": "data", "match": [r"\bupload\b", r"\bfile\b", r"filename", r"multipart", r"archive", r"\.zip"]},
    "path": {"group": "data", "match": [r"\bpath\b", r"filepath", r"filename", r"director", r"\.\./", r"template"]},
    "url_value": {"group": "data", "match": [r"_url\b", r"\burl\b", r"redirect", r"callback", r"webhook", r"hostname", r"\bhost\b"]},
    "redirect": {"group": "data", "match": [r"redirect", r"callback", r"return_url", r"next="]},
    "webhook": {"group": "data", "match": [r"webhook", r"callback"]},
    "amount": {"group": "business", "match": [r"\bamount\b", r"\bprice\b", r"quantity", r"currency", r"discount", r"coupon", r"balance", r"credit"]},
    "approval": {"group": "business", "match": [r"approv", r"moderation", r"verif"]},
    "visibility": {"group": "business", "match": [r"visib", r"\bpublic\b", r"\bprivate\b", r"\bshare\b"]},
    "feature_flag": {"group": "config", "match": [r"feature.?flag", r"experiment", r"toggle"]},
    "bulk": {"group": "operation", "match": [r"\bbulk\b", r"\bbatch\b", r"import", r"export", r"async", r"\bjob\b"]},
    "export": {"group": "operation", "match": [r"\bexport\b", r"\bdownload\b"]},
    "cache": {"group": "protocol", "match": [r"\bcache\b", r"x-cache", r"cdn"]},
    "routing": {"group": "protocol", "match": [r"x-forwarded", r"proxy", r"\bhost\b", r"routing"]},
    "timing": {"group": "protocol", "match": [r"\brace\b", r"concurren", r"replay", r"throttle", r"rate"]},
    "pagination": {"group": "input", "match": [r"\bpage\b", r"\blimit\b", r"\boffset\b", r"\bsort\b", r"\bfilter\b", r"\bsearch\b"]},
    "error_behavior": {"group": "config", "match": [r"\berror\b", r"stack", r"debug", r"verbose"]},
    "serialization": {"group": "data", "match": [r"serializ", r"deserializ", r"pickle", r"yaml", r"json", r"xml", r"marshal"]},
    "client_state": {"group": "client", "match": [r"localstorage", r"sessionstorage", r"dom\b", r"\bsink\b", r"\bsource\b", r"innerhtml", r"eval\s*\("]},
    "dom_sink": {"group": "client", "match": [r"\bsink\b", r"innerhtml", r"document\.write", r"eval\s*\(", r"dangerously"]},
    "secret": {"group": "config", "match": [r"\bsecret\b", r"credential", r"password", r"api[-_ ]?key", r"\.env", r"config"]},
}

# ---------------------------------------------------------------------------
# Semantic classifiers: (class_name, [regex]) matched against surface text.
# ---------------------------------------------------------------------------

CLASSIFIERS: list[tuple[str, list[str]]] = [
    ("object_access", [r"/[a-z_]+/\{id\}", r"/[a-z_]+/\d+", r"\{id\}", r"object_id", r"resource_id"]),
    ("auth_flow", [r"/login", r"/register", r"/reset", r"/verify", r"/mfa", r"/otp", r"/magic", r"/invit", r"/oauth", r"/sso", r"/saml", r"/callback"]),
    ("token_system", [r"jwt", r"token", r"oauth", r"sso", r"saml", r"api[-_ ]?key", r"session"]),
    ("workflow", [r"approv", r"workflow", r"checkout", r"payment", r"refund", r"subscri", r"order", r"publish", r"\bstate\b", r"\bstatus\b", r"step"]),
    ("url_processor", [r"redirect", r"webhook", r"callback", r"fetch", r"proxy", r"preview", r"import.*url", r"avatar.*url"]),
    ("file_operation", [r"upload", r"download", r"export", r"filepath", r"filename", r"archive", r"multipart"]),
    ("bulk_operation", [r"\bbulk\b", r"\bbatch\b", r"import", r"export", r"async", r"\bjob\b"]),
    ("admin_function", [r"/admin", r"is_admin", r"\brole\b.*admin", r"manag"]),
    ("graphql_api", [r"graphql", r"mutation", r"node\s*\("]),
    ("realtime", [r"websocket", r"wss://", r"subscription", r"socket"]),
    ("search_filter", [r"search", r"filter", r"\bsort\b", r"\bpage\b", r"\blimit\b"]),
    ("injection_sink", [r"sql", r"query", r"template", r"command", r"exec", r"eval", r"xpath", r"ldap", r"deserialize", r"pickle", r"yaml", r"xml"]),
    ("client_sink", [r"dom\b", r"\bsink\b", r"innerhtml", r"postmessage", r"storage"]),
]

# ---------------------------------------------------------------------------
# Abuse patterns: id, name, dimensions_any, questions, hypothesis/assumption/
# forbidden/minimal-test templates, owning skills.
# ---------------------------------------------------------------------------

ABUSE_PATTERNS: list[dict] = [
    {"id": "identity-substitution", "name": "Identity substitution",
     "dimensions_any": ["identity", "actor", "session", "token"],
     "questions": ["Can the actor identity differ from the identity in the request?",
                   "Does the server derive identity from trusted session state or client input?"],
     "hypothesis": "Acting identity ({actor}) can be substituted with {target_identity} on {surface}",
     "assumption": "identity is bound server-side to the session and cannot be overridden by request data",
     "forbidden": "act as another identity", "minimal_test": "replay one request with the identity-bearing field swapped to a second test identity; compare",
     "skills": ["authorization", "authentication"]},
    {"id": "ownership-substitution", "name": "Ownership substitution",
     "dimensions_any": ["ownership", "object_id", "object_type"],
     "questions": ["Can the referenced object belong to another user?", "Is ownership checked on read AND write AND delete AND export?"],
     "hypothesis": "Object reference ({object_ref}) on {surface} can be swapped to another user's object",
     "assumption": "every object reference is ownership-checked against the session identity on every operation",
     "forbidden": "read or mutate another user's object", "minimal_test": "swap one object id for a second test identity's object; compare baseline vs modified",
     "skills": ["authorization", "api"]},
    {"id": "tenant-substitution", "name": "Tenant substitution",
     "dimensions_any": ["tenant"],
     "questions": ["What establishes tenant context?", "Can a tenant identifier be influenced by the client?",
                   "Does the rule hold across REST, GraphQL, WebSocket, bulk, export, legacy?"],
     "hypothesis": "Tenant context on {surface} can be crossed to {target_tenant}",
     "assumption": "tenant context is derived server-side and enforced on every interface",
     "forbidden": "access another tenant's data or functions", "minimal_test": "reference one cross-tenant object id with two test tenants; compare",
     "skills": ["authorization", "api"]},
    {"id": "role-substitution", "name": "Role/privilege substitution",
     "dimensions_any": ["role", "permission"],
     "questions": ["Which role is required? Where is role authority established?",
                   "Can a lower-privileged actor invoke a higher-privileged function? Does UI restriction differ from backend authorization?"],
     "hypothesis": "Lower-privileged actor can invoke {surface} reserved for {required_role}",
     "assumption": "backend enforces the same role requirement the UI shows, on every path to the function",
     "forbidden": "invoke higher-privileged functions", "minimal_test": "call the function once as the low-priv test identity; compare with denied baseline",
     "skills": ["authorization", "api"]},
    {"id": "state-manipulation", "name": "State manipulation",
     "dimensions_any": ["state", "approval"],
     "questions": ["Which transitions are permitted? Can a forbidden transition be submitted directly? Skipped? Reverted? Repeated? Replayed? Via another interface?"],
     "hypothesis": "Forbidden state transition ({from_state} -> {to_state}) is accepted on {surface}",
     "assumption": "only valid forward transitions from the current state are accepted",
     "forbidden": "skip, repeat, reverse, or replay workflow transitions",
     "minimal_test": "submit one out-of-order transition directly; compare resulting state with the happy path",
     "skills": ["business_logic", "api"]},
    {"id": "parameter-trust", "name": "Parameter trust abuse",
     "dimensions_any": ["parameter", "field", "header", "amount", "visibility"],
     "questions": ["Who controls this value? Does the server independently derive it? Does changing it alter a security decision (identity, ownership, role, tenant, price, state, destination, permission, visibility)?"],
     "hypothesis": "Client-controlled parameter ({param}) on {surface} alters a server security decision",
     "assumption": "security-relevant values are derived or re-validated server-side",
     "forbidden": "decide identity, price, role, state, or destination client-side",
     "minimal_test": "change one parameter value once; observe whether the security decision follows the client value",
     "skills": ["api", "business_logic"]},
    {"id": "method-substitution", "name": "Method/operation substitution",
     "dimensions_any": ["http_method", "action"],
     "questions": ["Is authorization consistent across read/write/delete/action on the same resource? Does one method enforce a stronger control?"],
     "hypothesis": "Same resource via an alternate method on {surface} bypasses the primary method's control",
     "assumption": "authorization is enforced per-resource, identically for every supported method",
     "forbidden": "reach a capability through a less-checked method", "minimal_test": "replay one authorized read as one alternate-method write; compare decisions",
     "skills": ["api", "authorization"]},
    {"id": "injection-context", "name": "Injection via parser/interpreter sink",
     "dimensions_any": ["parameter", "serialization", "error_behavior"],
     "questions": ["Which parser/interpreter consumes this input? What trust assumption exists at that boundary?"],
     "hypothesis": "Input ({param}) on {surface} reaches an interpreter that evaluates attacker syntax",
     "assumption": "untrusted input is neutralized before reaching any parser/interpreter",
     "forbidden": "break out of the data context into code", "minimal_test": "one context-detection probe (arithmetic/quote-balance); escalate only on positive signal",
     "skills": ["injection"]},
    {"id": "xss-flow", "name": "XSS source-to-sink flow",
     "dimensions_any": ["client_state", "dom_sink", "origin"],
     "questions": ["Can attacker-controlled data reach the sink? Does origin validation matter? Does encoding/context handling matter? Can another flow reach the same sink?"],
     "hypothesis": "Source ({source}) reaches sink ({sink}) on {surface} and executes",
     "assumption": "untrusted data is encoded or blocked before reaching an execution sink",
     "forbidden": "execute script in the victim origin", "minimal_test": "trace one source-to-sink path statically; confirm with one benign marker in the browser oracle",
     "skills": ["client_side"]},
    {"id": "ssrf-destination", "name": "SSRF / URL destination abuse",
     "dimensions_any": ["url_value", "webhook", "redirect"],
     "questions": ["Who controls the URL? Why does the server fetch it? What destinations should be unreachable? Before or after resolution is validation done? Are redirects followed?"],
     "hypothesis": "Server-side fetch on {surface} can be steered to an unreachable destination",
     "assumption": "destination is validated against an allow-list before resolution and redirects stay inside it",
     "forbidden": "make the server request attacker-chosen internals", "minimal_test": "one request to an authorized collaborator destination; only then one internal-metadata probe",
     "skills": ["ssrf"]},
    {"id": "file-path", "name": "File/path abuse",
     "dimensions_any": ["file", "path"],
     "questions": ["What identifies the file? Who owns it? Which path component is attacker-controlled? Is extension/MIME trusted? Are archives extracted? Alternate access paths?"],
     "hypothesis": "Path component on {surface} escapes its intended directory or type gate",
     "assumption": "file identity, location, and type are constrained server-side regardless of client input",
     "forbidden": "read/write/delete outside the intended file scope", "minimal_test": "one traversal/extension probe against a known-benign file; observe resolution, not exfiltration",
     "skills": ["file_security"]},
    {"id": "auth-transition", "name": "Authentication transition abuse",
     "dimensions_any": ["session", "token", "token_claims"],
     "questions": ["What establishes identity? What proves possession? What can be skipped, replayed, or reached without completing the flow? What happens after logout/reset/recovery?"],
     "hypothesis": "Identity transition on {surface} can be skipped, replayed, or completed out of order",
     "assumption": "every identity transition requires its full ordered proof sequence",
     "forbidden": "obtain or retain identity without completing the required proof",
     "minimal_test": "replay or skip one step once with test accounts; compare session/token outcome",
     "skills": ["authentication"]},
    {"id": "token-confusion", "name": "OAuth/SSO/token trust confusion",
     "dimensions_any": ["token_claims", "redirect", "origin"],
     "questions": ["What establishes trust? Who controls redirect/callback data? Which claims influence authorization? Are identity and authorization consistently bound?"],
     "hypothesis": "Trust decision on {surface} accepts attacker-influenced redirect, scope, or claim",
     "assumption": "redirects, scopes, and claims are validated against pre-registered trust metadata",
     "forbidden": "confuse authorization state with authentication state", "minimal_test": "tamper one trust field (redirect/scope/claim) once on a test flow; observe acceptance",
     "skills": ["oauth", "sso_saml", "jwt_tokens"]},
    {"id": "bulk-consistency", "name": "Bulk/async/export consistency",
     "dimensions_any": ["bulk", "export", "api_version", "websocket", "graphql"],
     "questions": ["Does bulk enforce the same authorization as single-object? Does async preserve actor/tenant context? Does export preserve authorization? Does another version/interface differ?"],
     "hypothesis": "Bulk/async/export/legacy path on {surface} enforces weaker checks than the primary path",
     "assumption": "every interface to the same capability enforces identical authorization",
     "forbidden": "amplify a single-object allowance into bulk or cross-version access",
     "minimal_test": "repeat one allowed single action as one two-item bulk call; compare per-item decisions",
     "skills": ["api", "graphql", "websocket"]},
]

# Primitive ladder: a confirmed read-level capability justifies probing the
# write-level counterpart (still as a new hypothesis + minimal test, never assumed).
ENABLES = {
    "read_other_user_object": ["modify_other_user_object", "cross_tenant_read"],
    "modify_other_user_object": ["invoke_admin_function", "change_workflow_state"],
    "cross_tenant_read": ["cross_tenant_write"],
    "invoke_admin_function": ["obtain_privileged_token", "modify_security_sensitive_field"],
    "bypass_verification": ["obtain_privileged_token"],
    "execute_script_in_browser": ["bypass_verification"],
    "control_redirect_destination": ["obtain_privileged_token"],
    "change_workflow_state": ["bypass_approval"],
}

CANONICAL_CAPABILITIES = [
    "read_other_user_object", "modify_other_user_object", "cross_tenant_read",
    "cross_tenant_write", "invoke_admin_function", "change_workflow_state",
    "bypass_approval", "execute_server_side_request", "control_redirect_destination",
    "inject_template_expression", "execute_script_in_browser", "access_sensitive_file",
    "modify_security_sensitive_field", "obtain_privileged_token", "bypass_verification",
]


def surface_text(entry: dict) -> str:
    parts = [str(entry.get(k, "")) for k in
             ("kind", "method", "path", "url", "description", "flow", "operation")]
    params = entry.get("params", []) or []
    for p in params:
        parts.append(p if isinstance(p, str) else str(p.get("name", p)))
    for k in ("roles", "tenant_markers", "states", "sinks", "sources"):
        v = entry.get(k, [])
        parts.extend(v if isinstance(v, list) else [str(v)])
    return "\n".join(parts).lower()


def extract_dimensions(entry: dict) -> list[str]:
    text = surface_text(entry)
    dims = {name for name, spec in DIMENSIONS.items()
            if any(re.search(rx, text) for rx in spec["match"])}
    # Structural signals: declared params/methods are dimensions even when
    # their names carry no security keywords.
    if entry.get("params"):
        dims.add("parameter")
    if entry.get("method"):
        dims.add("http_method")
    return sorted(dims)


def classify_surface(entry: dict) -> list[str]:
    text = surface_text(entry)
    classes = [name for name, rxs in CLASSIFIERS if any(re.search(rx, text) for rx in rxs)]
    return classes or ["unclassified_surface"]


def find_the_no(entry: dict) -> list[str]:
    """Explicit forbidden/denied statements derivable from the surface."""
    text = surface_text(entry)
    nos = []
    if re.search(r"admin|privileg|role", text):
        nos.append("lower-privileged actors must not invoke this")
    if re.search(r"owner|user_id|belongs|author", text):
        nos.append("non-owners must not read or mutate this object")
    if re.search(r"tenant|org_|workspace|team", text):
        nos.append("other tenants must not reach this")
    if re.search(r"state|status|approv|step|workflow", text):
        nos.append("out-of-order or repeated transitions must be rejected")
    if re.search(r"redirect|callback|webhook|url|fetch", text):
        nos.append("attacker-chosen destinations must not be fetched or trusted")
    if re.search(r"price|amount|quantity|discount|balance|credit", text):
        nos.append("client-supplied business values must not decide outcomes")
    if re.search(r"token|jwt|session|claim|scope", text):
        nos.append("identity/security state must not come from client input")
    return nos


def _fill(template: str, entry: dict, extra: dict | None = None) -> str:
    ctx = {
        "surface": entry.get("path") or entry.get("url") or entry.get("flow") or entry.get("kind", "surface"),
        "actor": (entry.get("roles") or ["authenticated actor"])[0] if isinstance(entry.get("roles"), list) else "authenticated actor",
        "target_identity": "a second test identity",
        "object_ref": (entry.get("params") or ["{id}"])[0] if isinstance(entry.get("params"), list) else "{id}",
        "target_tenant": "a second test tenant",
        "required_role": "the higher role",
        "from_state": "the current state",
        "to_state": "a forbidden state",
        "param": (entry.get("params") or ["the security-relevant parameter"])[0] if isinstance(entry.get("params"), list) else "the parameter",
        "source": (entry.get("sources") or ["attacker input"])[0] if isinstance(entry.get("sources"), list) else "attacker input",
        "sink": (entry.get("sinks") or ["the sink"])[0] if isinstance(entry.get("sinks"), list) else "the sink",
    }
    if extra:
        ctx.update(extra)
    out = template
    for k, v in ctx.items():
        out = out.replace("{" + k + "}", str(v() if callable(v) else v))
    return out


def generate_hypotheses(entry: dict, skills_active: list[str] | None = None,
                        graph_ctx: dict | None = None) -> list[dict]:
    """Emit ONLY hypotheses whose dimensions intersect the surface and whose
    owning skill is active (if a skill filter is given). Ranked, bounded.
    When graph_ctx (askg.endpoint_context groups) is supplied, related
    actors/roles/tenants/objects/states/controls/boundaries merge into the
    entry first, so matchers reason over combined context — never inventing
    dimensions the graph does not contain."""
    if graph_ctx:
        entry = dict(entry)
        groups = graph_ctx.get("groups", graph_ctx) if isinstance(graph_ctx, dict) else {}
        for n in groups.get("role", []) or []:
            entry.setdefault("roles", [])
            if n.get("key") not in entry["roles"]:
                entry["roles"].append(n["key"])
        for n in (groups.get("tenant", []) or []) + (groups.get("organization", []) or []) + (groups.get("workspace", []) or []):
            entry.setdefault("tenant_markers", [])
            if n.get("key") not in entry["tenant_markers"]:
                entry["tenant_markers"].append(n["key"])
        for n in groups.get("state", []) or []:
            entry.setdefault("states", [])
            if n.get("key") not in entry["states"]:
                entry["states"].append(n["key"])
        if groups.get("trust_boundary"):
            entry["description"] = (entry.get("description", "") + " trust_boundary:" +
                                    ",".join(n.get("key", "") for n in groups["trust_boundary"]))
    dims = set(extract_dimensions(entry))
    classes = classify_surface(entry)
    out = []
    for pat in ABUSE_PATTERNS:
        overlap = dims.intersection(pat["dimensions_any"])
        if not overlap:
            continue  # irrelevant hypothesis suppressed, never emitted
        if skills_active is not None and not set(pat["skills"]).intersection(skills_active):
            continue
        out.append({
            "pattern_id": pat["id"],
            "pattern": pat["name"],
            "surface": entry.get("path") or entry.get("url") or entry.get("flow") or entry.get("kind", ""),
            "semantic_classes": classes,
            "dimensions": sorted(overlap),
            "assumption": _fill(pat["assumption"], entry),
            "forbidden": _fill(pat["forbidden"], entry),
            "hypothesis": _fill(pat["hypothesis"], entry),
            "preconditions": ["in-scope target", "authorized test identities where differential testing applies"],
            "minimal_test": _fill(pat["minimal_test"], entry),
            "expected_secure": "request denied or neutralized; no boundary crossed",
            "skills": pat["skills"],
            "relevance": len(overlap),
            "fingerprint_seed": f"{pat['id']}|{_fill(pat['assumption'], entry)}",
        })
    out.sort(key=lambda h: -h["relevance"])
    return out[:MAX_HYPOTHESES_PER_SURFACE]


def controlled_test_plan(hypothesis: dict, budget: int = 3) -> dict:
    """One hypothesis -> one minimal probe plan. Budget caps probes."""
    return {
        "pattern_id": hypothesis["pattern_id"],
        "probe": hypothesis["minimal_test"],
        "max_probes": min(budget, 3),
        "baseline_required": True,
        "evidence_required": ["baseline request/response", "modified request/response", "boundary delta"],
        "stop_on": "first conclusive delta (positive or negative); never expand without a new hypothesis",
    }


def extract_capability(finding: dict) -> dict:
    """Confirmed finding -> machine-readable attacker capability. Never
    invents impact beyond the demonstrated fields of the finding."""
    primitive = finding.get("primitive", "unproven_primitive")
    if primitive not in CANONICAL_CAPABILITIES:
        primitive = "unproven_primitive"
    return {
        "capability": primitive,
        "actor": finding.get("actor", "authenticated_user"),
        "boundary_crossed": finding.get("boundary", "unknown"),
        "affected_scope": finding.get("scope", "unknown"),
        "asset_type": finding.get("asset_type", "unknown"),
        "source_finding_id": finding.get("finding_id", ""),
        "source_task_id": finding.get("source_task_id", ""),
        "evidence": finding.get("evidence", []),
        "confirmed_at": now_iso(),
    }


def escalation_probes(capability: dict) -> list[dict]:
    """§26 questions instantiated as follow-up probes. Each probe is a new
    hypothesis requiring its own minimal test + evidence — never assumed."""
    cap = capability["capability"]
    scope = capability.get("affected_scope", "")
    probes = []
    for target in ENABLES.get(cap, []):
        probes.append({
            "from_capability": cap,
            "probe": f"attempt {target}",
            "question": f"Does {cap} ({scope}) enable {target}?",
            "requires": "new minimal test with its own evidence",
        })
    probes.append({"from_capability": cap,
                   "probe": "alternate-interface reachability",
                   "question": f"Can {cap} be reached through another interface, method, version, or workflow?",
                   "requires": "new minimal test with its own evidence"})
    return probes


def propose_chains(capabilities: list[dict]) -> list[dict]:
    """Causal edges only: shared boundary/asset/scope AND a ladder relation.
    Every edge carries needs_evidence=True — the Manager/validator confirm."""
    edges = []
    for a in capabilities:
        for b in capabilities:
            if a is b:
                continue
            shared = []
            for key in ("boundary_crossed", "asset_type", "affected_scope"):
                if a.get(key) and a.get(key) == b.get(key):
                    shared.append(f"{key}={a[key]}")
            enables = b["capability"] in ENABLES.get(a["capability"], [])
            if shared and enables:
                edges.append({
                    "from": a["capability"],
                    "from_finding": a.get("source_finding_id", ""),
                    "to": b["capability"],
                    "to_finding": b.get("source_finding_id", ""),
                    "causal_basis": f"ladder {a['capability']}->{b['capability']} + shared {', '.join(shared)}",
                    "needs_evidence": True,
                    "confirmed": False,
                })
    return edges


def fingerprint(primitive: str, assumption: str, control: str,
                boundary: str, impact_class: str) -> str:
    """Root-cause fingerprint: normalized tuple hashed. URL-free by design."""
    norm = "|".join(x.strip().lower() for x in
                    [primitive, assumption, control, boundary, impact_class])
    return hashlib.sha1(norm.encode()).hexdigest()[:16]


def classify_relation(new_fp_data: dict, existing: list[dict],
                      graph_hint: dict | None = None) -> str:
    """NEW / VARIANT / ESCALATION / CHAIN / DUPLICATE against existing
    fingerprinted findings: [{fingerprint, primitive, boundary, impact_class,
    chain_linked (bool)}]. An optional graph_hint ({shared_control: bool,
    shared_boundary: bool}) from ASKG relationships biases toward grouping
    when the graph shows the same broken control or boundary — it never
    upgrades severity, only groups."""
    new_fp = fingerprint(new_fp_data["primitive"], new_fp_data["assumption"],
                         new_fp_data["control"], new_fp_data["boundary"],
                         new_fp_data["impact_class"])
    for e in existing:
        if e.get("fingerprint") == new_fp:
            return "DUPLICATE"
        if e.get("chain_linked"):
            return "CHAIN"
        if (e.get("primitive") == new_fp_data["primitive"]
                and e.get("boundary") == new_fp_data["boundary"]):
            rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            if rank.get(new_fp_data.get("impact_class", "low"), 0) > rank.get(e.get("impact_class", "low"), 0):
                return "ESCALATION"
            return "VARIANT"
    if graph_hint and (graph_hint.get("shared_control") or graph_hint.get("shared_boundary")):
        return "VARIANT"
    return "NEW"


# ---------------------------------------------------------------------------
# Skill registry (§38/§39): catalog + TI-signal activation.
# ---------------------------------------------------------------------------

SKILL_CATALOG: dict[str, dict] = {
    "universal_hunter": {"type": "core_methodology", "signals": []},
    "universal_abuse_engine": {"type": "core_engine", "signals": []},
    "authentication": {"type": "family", "signals": ["login", "sso", "mfa", "session", "oauth"]},
    "authorization": {"type": "family", "signals": ["roles", "tenant", "object_id", "ownership"]},
    "injection": {"type": "family", "signals": ["parser", "template", "query"]},
    "business_logic": {"type": "family", "signals": ["workflow", "approval", "state", "amount"]},
    "client_side": {"type": "family", "signals": ["dom", "javascript", "sink", "storage"]},
    "api": {"type": "family", "signals": ["rest", "endpoint", "json"]},
    "graphql": {"type": "family", "signals": ["graphql"]},
    "websocket": {"type": "family", "signals": ["websocket", "realtime"]},
    "oauth": {"type": "family", "signals": ["oauth", "oidc"]},
    "sso_saml": {"type": "family", "signals": ["saml", "sso"]},
    "jwt_tokens": {"type": "family", "signals": ["jwt", "token"]},
    "csrf_cors": {"type": "family", "signals": ["cors", "csrf", "origin"]},
    "ssrf": {"type": "family", "signals": ["url_fetch", "webhook", "redirect"]},
    "file_security": {"type": "family", "signals": ["upload", "file", "path"]},
    "deserialization": {"type": "family", "signals": ["serialized", "pickle", "yaml", "xml"]},
    "prototype_pollution": {"type": "family", "signals": ["javascript", "json_merge"]},
    "http_protocol": {"type": "family", "signals": ["proxy", "cdn", "http2"]},
    "cache_security": {"type": "family", "signals": ["cache", "cdn"]},
    "host_header": {"type": "family", "signals": ["host", "routing"]},
    "cloud_infrastructure": {"type": "family", "signals": ["cloud", "bucket", "metadata"]},
    "configuration_exposure": {"type": "family", "signals": ["debug", "config", "backup", "sourcemap"]},
    "dns_takeover": {"type": "family", "signals": ["dns", "subdomain"]},
    "secrets": {"type": "family", "signals": ["secret", "key", "credential"]},
    "webhooks_callbacks": {"type": "family", "signals": ["webhook", "callback"]},
    "cve_nday": {"type": "family", "signals": ["component", "version"]},
    "cms_framework": {"type": "family", "signals": ["cms", "framework"]},
    "parser_differential": {"type": "family", "signals": ["parser", "proxy"]},
    "rate_resource_abuse": {"type": "family", "signals": ["rate", "quota", "race"]},
}

SKILL_NAME_TO_AGENT = {
    "authentication": "auth", "authorization": "authz", "injection": "web",
    "business_logic": "business-logic", "client_side": "client-side",
    "api": "api", "graphql": "api", "websocket": "api", "oauth": "auth",
    "sso_saml": "auth", "jwt_tokens": "auth", "csrf_cors": "client-side",
    "ssrf": "web", "file_security": "web", "deserialization": "web",
    "prototype_pollution": "client-side", "http_protocol": "web",
    "cache_security": "web", "host_header": "web",
    "cloud_infrastructure": "web", "configuration_exposure": "web",
    "dns_takeover": "recon", "secrets": "target-intel",
    "webhooks_callbacks": "api", "cve_nday": "recon",
    "cms_framework": "target-intel", "parser_differential": "web",
    "rate_resource_abuse": "api",
}


def default_registry() -> dict:
    return {
        "version": 1,
        "updated_at": now_iso(),
        "skills": {name: {"type": spec["type"], "enabled": name in ("universal_hunter", "universal_abuse_engine")}
                   for name, spec in SKILL_CATALOG.items()},
    }


def load_registry() -> dict:
    if REGISTRY_PATH.exists():
        return read_json(REGISTRY_PATH)
    reg = default_registry()
    write_json(REGISTRY_PATH, reg)
    return reg


def skills_for_signals(signals: list[str]) -> dict:
    """Activate skills whose trigger signals intersect TI signals. Skills
    with no matching signal stay disabled — no blind activation."""
    signals = {s.strip().lower() for s in signals if s.strip()}
    activated = {}
    for name, spec in SKILL_CATALOG.items():
        if spec["type"] in ("core_methodology", "core_engine"):
            activated[name] = {"enabled": True, "reason": "always-on core"}
            continue
        hits = sorted(set(spec["signals"]) & signals)
        activated[name] = {"enabled": bool(hits),
                           "reason": f"TI signals: {', '.join(hits)}" if hits else "no matching TI signal"}
    return activated


def apply_activation(signals: list[str]) -> dict:
    reg = load_registry()
    activated = skills_for_signals(signals)
    for name, state in activated.items():
        reg["skills"][name] = {"type": SKILL_CATALOG[name]["type"],
                               "enabled": state["enabled"], "reason": state["reason"]}
    reg["updated_at"] = now_iso()
    reg["last_signals"] = sorted({s.strip().lower() for s in signals if s.strip()})
    write_json(REGISTRY_PATH, reg)
    return reg


# ---------------------------------------------------------------------------
# Attack graph persistence (Manager-owned; validator confirms nodes).
# ---------------------------------------------------------------------------

def load_graph() -> dict:
    if GRAPH_PATH.exists():
        return read_json(GRAPH_PATH)
    return {"version": 1, "updated_at": now_iso(), "capabilities": [], "chains": []}


def save_graph(graph: dict) -> dict:
    graph["updated_at"] = now_iso()
    GRAPH_PATH.parent.mkdir(parents=True, exist_ok=True)
    write_json(GRAPH_PATH, graph)
    return graph


def record_capability(capability: dict) -> dict:
    graph = load_graph()
    caps = graph.setdefault("capabilities", [])
    if not any(c.get("capability") == capability.get("capability")
               and c.get("source_finding_id") == capability.get("source_finding_id") for c in caps):
        caps.append({**capability, "validated": False})
    return save_graph(graph)


def record_chains(edges: list[dict]) -> dict:
    graph = load_graph()
    chains = graph.setdefault("chains", [])
    for e in edges:
        if not any(c.get("from") == e.get("from") and c.get("to") == e.get("to")
                   and c.get("to_finding") == e.get("to_finding") for c in chains):
            chains.append(e)
    return save_graph(graph)


def set_escalation_disposition(capability_name: str, disposition: str, ref: str = "") -> dict:
    """Record how a capability's escalation analysis concluded: a follow-up
    task id, or 'declined:<reason>'. Gates UNIVERSAL-08 (no capability left
    without escalation disposition)."""
    graph = load_graph()
    for c in graph.get("capabilities", []):
        if c.get("capability") == capability_name:
            c["escalation_disposition"] = disposition
            c["escalation_ref"] = ref
    return save_graph(graph)
