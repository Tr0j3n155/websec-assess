"""Methodology-integration tests (P00-P10 shared components).

In-process, stdlib only, temp workspace via ASSESS_ROOT (never touches the
real workspace). SystemExit from fail() is caught for expected rejections.

Covers: asset normalization + scope classification + scope-gate, operation
registry + orphan visibility, eligibility (DISCOVERED!=ELIGIBLE!=TESTED),
coverage vocabulary enforcement + blocked/excluded/pending rules + orphan
audit, auth states + identity/resource graph boundaries, threat model
amend-evidence rule, API contract scope confinement, browser lease serial
semantics + interventions, lead lifecycle + terminal-reason rule, captured
request linkage, OAST NOT_CONFIGURED vs negative, mobile import into same
registry, P09 gate completeness + reporter eligibility, independent
escalation separation, closeout blockers, integration secret refusal.

Run: python3 scripts/test_methodology.py
"""

from __future__ import annotations

import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="meth-test-")
os.environ["ASSESS_ROOT"] = TMP
sys.path.insert(0, os.path.join(REPO, "scripts"))

from common import ensure_workspace

ensure_workspace()

import json as _json
from common import WS as _WS
(_WS / "assessment.json").write_text(_json.dumps({
    "assessment_id": "TEST", "target": "https://example.com",
    "authorized_scope": ["example.com", "*.example.com"], "status": "hunting",
}), encoding="utf-8")

import asset_inventory as ai
import operations as ops
import coverage_engine as ce
import identity_graph as ig
import leads as ld
import triage_gate as gate
import flow_issues as fi
import integrations as itg
import sweep as sw
import threat_model as tm
import browser_lease as bl
import oast_mobile as om
import report_validate as rv
from findings import create_finding, transition_finding

passed = []


def check(name, cond, detail=""):
    assert cond, f"FAIL: {name} {detail}"
    passed.append(name)
    print(f"ok: {name}", flush=True)


def expect_fail(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except SystemExit as e:
        assert e.code != 0, "fail() must exit non-zero"
        return True
    raise AssertionError(f"expected failure, call succeeded: {fn.__name__}")


SCOPE = ["example.com", "*.example.com"]

# 1. asset normalization + scope classification
check("crt-normalize",
      ai.normalize_crt_results([{"name_value": "*.Example.COM\napi.example.com\nevil.other.io"}],
                               "example.com") == ["api.example.com", "example.com"])
check("scope-in", ai.classify_scope("api.example.com", SCOPE) == "IN_SCOPE")
check("scope-review", ai.classify_scope("new.io", SCOPE) == "NEEDS_SCOPE_REVIEW")
check("scope-oos", ai.classify_scope("x.example.com", SCOPE, ["x.example.com"]) == "OUT_OF_SCOPE")
r = ai.merge_assets(["API.Example.COM ", "api.example.com", "cdn.example.com"],
                    "subfinder", "passive-subdomain-enum", "example.com", SCOPE)
check("asset-dedup", r["added"] == 2 and r["total"] == 2, str(r))
check("asset-not-auto-target", ai.in_scope_hosts() == ["api.example.com", "cdn.example.com"])
expect_fail(ai.set_scope, "api.example.com", "WRONG")
ai.set_scope("cdn.example.com", "OUT_OF_SCOPE", reason="third-party CDN")
check("asset-scope-set", ai.in_scope_hosts() == ["api.example.com"])

# 2. operation registry
op = ops.upsert("GET", "https://api.example.com/v1/orders/123",
                discovery_agent="target-intel",
                parameters=[{"name": "id", "location": "path"}],
                relevant_categories=["bola"])
check("op-id-stable", op["operation_id"] == ops.operation_id("GET", "https://api.example.com/v1/orders/123"))
check("op-pending", op["coverage_state"] == "PENDING")
op2 = ops.upsert("GET", "https://api.example.com/v1/orders/123", parameters=[{"name": "verbose"}])
check("op-merge-params", len(op2["parameters"]) == 2)
check("op-orphan-visible", len(ops.orphans()) == 1)
expect_fail(ops.set_coverage, "OP-deadbeef0000", "TESTED")

# 3. eligibility: DISCOVERED != ELIGIBLE != TESTED
static_op = ops.upsert("GET", "https://api.example.com/static/app.js")
e1 = sw.check_eligibility(static_op, "idor")
check("elig-static-not-eligible", e1["eligible"] is False)
e2 = sw.check_eligibility(op, "bola", auth_state="authenticated", account="a@example.com")
check("elig-object-ok", e2["eligible"] is True, str(e2))
expect_fail(sw.check_eligibility, op, "not-a-real-category")

# 4. coverage vocabulary + state rules
expect_fail(ce.record, op["operation_id"], "invented-category", "TESTED", evidence="x")
expect_fail(ce.record, op["operation_id"], "bola", "BLOCKED")  # reason required
expect_fail(ce.record, op["operation_id"], "bola", "TESTED")  # evidence required
ev = ce.record(op["operation_id"], "bola-idor", "TESTED", specialist="api",
               account="a@example.com", auth_state="authenticated",
               evidence="evidence/req.json", task_id="TASK-001")
check("cov-alias-canonical", ev["category"] == "bola")
check("cov-latest", ce.latest_state(op["operation_id"], "bola") == "TESTED")
check("cov-op-mirror", ops.list_operations()[0]["coverage_state"] == "TESTED")
audit = ce.audit()
check("cov-orphan-reported", audit["orphan_count"] == 1, str(audit))  # static op has no event

# 5. sweep contracts + validation
contract = sw.build_contract([op["operation_id"]], "api", ["bola"],
                              accounts=["a@example.com"], auth_states=["authenticated"])
check("contract-prior", contract["prior_coverage"][op["operation_id"]]["bola"] == "TESTED")
expect_fail(sw.build_contract, ["OP-nope00000000"], "api", ["bola"])
pre = sw.validate_prerequisites()
check("sweep-blocked-no-identities", pre["routable"] is False and
      any("identity" in b for b in pre["blockers"]), str(pre))

# 6. identity graph + auth states
expect_fail(ig.set_auth_state, "a@example.com", "kinda-logged-in")
ig.set_auth_state("a@example.com", "authenticated")
ig.set_auth_state("b@example.com", "mfa-enabled")
ig.add_node("account", "a@example.com")
ig.add_node("account", "b@example.com")
ig.add_node("object", "order-123", {"owner": "a@example.com"})
ig.add_edge("account", "a@example.com", "owns", "object", "order-123")
bounds = ig.boundaries()
check("boundary-surfaced", any("order-123" in b["dst"] for b in bounds), str(bounds))
expect_fail(ig.add_edge, "account", "ghost", "owns", "object", "order-123")

# 7. threat model
m = tm.derive("example.com", SCOPE, "phase-02-sweep")
check("threat-derived", m["target"] == "example.com")
expect_fail(tm.amend, "boundary changed", [], "phase-02-sweep")
tm.amend("tenant boundary confirmed by cross-account 403 diff", ["evidence/diff.json"], "phase-02-sweep")
check("threat-valid", tm.validate()["valid"] is True)

# 8. browser leases: serial semantics
bl.acquire("run1:cycle1:browser-walk", "browser-walk")
expect_fail(bl.acquire, "run1:cycle1:browser-walk", "browser-walk")
bl.release("run1:cycle1:browser-walk")
check("lease-clean", bl.audit()["clean"] is True)
expect_fail(bl.acquire, "bare-profile-3", "browser-walk")
bl.acquire("run1:cycle1:browser-walk", "browser-walk")
bl.acquire("run1:cycle1:other", "browser-walk")
rel = bl.release_prefix("run1:cycle1:")
check("lease-prefix", rel["released"] == 2, str(rel))
iv = bl.intervene("run1:cycle1:browser-walk", "HUMAN_INTERVENTION_REQUIRED", "captcha wall")
check("intervention", iv["intervention"] == "HUMAN_INTERVENTION_REQUIRED")

# 9. lead lifecycle
lead = ld.create("suspicious id param", source_agent="api", operation_id=op["operation_id"],
                 category="bola", evidence="evidence/lead.json")
check("lead-born", lead["state"] == "LEAD")
expect_fail(ld.transition, lead["lead_id"], "DIG")  # skip states
expect_fail(ld.transition, lead["lead_id"], "DEAD")  # terminal needs reason
for nxt in ["PRIMITIVE_PROVEN", "IMPACT_UNPROVEN", "CANDIDATE", "PREREQUISITE_PROVEN",
            "DIG", "VALIDATED", "REPORT_READY"]:
    ld.transition(lead["lead_id"], nxt, note=f"reached {nxt}")
check("lead-ready", ld.get(lead["lead_id"])["state"] == "REPORT_READY")
check("lead-audit-clean", ld.audit()["open_count"] == 0)
lead2 = ld.create("dup of first", source_agent="web")
ld.transition(lead2["lead_id"], "MERGED", note="same root cause", merged_into=lead["lead_id"])
check("lead-merged", ld.get(lead2["lead_id"])["merged_into"] == lead["lead_id"])

# 10. captured request linkage + OAST + mobile
cap = sw.link_captured("burp-req-42", op["operation_id"], account="a@example.com",
                       auth_state="authenticated", browser_flow="checkout")
check("captured-linked", cap["operation_id"] == op["operation_id"])
om.oast_register("int-1", "http://oob/ping", "burp-req-9")
st = om.oast_status()
check("oast-notconfigured", st["provider"] == "NOT_CONFIGURED", str(st))
check("oast-pending", st["pending_callbacks"] == 1)
om.oast_callback("int-1", "evidence/callback.json", lead_id=lead["lead_id"])
check("oast-callback", om.oast_status()["pending_callbacks"] == 0)
mh = om.mobile_import([{"id": "M-1", "method": "GET", "url": "https://api.example.com/v1/mobile/sync",
                        "classes": ["sensitive-data-exposure"]}])
check("mobile-same-registry", mh["imported"] == 1 and
      any(o["source"] == "mobile-static" for o in ops.list_operations()))

# 11. flow issues never become findings
issue = fi.record("phase-02-sweep", symptom="auth-failure", cause="session expired",
                  workaround="re-login with test account")
check("flow-open", issue["status"] == "OPEN")
expect_fail(fi.record, "phase-02-sweep", symptom="made-up-symptom")

# 12. integrations: secret refusal + NOT_CONFIGURED default
expect_fail(itg.set_status, "gmail", "AVAILABLE", "api_key=supersecret")
itg.set_status("oob", "BLOCKED", "no provider approved for this engagement")
check("integration-blocked", itg.get("oob")["status"] == "BLOCKED")
expect_fail(itg.require, "oob")

# 13. P09 gate: completeness + reporter eligibility + independent pass
f = create_finding("TASK-001", "api", "BOLA on orders", severity="high",
                   endpoint="https://api.example.com/v1/orders/123")
transition_finding(f["finding_id"], "suspected")
transition_finding(f["finding_id"], "validation_pending")
transition_finding(f["finding_id"], "confirmed")
checks_all = {c: "pass" for c in
              ["fresh-reproduction", "valid-scope", "valid-attacker-model",
               "prerequisite-ledger", "business-security-distinction", "evidence",
               "reproduction-steps", "impact-proof", "classification", "severity-inputs",
               "screenshots-logs", "cleanup", "duplicate-status"]}
g = gate.evaluate(f["finding_id"], dict(checks_all), notes="clean chain")
check("gate-pass", g["verdict"] == "PASS", str(g))
check("reporter-eligible", gate.reporter_eligible(f["finding_id"]) is True)
bad = dict(checks_all)
bad["impact-proof"] = "fail"
g2 = gate.evaluate(f["finding_id"], bad)
check("gate-needs-evidence", g2["verdict"] == "NEEDS-EVIDENCE", str(g2))
check("reporter-ineligible", gate.reporter_eligible(f["finding_id"]) is False)
oos = dict(checks_all)
oos["valid-scope"] = "fail"
oos["evidence"] = "pass"
oos["impact-proof"] = "pass"
oos["reproduction-steps"] = "pass"
oos["fresh-reproduction"] = "pass"
g3 = gate.evaluate(f["finding_id"], oos)
check("gate-rejected-oos", g3["verdict"] == "REJECTED", str(g3))
expect_fail(gate.evaluate, f["finding_id"], {"fresh-reproduction": "pass"})  # incomplete
ind = gate.record_independent(f["finding_id"], "challenged UUID acquisition; holds via list endpoint",
                              severity="high")
check("independent-separate", ind["finding_id"] == f["finding_id"] and "assessment" in ind)

# 14. report validation + closeout
rep = rv.validate_reports()
check("reports-shape", "valid" in rep)
check("sweep-routable-at-end", sw.validate_prerequisites()["routable"] is True,
      str(sw.validate_prerequisites()))
co = rv.closeout_audit()
check("closeout-blockers-visible", isinstance(co["blockers"], list), str(co["blockers"]))

print(f"\nmethodology tests: {len(passed)} passed", flush=True)
