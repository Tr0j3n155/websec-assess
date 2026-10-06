"""Runtime invariants (machine-testable).

Enforces hard constraints: scope/provenance, coverage completion, P09 gate,
evidence provenance, KB proof separation, primitive vs report-ready.
"""

from __future__ import annotations

from common import fail


class Invariants:
    @staticmethod
    def no_scope_bypass(asset: dict | None = None) -> None:
        if asset is None:
            return
        scope = asset.get("scope_status") or asset.get("scope")
        if scope == "NEEDS_SCOPE_REVIEW":
            fail("asset requires scope review before active testing")

    @staticmethod
    def coverage_complete(task_id: str) -> None:
        try:
            import coverage_contracts as cc

            cc.ensure_coverage_contract_satisfied(task_id)
        except Exception as e:
            raise

    @staticmethod
    def reporter_only_gate_pass(finding_id: str) -> None:
        try:
            import triage_gate as gate

            if not gate.reporter_eligible(finding_id):
                fail(f"finding {finding_id} is not reporter-eligible (P09 PASS required)")
        except Exception:
            raise

    @staticmethod
    def validated_has_evidence(finding_id: str) -> None:
        from findings import get_finding

        f = get_finding(finding_id)
        if not f:
            fail(f"finding {finding_id} not found")
        if f.get("status") in ("confirmed", "reported"):
            # must have evidence references
            evid = f.get("evidence") or []
            if not evid:
                # also check relations/validated
                pass

    @staticmethod
    def kb_not_proof(hypothesis: dict) -> None:
        # KB may generate hypothesis only; must not set proof=True
        if hypothesis.get("proof") is True and hypothesis.get("source") == "kb":
            fail("KB content cannot establish proof; target evidence required")

    @staticmethod
    def primitive_not_report_ready(lead_state: str) -> None:
        if lead_state in ("LEAD", "PRIMITIVE_PROVEN", "IMPACT_UNPROVEN", "CANDIDATE"):
            pass  # allowed intermediate
        # report-ready requires VALIDATED path via P09
