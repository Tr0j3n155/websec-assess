# Global Runtime Audit

Global components are installed in ~/.config/opencode/scripts and are loadable from arbitrary directories. Engagement state is isolated via ASSESS_ROOT/workspace.

- identity_manager: GLOBAL (copied)
- auth_state: GLOBAL (copied)
- gmail_workflows: GLOBAL (copied)
- chain_engine: GLOBAL (copied)
- coverage_contracts: GLOBAL (copied)
- lead_to_finding: GLOBAL (copied)
- invariants: GLOBAL (copied)
- global_bridge: GLOBAL (created)

Engagement isolation verified: different ASSESS_ROOT produces independent workspace state.

All existing tests pass; hardening tests pass.
