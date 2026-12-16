use crate::clock::Clock;
use crate::decision::RuleVerdict;
use crate::error::CoreError;
use crate::request::{PolicyContext, ToolRequest};

/// Deterministic security rule evaluated by `PolicyEngine`.
pub trait PolicyRule: Send + Sync {
    /// Unique identifier for this rule, recorded in `RuleHit` and `PolicyDecision`.
    fn id(&self) -> &str;

    /// Evaluates `req` under `ctx` using the injected deterministic `clock`.
    fn evaluate(
        &self,
        req: &ToolRequest,
        ctx: &PolicyContext,
        clock: &dyn Clock,
    ) -> Result<RuleVerdict, CoreError>;

    /// Canonical configuration bytes included in `PolicyEngine::ruleset_digest()`.
    fn config_fingerprint(&self) -> Vec<u8> {
        Vec::new()
    }
}
