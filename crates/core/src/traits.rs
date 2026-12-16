use crate::clock::Clock;
use crate::error::CoreError;
use crate::permit::{ApprovalChallenge, ApprovalReceipt, ExecutionPermit};
use crate::request::ToolRequest;
use crate::rule::PolicyRule;

/// Pure extension point for loading `PolicyRule` instances (e.g. from local TOML or signed bundles).
pub trait PolicySource: Send + Sync {
    fn load_rules(&self) -> Result<Vec<Box<dyn PolicyRule>>, CoreError>;
}

/// Pure extension point for obtaining explicit human/external approval for a challenge.
pub trait ApprovalProvider: Send + Sync {
    fn request_approval(
        &self,
        challenge: &ApprovalChallenge,
        clock: &dyn Clock,
    ) -> Result<ApprovalReceipt, CoreError>;
}

/// Compile-time guarded side-effect executor that consumes an `ExecutionPermit` by value.
pub trait GuardedExecutor {
    type Output;
    type Error;

    fn execute(
        &self,
        permit: ExecutionPermit,
        req: &ToolRequest,
    ) -> Result<Self::Output, Self::Error>;
}
