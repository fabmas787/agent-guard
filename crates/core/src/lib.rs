pub mod clock;
pub mod decision;
pub mod engine;
pub mod error;
pub mod permit;
pub mod request;
pub mod rule;
pub mod trace;
pub mod traits;

pub use clock::{Clock, FixedClock};
pub use decision::{DecisionKind, PolicyDecision, ReasonCode, RuleHit, RuleVerdict};
pub use engine::{EvaluationOutcome, EvaluationStrategy, PolicyEngine};
pub use error::CoreError;
pub use permit::{
    ApprovalChallenge, ApprovalEvidence, ApprovalOutcome, ApprovalReceipt, ApprovalSigner,
    ApprovalVerifier, ExecutionPermit, MIN_HMAC_KEY_BYTES, approval_channel, constant_time_eq,
    hmac_sha256,
};
pub use request::{ActorContext, PolicyContext, RequestId, ToolRequest};
pub use rule::PolicyRule;
pub use trace::{
    CanonicalJson, ExecutionOutcomeKind, ExecutionOutcomeRecord, ExecutionRoute, ExecutionTrace,
    OUTCOME_SCHEMA_VERSION, TRACE_SCHEMA_VERSION, sha256_canonical_json,
};
pub use traits::{ApprovalProvider, GuardedExecutor, PolicySource};
