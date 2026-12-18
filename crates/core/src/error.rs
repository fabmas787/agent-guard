use thiserror::Error;

/// Typed errors emitted by `agent-guard-core`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    #[error("invalid tool request: {reason}")]
    InvalidRequest { reason: String },

    #[error("rule `{rule_id}` evaluation failed: {message}")]
    RuleEvaluation { rule_id: String, message: String },

    #[error("serialization error: {message}")]
    Serialization { message: String },

    #[error("approval digest mismatch: expected `{expected}`, got `{actual}`")]
    ApprovalDigestMismatch { expected: String, actual: String },

    #[error("approval rejected for request `{request_id}`: {reason}")]
    ApprovalRejected { request_id: String, reason: String },

    #[error("approval authentication failed: {reason}")]
    ApprovalAuthenticationFailed { reason: String },

    #[error("policy source error: {message}")]
    PolicySource { message: String },
}
