use agent_guard_core::CoreError;
use thiserror::Error;

/// Typed errors emitted by `agent-guard-policies`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    #[error("invalid pattern `{pattern}`: {message}")]
    InvalidPattern { pattern: String, message: String },

    #[error("invalid policy configuration: {message}")]
    InvalidConfig { message: String },

    #[error("invalid rule parameter `{parameter}`: {message}")]
    InvalidRuleParameter { parameter: String, message: String },

    #[error("I/O error loading policy source: {message}")]
    Io { message: String },
}

impl From<PolicyError> for CoreError {
    fn from(err: PolicyError) -> Self {
        Self::PolicySource {
            message: err.to_string(),
        }
    }
}
