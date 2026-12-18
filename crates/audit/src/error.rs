use agent_guard_core::CoreError;
use thiserror::Error;

/// Typed errors emitted by `agent-guard-audit`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditError {
    #[error("audit I/O error: {message}")]
    Io { message: String },

    #[error("audit serialization error: {message}")]
    Serialization { message: String },

    #[error(transparent)]
    Core(#[from] CoreError),

    #[error("audit chain integrity violation at sequence {sequence}: {reason}")]
    ChainIntegrity { sequence: u64, reason: String },

    #[error(
        "trace canonical digest mismatch at sequence {sequence}: expected `{expected}`, got `{actual}`"
    )]
    TraceDigestMismatch {
        sequence: u64,
        expected: String,
        actual: String,
    },

    #[error("audit record exceeds maximum size ({size_bytes} > {max_bytes} bytes)")]
    RecordTooLarge {
        sequence: Option<u64>,
        size_bytes: usize,
        max_bytes: usize,
    },
}
