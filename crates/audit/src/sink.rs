use agent_guard_core::{ExecutionOutcomeRecord, ExecutionTrace};

use crate::entry::{AuditEntry, AuditOutcomeEntry};
use crate::error::AuditError;

/// Append-only sink for persisting `ExecutionTrace` and `ExecutionOutcomeRecord` records.
pub trait AuditSink: Send + Sync {
    fn append(&self, trace: &ExecutionTrace) -> Result<AuditEntry, AuditError>;
    fn append_outcome(
        &self,
        outcome: &ExecutionOutcomeRecord,
    ) -> Result<AuditOutcomeEntry, AuditError>;
    fn flush(&self) -> Result<(), AuditError>;
}
