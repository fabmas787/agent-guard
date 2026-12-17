use agent_guard_core::ExecutionTrace;

use crate::entry::AuditEntry;
use crate::error::AuditError;

/// Append-only sink for persisting `ExecutionTrace` records.
pub trait AuditSink: Send + Sync {
    fn append(&self, trace: &ExecutionTrace) -> Result<AuditEntry, AuditError>;
    fn flush(&self) -> Result<(), AuditError>;
}
