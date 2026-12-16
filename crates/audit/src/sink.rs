use std::sync::Mutex;

use agent_guard_core::ExecutionTrace;

use crate::entry::{AuditEntry, GENESIS_HASH};
use crate::error::AuditError;

/// Append-only sink for persisting `ExecutionTrace` records.
pub trait AuditSink: Send + Sync {
    fn append(&self, trace: &ExecutionTrace) -> Result<AuditEntry, AuditError>;
    fn flush(&self) -> Result<(), AuditError>;
}

/// Thread-safe in-memory `AuditSink` primarily useful for deterministic testing and embedding.
#[derive(Debug, Default)]
pub struct InMemoryAuditSink {
    entries: Mutex<Vec<AuditEntry>>,
}

impl InMemoryAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entries(&self) -> Result<Vec<AuditEntry>, AuditError> {
        let guard = self.entries.lock().map_err(|_| AuditError::Io {
            message: "in-memory audit sink mutex poisoned".to_owned(),
        })?;
        Ok(guard.clone())
    }
}

impl AuditSink for InMemoryAuditSink {
    fn append(&self, trace: &ExecutionTrace) -> Result<AuditEntry, AuditError> {
        let mut guard = self.entries.lock().map_err(|_| AuditError::Io {
            message: "in-memory audit sink mutex poisoned".to_owned(),
        })?;

        let (sequence, prev_hash) = match guard.last() {
            Some(last) => (
                last.sequence
                    .checked_add(1)
                    .ok_or_else(|| AuditError::ChainIntegrity {
                        sequence: last.sequence,
                        reason: "audit sequence overflow".to_owned(),
                    })?,
                last.entry_hash.clone(),
            ),
            None => (0, GENESIS_HASH.to_owned()),
        };

        let entry = AuditEntry::new(sequence, prev_hash, trace.clone())?;
        guard.push(entry.clone());
        Ok(entry)
    }

    fn flush(&self) -> Result<(), AuditError> {
        Ok(())
    }
}
