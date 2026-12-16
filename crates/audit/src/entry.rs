use agent_guard_core::{CanonicalJson, ExecutionTrace};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::AuditError;

/// Initial `prev_hash` for sequence `0` in a tamper-evident audit chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Tamper-evident append-only audit log entry chaining `ExecutionTrace` records via SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub sequence: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub trace: ExecutionTrace,
}

#[derive(Serialize)]
struct CanonicalEntryInput<'a> {
    sequence: u64,
    prev_hash: &'a str,
    trace: CanonicalJson<'a>,
}

impl AuditEntry {
    /// Creates a new `AuditEntry`, verifying `trace.canonical_digest` and computing `entry_hash`.
    pub fn new(
        sequence: u64,
        prev_hash: String,
        trace: ExecutionTrace,
    ) -> Result<Self, AuditError> {
        let expected_trace_digest =
            ExecutionTrace::compute_canonical_digest(&trace.request, &trace.context)?;
        if trace.canonical_digest != expected_trace_digest {
            return Err(AuditError::TraceDigestMismatch {
                sequence,
                expected: expected_trace_digest,
                actual: trace.canonical_digest,
            });
        }

        let entry_hash = Self::compute_entry_hash(sequence, &prev_hash, &trace)?;
        Ok(Self {
            sequence,
            prev_hash,
            entry_hash,
            trace,
        })
    }

    /// Computes the deterministic SHA-256 hash over `(sequence, prev_hash, canonical(trace))`.
    pub fn compute_entry_hash(
        sequence: u64,
        prev_hash: &str,
        trace: &ExecutionTrace,
    ) -> Result<String, AuditError> {
        let trace_val = serde_json::to_value(trace).map_err(|e| AuditError::Serialization {
            message: format!("failed to serialize ExecutionTrace for entry hash: {e}"),
        })?;
        let input = CanonicalEntryInput {
            sequence,
            prev_hash,
            trace: CanonicalJson::from_value(&trace_val),
        };
        let bytes = serde_json::to_vec(&input).map_err(|e| AuditError::Serialization {
            message: format!("failed to encode canonical AuditEntry: {e}"),
        })?;

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Ok(hex::encode(hasher.finalize()))
    }
}

/// Verifies a single `AuditEntry` against expected `sequence` and `prev_hash`.
pub(crate) fn verify_entry(
    entry: &AuditEntry,
    expected_seq: u64,
    expected_prev: &str,
) -> Result<(), AuditError> {
    if entry.sequence != expected_seq {
        return Err(AuditError::ChainIntegrity {
            sequence: entry.sequence,
            reason: format!("expected sequence {expected_seq}, found {}", entry.sequence),
        });
    }

    if entry.prev_hash != expected_prev {
        return Err(AuditError::ChainIntegrity {
            sequence: entry.sequence,
            reason: format!(
                "prev_hash mismatch: expected `{expected_prev}`, found `{}`",
                entry.prev_hash
            ),
        });
    }

    let expected_trace_digest =
        ExecutionTrace::compute_canonical_digest(&entry.trace.request, &entry.trace.context)?;
    if entry.trace.canonical_digest != expected_trace_digest {
        return Err(AuditError::TraceDigestMismatch {
            sequence: entry.sequence,
            expected: expected_trace_digest,
            actual: entry.trace.canonical_digest.clone(),
        });
    }

    let expected_entry_hash =
        AuditEntry::compute_entry_hash(entry.sequence, &entry.prev_hash, &entry.trace)?;
    if entry.entry_hash != expected_entry_hash {
        return Err(AuditError::ChainIntegrity {
            sequence: entry.sequence,
            reason: format!(
                "entry_hash mismatch: expected `{expected_entry_hash}`, found `{}`",
                entry.entry_hash
            ),
        });
    }

    Ok(())
}

/// Verifies contiguous sequence numbers, `prev_hash` linkage, trace digests, and `entry_hash`
/// across an ordered slice of `AuditEntry` records.
pub fn verify_chain(entries: &[AuditEntry]) -> Result<(), AuditError> {
    let mut expected_prev = GENESIS_HASH.to_owned();
    for (idx, entry) in entries.iter().enumerate() {
        let expected_seq = u64::try_from(idx).map_err(|_| AuditError::ChainIntegrity {
            sequence: entry.sequence,
            reason: "sequence index overflow".to_owned(),
        })?;
        verify_entry(entry, expected_seq, &expected_prev)?;
        expected_prev.clone_from(&entry.entry_hash);
    }
    Ok(())
}
