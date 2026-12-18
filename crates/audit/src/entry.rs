use agent_guard_core::{
    CanonicalJson, ExecutionOutcomeRecord, ExecutionTrace, OUTCOME_SCHEMA_VERSION,
    sha256_canonical_json,
};
use serde::{Deserialize, Serialize};

use crate::error::AuditError;

/// Initial `prev_hash` for sequence `0` in a tamper-evident audit chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Discriminator value for `AuditOutcomeEntry` records in JSONL and SQLite logs.
pub const OUTCOME_RECORD_TYPE: &str = "execution_outcome";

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
        Ok(sha256_canonical_json(&input)?)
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

/// Tamper-evident append-only audit log entry chaining `ExecutionOutcomeRecord` records via SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditOutcomeEntry {
    pub record_type: String,
    pub sequence: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub outcome: ExecutionOutcomeRecord,
}

#[derive(Serialize)]
struct CanonicalOutcomeEntryInput<'a> {
    record_type: &'a str,
    sequence: u64,
    prev_hash: &'a str,
    outcome: CanonicalJson<'a>,
}

impl AuditOutcomeEntry {
    /// Creates a new `AuditOutcomeEntry`, validating schema version and computing `entry_hash`.
    pub fn new(
        sequence: u64,
        prev_hash: String,
        outcome: ExecutionOutcomeRecord,
    ) -> Result<Self, AuditError> {
        if outcome.schema_version != OUTCOME_SCHEMA_VERSION {
            return Err(AuditError::ChainIntegrity {
                sequence,
                reason: format!(
                    "unsupported outcome schema_version {} (expected {OUTCOME_SCHEMA_VERSION})",
                    outcome.schema_version
                ),
            });
        }
        let entry_hash = Self::compute_entry_hash(sequence, &prev_hash, &outcome)?;
        Ok(Self {
            record_type: OUTCOME_RECORD_TYPE.to_owned(),
            sequence,
            prev_hash,
            entry_hash,
            outcome,
        })
    }

    /// Computes the deterministic SHA-256 hash over `(record_type, sequence, prev_hash, canonical(outcome))`.
    pub fn compute_entry_hash(
        sequence: u64,
        prev_hash: &str,
        outcome: &ExecutionOutcomeRecord,
    ) -> Result<String, AuditError> {
        let outcome_val = serde_json::to_value(outcome).map_err(|e| AuditError::Serialization {
            message: format!("failed to serialize ExecutionOutcomeRecord for entry hash: {e}"),
        })?;
        let input = CanonicalOutcomeEntryInput {
            record_type: OUTCOME_RECORD_TYPE,
            sequence,
            prev_hash,
            outcome: CanonicalJson::from_value(&outcome_val),
        };
        Ok(sha256_canonical_json(&input)?)
    }
}

/// Unified record in a tamper-evident audit chain: either a policy trace or an execution outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum AuditRecord {
    Outcome(AuditOutcomeEntry),
    Trace(AuditEntry),
}

impl AuditRecord {
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        match self {
            Self::Trace(e) => e.sequence,
            Self::Outcome(e) => e.sequence,
        }
    }

    #[must_use]
    pub fn prev_hash(&self) -> &str {
        match self {
            Self::Trace(e) => &e.prev_hash,
            Self::Outcome(e) => &e.prev_hash,
        }
    }

    #[must_use]
    pub fn entry_hash(&self) -> &str {
        match self {
            Self::Trace(e) => &e.entry_hash,
            Self::Outcome(e) => &e.entry_hash,
        }
    }

    #[must_use]
    pub const fn timestamp_ns(&self) -> i64 {
        match self {
            Self::Trace(e) => e.trace.timestamp_ns,
            Self::Outcome(e) => e.outcome.timestamp_ns,
        }
    }

    #[must_use]
    pub const fn as_trace(&self) -> Option<&AuditEntry> {
        match self {
            Self::Trace(e) => Some(e),
            Self::Outcome(_) => None,
        }
    }

    #[must_use]
    pub const fn as_outcome(&self) -> Option<&AuditOutcomeEntry> {
        match self {
            Self::Outcome(e) => Some(e),
            Self::Trace(_) => None,
        }
    }
}

/// Verifies a single `AuditOutcomeEntry` against expected `sequence` and `prev_hash`.
pub(crate) fn verify_outcome_entry(
    entry: &AuditOutcomeEntry,
    expected_seq: u64,
    expected_prev: &str,
) -> Result<(), AuditError> {
    if entry.record_type != OUTCOME_RECORD_TYPE {
        return Err(AuditError::ChainIntegrity {
            sequence: entry.sequence,
            reason: format!(
                "invalid outcome record_type `{}` (expected `{OUTCOME_RECORD_TYPE}`)",
                entry.record_type
            ),
        });
    }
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
    if entry.outcome.schema_version != OUTCOME_SCHEMA_VERSION {
        return Err(AuditError::ChainIntegrity {
            sequence: entry.sequence,
            reason: format!(
                "unsupported outcome schema_version {} (expected {OUTCOME_SCHEMA_VERSION})",
                entry.outcome.schema_version
            ),
        });
    }
    let expected_entry_hash =
        AuditOutcomeEntry::compute_entry_hash(entry.sequence, &entry.prev_hash, &entry.outcome)?;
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

/// Verifies a single `AuditRecord` against expected `sequence` and `prev_hash`.
pub(crate) fn verify_record(
    record: &AuditRecord,
    expected_seq: u64,
    expected_prev: &str,
) -> Result<(), AuditError> {
    match record {
        AuditRecord::Trace(entry) => verify_entry(entry, expected_seq, expected_prev),
        AuditRecord::Outcome(entry) => verify_outcome_entry(entry, expected_seq, expected_prev),
    }
}

/// Verifies contiguous sequence numbers, `prev_hash` linkage, digests, and `entry_hash`
/// across an ordered slice of `AuditRecord` items.
pub fn verify_record_chain(records: &[AuditRecord]) -> Result<(), AuditError> {
    let mut expected_prev = GENESIS_HASH.to_owned();
    for (idx, record) in records.iter().enumerate() {
        let expected_seq = u64::try_from(idx).map_err(|_| AuditError::ChainIntegrity {
            sequence: record.sequence(),
            reason: "sequence index overflow".to_owned(),
        })?;
        verify_record(record, expected_seq, &expected_prev)?;
        expected_prev = record.entry_hash().to_owned();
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
