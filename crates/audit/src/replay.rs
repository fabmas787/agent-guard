use std::collections::BTreeSet;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use agent_guard_core::{
    DecisionKind, FixedClock, PolicyDecision, PolicyEngine, ReasonCode, RequestId,
};
use serde::{Deserialize, Serialize};

use crate::entry::{AuditEntry, GENESIS_HASH, verify_chain};
use crate::error::AuditError;
use crate::jsonl::scan_and_verify_stream;

/// Single divergence detected when replaying an `AuditEntry` against a `PolicyEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayDrift {
    pub sequence: u64,
    pub request_id: RequestId,
    pub original_decision: PolicyDecision,
    pub replayed_decision: PolicyDecision,
    pub original_digest: String,
    pub replayed_digest: String,
}

/// Summary report produced by `ReplayEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    pub total_entries: usize,
    pub matched: usize,
    pub drifts: Vec<ReplayDrift>,
}

impl ReplayReport {
    /// Returns `true` when every replayed entry matched its original decision and digest.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.drifts.is_empty() && self.matched == self.total_entries
    }
}

struct ReplayAccumulator {
    clock: FixedClock,
    pending_approvals: BTreeSet<(RequestId, String)>,
    total_entries: usize,
    matched: usize,
    drifts: Vec<ReplayDrift>,
}

impl ReplayAccumulator {
    fn new() -> Self {
        Self {
            clock: FixedClock::new(0),
            pending_approvals: BTreeSet::new(),
            total_entries: 0,
            matched: 0,
            drifts: Vec::new(),
        }
    }

    fn process_entry(
        &mut self,
        engine: &PolicyEngine,
        entry: &AuditEntry,
    ) -> Result<(), AuditError> {
        self.total_entries = self.total_entries.saturating_add(1);

        if entry.trace.decision.kind == DecisionKind::Allow
            && entry.trace.decision.reason_code == ReasonCode::ApprovedByHuman
        {
            let key = (
                entry.trace.request.id.clone(),
                entry.trace.canonical_digest.clone(),
            );
            if self.pending_approvals.remove(&key) {
                self.matched = self.matched.saturating_add(1);
                return Ok(());
            }
        }

        self.clock.set_ns(entry.trace.timestamp_ns);
        let outcome = engine.evaluate(&entry.trace.request, &entry.trace.context, &self.clock)?;

        if outcome.decision == entry.trace.decision
            && outcome.trace.canonical_digest == entry.trace.canonical_digest
        {
            self.matched = self.matched.saturating_add(1);
            if outcome.decision.kind == DecisionKind::RequireApproval {
                self.pending_approvals.insert((
                    entry.trace.request.id.clone(),
                    entry.trace.canonical_digest.clone(),
                ));
            }
        } else {
            self.drifts.push(ReplayDrift {
                sequence: entry.sequence,
                request_id: entry.trace.request.id.clone(),
                original_decision: entry.trace.decision.clone(),
                replayed_decision: outcome.decision,
                original_digest: entry.trace.canonical_digest.clone(),
                replayed_digest: outcome.trace.canonical_digest,
            });
        }

        Ok(())
    }

    fn into_report(self) -> ReplayReport {
        ReplayReport {
            total_entries: self.total_entries,
            matched: self.matched,
            drifts: self.drifts,
        }
    }
}

/// Deterministic replay engine verifying historical audit traces against a `PolicyEngine`.
pub struct ReplayEngine;

impl ReplayEngine {
    /// Verifies the hash chain of `entries` and replays each trace deterministically
    /// using a `FixedClock` reconstructed from each entry's historical `timestamp_ns`.
    pub fn replay_entries(
        engine: &PolicyEngine,
        entries: &[AuditEntry],
    ) -> Result<ReplayReport, AuditError> {
        verify_chain(entries)?;
        let mut acc = ReplayAccumulator::new();
        for entry in entries {
            acc.process_entry(engine, entry)?;
        }
        Ok(acc.into_report())
    }

    /// Streams a JSONL audit file in O(1) memory, verifies integrity, and replays entries.
    pub fn replay_jsonl_file(
        engine: &PolicyEngine,
        path: impl AsRef<Path>,
    ) -> Result<ReplayReport, AuditError> {
        let path_ref = path.as_ref();
        let file = File::open(path_ref).map_err(|e| AuditError::Io {
            message: format!("failed to open `{}`: {e}", path_ref.display()),
        })?;
        let mut acc = ReplayAccumulator::new();
        scan_and_verify_stream(BufReader::new(file), 0, GENESIS_HASH.to_owned(), |entry| {
            acc.process_entry(engine, entry)
        })?;
        Ok(acc.into_report())
    }

    /// Streams a SQLite audit database in O(1) memory, verifies integrity, and replays entries.
    #[cfg(feature = "sqlite")]
    pub fn replay_sqlite_file(
        engine: &PolicyEngine,
        path: impl AsRef<Path>,
    ) -> Result<ReplayReport, AuditError> {
        let mut acc = ReplayAccumulator::new();
        crate::sqlite::scan_and_verify_sqlite(path.as_ref(), |entry| {
            acc.process_entry(engine, entry)
        })?;
        Ok(acc.into_report())
    }
}
