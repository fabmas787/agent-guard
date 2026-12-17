use std::collections::{BTreeSet, VecDeque};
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

const MAX_TRACKED_KEYS: usize = 10_000;

struct BoundedKeySet {
    set: BTreeSet<(RequestId, String)>,
    order: VecDeque<(RequestId, String)>,
    max_len: usize,
}

impl BoundedKeySet {
    fn new(max_len: usize) -> Self {
        Self {
            set: BTreeSet::new(),
            order: VecDeque::with_capacity(max_len.min(1024)),
            max_len,
        }
    }

    fn insert(&mut self, key: (RequestId, String)) {
        if self.max_len == 0 || self.set.contains(&key) {
            return;
        }
        while self.set.len() >= self.max_len {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.set.insert(key);
    }

    fn remove(&mut self, key: &(RequestId, String)) -> bool {
        if self.set.remove(key) {
            if let Some(pos) = self.order.iter().rposition(|item| item == key) {
                self.order.remove(pos);
            }
            true
        } else {
            false
        }
    }
}

struct ReplayAccumulator {
    clock: FixedClock,
    pending_approvals: BoundedKeySet,
    recent_allowed: BoundedKeySet,
    total_entries: usize,
    matched: usize,
    drifts: Vec<ReplayDrift>,
}

impl ReplayAccumulator {
    fn new() -> Self {
        Self {
            clock: FixedClock::new(0),
            pending_approvals: BoundedKeySet::new(MAX_TRACKED_KEYS),
            recent_allowed: BoundedKeySet::new(MAX_TRACKED_KEYS),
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
        let key = (
            entry.trace.request.id.clone(),
            entry.trace.canonical_digest.clone(),
        );

        if entry.trace.decision.kind == DecisionKind::Allow
            && entry.trace.decision.reason_code == ReasonCode::ApprovedByHuman
            && self.pending_approvals.remove(&key)
        {
            self.recent_allowed.insert(key);
            self.matched = self.matched.saturating_add(1);
            return Ok(());
        }

        if entry.trace.decision.kind == DecisionKind::Deny
            && entry.trace.decision.reason_code == ReasonCode::ApprovalDeniedOrUnavailable
            && self.pending_approvals.remove(&key)
        {
            self.matched = self.matched.saturating_add(1);
            return Ok(());
        }

        if entry.trace.decision.kind == DecisionKind::Deny
            && entry.trace.decision.reason_code == ReasonCode::RuntimeVerificationBlocked
            && self.recent_allowed.remove(&key)
        {
            self.matched = self.matched.saturating_add(1);
            return Ok(());
        }

        self.clock.set_ns(entry.trace.timestamp_ns);
        let outcome = engine.evaluate(&entry.trace.request, &entry.trace.context, &self.clock)?;

        if outcome.decision == entry.trace.decision
            && outcome.trace.canonical_digest == entry.trace.canonical_digest
        {
            self.matched = self.matched.saturating_add(1);
            match outcome.decision.kind {
                DecisionKind::RequireApproval => {
                    self.pending_approvals.insert(key);
                }
                DecisionKind::Allow => {
                    self.recent_allowed.insert(key);
                }
                DecisionKind::Deny => {}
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

#[cfg(test)]
mod tests {
    use super::BoundedKeySet;
    use agent_guard_core::RequestId;

    #[test]
    fn bounded_key_set_evicts_oldest_and_removes_cleanly() {
        let mut set = BoundedKeySet::new(3);
        let k1 = (RequestId::new("r1"), "d1".to_owned());
        let k2 = (RequestId::new("r2"), "d2".to_owned());
        let k3 = (RequestId::new("r3"), "d3".to_owned());
        let k4 = (RequestId::new("r4"), "d4".to_owned());

        set.insert(k1.clone());
        set.insert(k2.clone());
        set.insert(k3.clone());
        // Duplicate insert must not evict k1.
        set.insert(k2.clone());
        assert_eq!(set.set.len(), 3);
        assert_eq!(set.order.len(), 3);

        // Inserting k4 evicts oldest (k1).
        set.insert(k4.clone());
        assert!(!set.remove(&k1));
        assert_eq!(set.set.len(), 3);
        assert_eq!(set.order.len(), 3);

        // Removing k3 cleans both set and order; inserting k1 does not evict k2.
        assert!(set.remove(&k3));
        assert!(!set.remove(&k3));
        assert_eq!(set.set.len(), 2);
        assert_eq!(set.order.len(), 2);

        set.insert(k1.clone());
        assert_eq!(set.set.len(), 3);
        assert_eq!(set.order.len(), 3);
        assert!(set.remove(&k2));
        assert!(set.remove(&k4));
        assert!(set.remove(&k1));
        assert!(set.set.is_empty());
        assert!(set.order.is_empty());
    }
}
