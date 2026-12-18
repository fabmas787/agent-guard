use std::collections::{BTreeSet, VecDeque};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use agent_guard_core::{
    DecisionKind, FixedClock, OUTCOME_SCHEMA_VERSION, PolicyDecision, PolicyEngine, ReasonCode,
    RequestId,
};
use serde::{Deserialize, Serialize};

use crate::checkpoint::{AuditCheckpoint, DEFAULT_MAX_AUDIT_RECORD_BYTES};
use crate::entry::{
    AuditEntry, AuditOutcomeEntry, AuditRecord, GENESIS_HASH, OUTCOME_RECORD_TYPE, verify_chain,
    verify_record_chain,
};
use crate::error::AuditError;
use crate::jsonl::scan_and_verify_stream_with_limit;

/// Options controlling bounded record sizes and external checkpoint verification during replay.
#[derive(Debug, Clone)]
pub struct ReplayOptions {
    pub max_record_bytes: usize,
    pub checkpoint: Option<(PathBuf, Vec<u8>)>,
}

impl Default for ReplayOptions {
    fn default() -> Self {
        Self {
            max_record_bytes: DEFAULT_MAX_AUDIT_RECORD_BYTES,
            checkpoint: None,
        }
    }
}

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
    #[serde(default)]
    pub outcome_entries: usize,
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

struct BoundedStringSet {
    set: BTreeSet<String>,
    order: VecDeque<String>,
    max_len: usize,
}

impl BoundedStringSet {
    fn new(max_len: usize) -> Self {
        Self {
            set: BTreeSet::new(),
            order: VecDeque::with_capacity(max_len.min(1024)),
            max_len,
        }
    }

    fn contains(&self, key: &str) -> bool {
        self.set.contains(key)
    }

    fn insert(&mut self, key: String) {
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
}

struct ReplayAccumulator {
    clock: FixedClock,
    pending_approvals: BoundedKeySet,
    recent_allowed: BoundedKeySet,
    consumed_challenges: BoundedStringSet,
    total_entries: usize,
    matched: usize,
    outcome_entries: usize,
    drifts: Vec<ReplayDrift>,
}

impl ReplayAccumulator {
    fn new() -> Self {
        Self {
            clock: FixedClock::new(0),
            pending_approvals: BoundedKeySet::new(MAX_TRACKED_KEYS),
            recent_allowed: BoundedKeySet::new(MAX_TRACKED_KEYS),
            consumed_challenges: BoundedStringSet::new(MAX_TRACKED_KEYS),
            total_entries: 0,
            matched: 0,
            outcome_entries: 0,
            drifts: Vec::new(),
        }
    }

    fn process_record(
        &mut self,
        engine: &PolicyEngine,
        record: &AuditRecord,
    ) -> Result<(), AuditError> {
        match record {
            AuditRecord::Trace(entry) => self.process_entry(engine, entry),
            AuditRecord::Outcome(entry) => self.process_outcome_entry(entry),
        }
    }

    fn process_outcome_entry(&mut self, entry: &AuditOutcomeEntry) -> Result<(), AuditError> {
        if entry.record_type != OUTCOME_RECORD_TYPE {
            return Err(AuditError::ChainIntegrity {
                sequence: entry.sequence,
                reason: format!(
                    "invalid outcome record_type `{}` (expected `{OUTCOME_RECORD_TYPE}`)",
                    entry.record_type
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
        self.outcome_entries = self.outcome_entries.saturating_add(1);
        Ok(())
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
        {
            if let Ok(evidence) = engine.verify_approval_trace(&entry.trace)
                && !self.consumed_challenges.contains(&evidence.challenge_id)
                && self.pending_approvals.remove(&key)
            {
                self.consumed_challenges
                    .insert(evidence.challenge_id.clone());
                self.recent_allowed.insert(key);
                self.matched = self.matched.saturating_add(1);
                return Ok(());
            }

            // Unauthenticated, replayed, or orphaned human approval falls through to drift.
            self.clock.set_ns(entry.trace.timestamp_ns);
            let outcome =
                engine.evaluate(&entry.trace.request, &entry.trace.context, &self.clock)?;
            self.drifts.push(ReplayDrift {
                sequence: entry.sequence,
                request_id: entry.trace.request.id.clone(),
                original_decision: entry.trace.decision.clone(),
                replayed_decision: outcome.decision,
                original_digest: entry.trace.canonical_digest.clone(),
                replayed_digest: outcome.trace.canonical_digest,
            });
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
            outcome_entries: self.outcome_entries,
            drifts: self.drifts,
        }
    }
}

struct HydrationAccumulator {
    clock: FixedClock,
    pending_approvals: BoundedKeySet,
    recent_allowed: BoundedKeySet,
    hydrated_traces: usize,
}

impl HydrationAccumulator {
    fn new() -> Self {
        Self {
            clock: FixedClock::new(0),
            pending_approvals: BoundedKeySet::new(MAX_TRACKED_KEYS),
            recent_allowed: BoundedKeySet::new(MAX_TRACKED_KEYS),
            hydrated_traces: 0,
        }
    }

    fn process_record(
        &mut self,
        engine: &PolicyEngine,
        record: &AuditRecord,
    ) -> Result<(), AuditError> {
        match record {
            AuditRecord::Trace(entry) => self.process_entry(engine, entry),
            AuditRecord::Outcome(_) => Ok(()),
        }
    }

    fn process_entry(
        &mut self,
        engine: &PolicyEngine,
        entry: &AuditEntry,
    ) -> Result<(), AuditError> {
        let key = (
            entry.trace.request.id.clone(),
            entry.trace.canonical_digest.clone(),
        );

        // Skip synthetic follow-up traces paired with a prior evaluation so stateful
        // rules like RateBudgetRule are never double-counted (even if historical runs
        // used ephemeral approval keys).
        if entry.trace.decision.kind == DecisionKind::Allow
            && entry.trace.decision.reason_code == ReasonCode::ApprovedByHuman
            && self.pending_approvals.remove(&key)
        {
            self.recent_allowed.insert(key);
            return Ok(());
        }
        if entry.trace.decision.kind == DecisionKind::Deny
            && entry.trace.decision.reason_code == ReasonCode::ApprovalDeniedOrUnavailable
            && self.pending_approvals.remove(&key)
        {
            return Ok(());
        }
        if entry.trace.decision.kind == DecisionKind::Deny
            && entry.trace.decision.reason_code == ReasonCode::RuntimeVerificationBlocked
            && self.recent_allowed.remove(&key)
        {
            return Ok(());
        }

        self.clock.set_ns(entry.trace.timestamp_ns);
        let _ = engine.evaluate(&entry.trace.request, &entry.trace.context, &self.clock)?;
        self.hydrated_traces = self.hydrated_traces.saturating_add(1);
        match entry.trace.decision.kind {
            DecisionKind::RequireApproval => {
                self.pending_approvals.insert(key);
            }
            DecisionKind::Allow => {
                self.recent_allowed.insert(key);
            }
            DecisionKind::Deny => {}
        }
        Ok(())
    }
}

fn reject_if_redacted_export_header(file: &mut File) -> Result<(), AuditError> {
    let mut header = [0u8; 2048];
    let n = file.read(&mut header).map_err(|e| AuditError::Io {
        message: format!("failed to inspect audit file header: {e}"),
    })?;
    file.seek(SeekFrom::Start(0)).map_err(|e| AuditError::Io {
        message: format!("failed to rewind audit file: {e}"),
    })?;
    if let Some(prefix) = header.get(..n) {
        let text = String::from_utf8_lossy(prefix);
        if text.contains("\"export_kind\"")
            || text.contains("\"replayable\": false")
            || text.contains("\"replayable\":false")
        {
            return Err(AuditError::Serialization {
                message: "cannot replay redacted diagnostic audit export (replayable=false)"
                    .to_owned(),
            });
        }
    }
    Ok(())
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

    /// Verifies the hash chain of mixed `AuditRecord` items (traces and outcomes) and replays
    /// trace entries deterministically without re-evaluating outcome entries.
    pub fn replay_records(
        engine: &PolicyEngine,
        records: &[AuditRecord],
    ) -> Result<ReplayReport, AuditError> {
        verify_record_chain(records)?;
        let mut acc = ReplayAccumulator::new();
        for record in records {
            acc.process_record(engine, record)?;
        }
        Ok(acc.into_report())
    }

    /// Streams a JSONL audit file in O(1) memory, verifies integrity, and replays entries.
    pub fn replay_jsonl_file(
        engine: &PolicyEngine,
        path: impl AsRef<Path>,
    ) -> Result<ReplayReport, AuditError> {
        Self::replay_jsonl_file_with_options(engine, path, &ReplayOptions::default())
    }

    /// Streams a JSONL audit file with explicit record-size limits and optional checkpoint verification.
    pub fn replay_jsonl_file_with_options(
        engine: &PolicyEngine,
        path: impl AsRef<Path>,
        options: &ReplayOptions,
    ) -> Result<ReplayReport, AuditError> {
        let checkpoint = match &options.checkpoint {
            Some((cp_path, key)) => Some(AuditCheckpoint::load_and_verify(cp_path, key)?),
            None => None,
        };
        let path_ref = path.as_ref();
        let mut file = File::open(path_ref).map_err(|e| AuditError::Io {
            message: format!("failed to open `{}`: {e}", path_ref.display()),
        })?;
        reject_if_redacted_export_header(&mut file)?;
        let mut acc = ReplayAccumulator::new();
        let (next_seq, head_hash, _) = scan_and_verify_stream_with_limit(
            BufReader::new(file),
            0,
            GENESIS_HASH.to_owned(),
            options.max_record_bytes,
            |record| acc.process_record(engine, record),
        )?;
        if let Some(cp) = checkpoint {
            cp.verify_against_chain(next_seq, &head_hash)?;
        }
        Ok(acc.into_report())
    }

    /// Streams a SQLite audit database in O(1) memory, verifies integrity, and replays entries.
    #[cfg(feature = "sqlite")]
    pub fn replay_sqlite_file(
        engine: &PolicyEngine,
        path: impl AsRef<Path>,
    ) -> Result<ReplayReport, AuditError> {
        Self::replay_sqlite_file_with_options(engine, path, &ReplayOptions::default())
    }

    /// Streams a SQLite audit database with explicit record-size limits and optional checkpoint verification.
    #[cfg(feature = "sqlite")]
    pub fn replay_sqlite_file_with_options(
        engine: &PolicyEngine,
        path: impl AsRef<Path>,
        options: &ReplayOptions,
    ) -> Result<ReplayReport, AuditError> {
        let checkpoint = match &options.checkpoint {
            Some((cp_path, key)) => Some(AuditCheckpoint::load_and_verify(cp_path, key)?),
            None => None,
        };
        let mut acc = ReplayAccumulator::new();
        let (count, head_hash) = crate::sqlite::scan_and_verify_sqlite_with_limit(
            path.as_ref(),
            options.max_record_bytes,
            |record| acc.process_record(engine, record),
        )?;
        if let Some(cp) = checkpoint {
            cp.verify_against_chain(count, &head_hash)?;
        }
        Ok(acc.into_report())
    }

    /// Replays verified primary traces from an existing JSONL audit log into `engine`
    /// so stateful rules (such as `RateBudgetRule`) resume with durable state across restarts.
    pub fn hydrate_engine_from_jsonl(
        engine: &PolicyEngine,
        path: impl AsRef<Path>,
        max_record_bytes: usize,
    ) -> Result<usize, AuditError> {
        let path_ref = path.as_ref();
        if !path_ref.exists() {
            return Ok(0);
        }
        let meta = std::fs::metadata(path_ref).map_err(|e| AuditError::Io {
            message: format!("failed to stat `{}`: {e}", path_ref.display()),
        })?;
        if meta.len() == 0 {
            return Ok(0);
        }
        let mut file = File::open(path_ref).map_err(|e| AuditError::Io {
            message: format!("failed to open `{}`: {e}", path_ref.display()),
        })?;
        reject_if_redacted_export_header(&mut file)?;
        let mut acc = HydrationAccumulator::new();
        scan_and_verify_stream_with_limit(
            BufReader::new(file),
            0,
            GENESIS_HASH.to_owned(),
            max_record_bytes,
            |record| acc.process_record(engine, record),
        )?;
        Ok(acc.hydrated_traces)
    }

    /// Replays verified primary traces from an existing SQLite audit DB into `engine`
    /// so stateful rules (such as `RateBudgetRule`) resume with durable state across restarts.
    #[cfg(feature = "sqlite")]
    pub fn hydrate_engine_from_sqlite(
        engine: &PolicyEngine,
        path: impl AsRef<Path>,
        max_record_bytes: usize,
    ) -> Result<usize, AuditError> {
        let path_ref = path.as_ref();
        if !path_ref.exists() {
            return Ok(0);
        }
        let mut acc = HydrationAccumulator::new();
        crate::sqlite::scan_and_verify_sqlite_with_limit(path_ref, max_record_bytes, |record| {
            acc.process_record(engine, record)
        })?;
        Ok(acc.hydrated_traces)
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
