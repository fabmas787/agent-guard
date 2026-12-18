use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use agent_guard_core::{DecisionKind, ExecutionOutcomeKind};
use serde::{Deserialize, Serialize};

use crate::checkpoint::DEFAULT_MAX_AUDIT_RECORD_BYTES;
use crate::entry::{AuditRecord, GENESIS_HASH};
use crate::error::AuditError;
use crate::jsonl::scan_and_verify_stream_with_limit;

/// Aggregated summary of an audit log, grouping logical operations across trace and outcome events.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuditSummary {
    pub total_events: usize,
    pub authorization_events: usize,
    pub outcome_events: usize,
    pub total_operations: usize,
    pub legacy_operations_without_outcome: usize,
    pub by_tool: BTreeMap<String, usize>,
    pub by_decision: BTreeMap<String, usize>,
    pub by_rule: BTreeMap<String, usize>,
    pub by_outcome: BTreeMap<String, usize>,
}

#[derive(Debug, Clone)]
struct OperationState {
    tool_name: String,
    recorded_outcome: Option<ExecutionOutcomeKind>,
}

type OperationKey = (String, String, String);

struct SummaryAccumulator {
    summary: AuditSummary,
    operations: BTreeMap<OperationKey, OperationState>,
}

impl SummaryAccumulator {
    fn new() -> Self {
        Self {
            summary: AuditSummary::default(),
            operations: BTreeMap::new(),
        }
    }

    fn process_record(&mut self, record: &AuditRecord) {
        self.summary.total_events = self.summary.total_events.saturating_add(1);
        match record {
            AuditRecord::Trace(entry) => {
                self.summary.authorization_events =
                    self.summary.authorization_events.saturating_add(1);
                increment_count(
                    &mut self.summary.by_decision,
                    decision_kind_label(entry.trace.decision.kind),
                );
                if let Some(rule_id) = &entry.trace.decision.deciding_rule_id {
                    increment_count(&mut self.summary.by_rule, rule_id);
                }

                let key = (
                    entry
                        .trace
                        .request
                        .actor
                        .session_id
                        .clone()
                        .unwrap_or_default(),
                    entry.trace.request.id.as_str().to_owned(),
                    entry.trace.canonical_digest.clone(),
                );
                self.operations
                    .entry(key)
                    .or_insert_with(|| OperationState {
                        tool_name: entry.trace.request.tool_name.clone(),
                        recorded_outcome: None,
                    });
            }
            AuditRecord::Outcome(entry) => {
                self.summary.outcome_events = self.summary.outcome_events.saturating_add(1);
                let key = (
                    entry.outcome.session_id.clone().unwrap_or_default(),
                    entry.outcome.request_id.as_str().to_owned(),
                    entry.outcome.trace_canonical_digest.clone(),
                );
                let state = self
                    .operations
                    .entry(key)
                    .or_insert_with(|| OperationState {
                        tool_name: entry.outcome.tool_name.clone(),
                        recorded_outcome: None,
                    });
                state.recorded_outcome = Some(entry.outcome.outcome);
            }
        }
    }

    fn finish(mut self) -> AuditSummary {
        self.summary.total_operations = self.operations.len();
        for op in self.operations.values() {
            increment_count(&mut self.summary.by_tool, &op.tool_name);
            match op.recorded_outcome {
                Some(outcome) => {
                    increment_count(&mut self.summary.by_outcome, outcome_kind_label(outcome));
                }
                None => {
                    self.summary.legacy_operations_without_outcome = self
                        .summary
                        .legacy_operations_without_outcome
                        .saturating_add(1);
                    increment_count(&mut self.summary.by_outcome, "legacy_no_outcome");
                }
            }
        }
        self.summary
    }
}

fn increment_count(map: &mut BTreeMap<String, usize>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        *count = count.saturating_add(1);
    } else {
        map.insert(key.to_owned(), 1);
    }
}

const fn decision_kind_label(kind: DecisionKind) -> &'static str {
    match kind {
        DecisionKind::Allow => "allow",
        DecisionKind::Deny => "deny",
        DecisionKind::RequireApproval => "require_approval",
    }
}

const fn outcome_kind_label(kind: ExecutionOutcomeKind) -> &'static str {
    match kind {
        ExecutionOutcomeKind::Succeeded => "succeeded",
        ExecutionOutcomeKind::JsonRpcError => "json_rpc_error",
        ExecutionOutcomeKind::McpToolError => "mcp_tool_error",
        ExecutionOutcomeKind::Blocked => "blocked",
        ExecutionOutcomeKind::Timeout => "timeout",
        ExecutionOutcomeKind::Cancelled => "cancelled",
        ExecutionOutcomeKind::ChildLost => "child_lost",
        ExecutionOutcomeKind::Unknown => "unknown",
    }
}

/// Summarizes an in-memory slice of `AuditRecord` items.
#[must_use]
pub fn summarize_records(records: &[AuditRecord]) -> AuditSummary {
    let mut acc = SummaryAccumulator::new();
    for record in records {
        acc.process_record(record);
    }
    acc.finish()
}

/// Verifies and summarizes a JSONL audit file in streaming O(1) record memory.
pub fn summarize_jsonl_file(path: impl AsRef<Path>) -> Result<AuditSummary, AuditError> {
    let path_ref = path.as_ref();
    let file = File::open(path_ref).map_err(|e| AuditError::Io {
        message: format!("failed to open `{}`: {e}", path_ref.display()),
    })?;
    let mut acc = SummaryAccumulator::new();
    scan_and_verify_stream_with_limit(
        BufReader::new(file),
        0,
        GENESIS_HASH.to_owned(),
        DEFAULT_MAX_AUDIT_RECORD_BYTES,
        |record| {
            acc.process_record(record);
            Ok(())
        },
    )?;
    Ok(acc.finish())
}

/// Verifies and summarizes a SQLite audit database in streaming O(1) record memory.
#[cfg(feature = "sqlite")]
pub fn summarize_sqlite_file(path: impl AsRef<Path>) -> Result<AuditSummary, AuditError> {
    let mut acc = SummaryAccumulator::new();
    crate::sqlite::scan_and_verify_sqlite_with_limit(
        path.as_ref(),
        DEFAULT_MAX_AUDIT_RECORD_BYTES,
        |record| {
            acc.process_record(record);
            Ok(())
        },
    )?;
    Ok(acc.finish())
}
