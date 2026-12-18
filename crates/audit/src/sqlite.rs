use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agent_guard_core::{DecisionKind, ExecutionOutcomeRecord, ExecutionTrace};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::checkpoint::{AuditCheckpoint, DEFAULT_MAX_AUDIT_RECORD_BYTES};
use crate::entry::{
    AuditEntry, AuditOutcomeEntry, AuditRecord, GENESIS_HASH, OUTCOME_RECORD_TYPE, verify_entry,
    verify_outcome_entry,
};
use crate::error::AuditError;
use crate::sink::AuditSink;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS audit_entries (
    sequence         INTEGER PRIMARY KEY NOT NULL CHECK (sequence >= 0),
    prev_hash        TEXT NOT NULL,
    entry_hash       TEXT NOT NULL UNIQUE,
    timestamp_ns     INTEGER NOT NULL,
    request_id       TEXT NOT NULL,
    tool_name        TEXT NOT NULL,
    decision_kind    TEXT NOT NULL,
    canonical_digest TEXT NOT NULL,
    trace_json       TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_entries_no_update
BEFORE UPDATE ON audit_entries
BEGIN
    SELECT RAISE(ABORT, 'audit_entries is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS audit_entries_no_delete
BEFORE DELETE ON audit_entries
BEGIN
    SELECT RAISE(ABORT, 'audit_entries is append-only: DELETE is forbidden');
END;
"#;

struct SqliteCheckpointConfig {
    path: PathBuf,
    hmac_key: Vec<u8>,
}

/// Append-only SQLite `AuditSink` using WAL mode, immutability triggers, and a SHA-256 hash chain.
pub struct SqliteAuditSink {
    conn: Mutex<Connection>,
    path: PathBuf,
    max_record_bytes: usize,
    checkpoint: Option<SqliteCheckpointConfig>,
}

impl std::fmt::Debug for SqliteAuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteAuditSink")
            .field("path", &self.path)
            .field("max_record_bytes", &self.max_record_bytes)
            .finish()
    }
}

impl SqliteAuditSink {
    /// Opens or creates a SQLite audit database at `path`, enables WAL mode and append-only
    /// triggers, and verifies the integrity of any existing hash chain.
    pub fn open(path: impl AsRef<Path>, fsync: bool) -> Result<Self, AuditError> {
        Self::open_with_options(path, fsync, DEFAULT_MAX_AUDIT_RECORD_BYTES)
    }

    /// Opens or creates a SQLite audit database with a custom per-record byte limit.
    pub fn open_with_options(
        path: impl AsRef<Path>,
        fsync: bool,
        max_record_bytes: usize,
    ) -> Result<Self, AuditError> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| AuditError::Io {
                message: format!("failed to create directory `{}`: {e}", parent.display()),
            })?;
        }

        #[cfg(unix)]
        let created_new = !path_ref.exists();

        let conn = Connection::open(path_ref).map_err(|e| AuditError::Io {
            message: format!(
                "failed to open SQLite audit DB `{}`: {e}",
                path_ref.display()
            ),
        })?;

        #[cfg(unix)]
        if created_new && path_ref.exists() {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path_ref, fs::Permissions::from_mode(0o600)).map_err(|e| {
                AuditError::Io {
                    message: format!(
                        "failed to set permissions on SQLite audit DB `{}`: {e}",
                        path_ref.display()
                    ),
                }
            })?;
        }

        let sync_mode = if fsync { "FULL" } else { "NORMAL" };
        let pragma_sql = format!(
            "PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = {sync_mode};"
        );
        conn.execute_batch(&pragma_sql)
            .map_err(|e| AuditError::Io {
                message: format!("failed to configure SQLite pragmas: {e}"),
            })?;

        conn.execute_batch(SCHEMA_SQL).map_err(|e| AuditError::Io {
            message: format!("failed to initialize SQLite audit schema: {e}"),
        })?;

        scan_and_verify_connection_with_limit(&conn, max_record_bytes, |_| Ok(()))?;

        Ok(Self {
            conn: Mutex::new(conn),
            path: path_ref.to_path_buf(),
            max_record_bytes,
            checkpoint: None,
        })
    }

    /// Configures an external HMAC-signed checkpoint file verified on open and updated on every append.
    pub fn with_checkpoint(
        mut self,
        checkpoint_path: impl AsRef<Path>,
        hmac_key: impl Into<Vec<u8>>,
    ) -> Result<Self, AuditError> {
        let path = checkpoint_path.as_ref().to_path_buf();
        let key = hmac_key.into();
        let conn = self.conn.lock().map_err(|_| AuditError::Io {
            message: "SQLite audit sink mutex poisoned".to_owned(),
        })?;
        let (count, head_hash) =
            scan_and_verify_connection_with_limit(&conn, self.max_record_bytes, |_| Ok(()))?;
        drop(conn);

        if path.exists() {
            let cp = AuditCheckpoint::load_and_verify(&path, &key)?;
            cp.verify_against_chain(count, &head_hash)?;
        } else {
            let cp = AuditCheckpoint::sign(count, &head_hash, &key)?;
            cp.write_atomic(&path)?;
        }
        self.checkpoint = Some(SqliteCheckpointConfig {
            path,
            hmac_key: key,
        });
        Ok(self)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Streams and verifies the entire hash chain in `path` in O(1) memory, returning the entry count.
    pub fn verify_file(path: impl AsRef<Path>) -> Result<u64, AuditError> {
        Self::verify_file_with_limit(path, DEFAULT_MAX_AUDIT_RECORD_BYTES)
    }

    /// Streams and verifies a SQLite audit database with a custom per-record byte limit.
    pub fn verify_file_with_limit(
        path: impl AsRef<Path>,
        max_record_bytes: usize,
    ) -> Result<u64, AuditError> {
        let (count, _) =
            scan_and_verify_sqlite_with_limit(path.as_ref(), max_record_bytes, |_| Ok(()))?;
        Ok(count)
    }

    /// Verifies a SQLite audit database against an external HMAC-signed checkpoint.
    pub fn verify_file_with_checkpoint(
        path: impl AsRef<Path>,
        checkpoint_path: impl AsRef<Path>,
        hmac_key: &[u8],
        max_record_bytes: usize,
    ) -> Result<u64, AuditError> {
        let cp = AuditCheckpoint::load_and_verify(checkpoint_path.as_ref(), hmac_key)?;
        let (count, head_hash) =
            scan_and_verify_sqlite_with_limit(path.as_ref(), max_record_bytes, |_| Ok(()))?;
        cp.verify_against_chain(count, &head_hash)?;
        Ok(count)
    }

    /// Streams, verifies, and collects all `AuditEntry` records from a SQLite audit database.
    pub fn read_all(path: impl AsRef<Path>) -> Result<Vec<AuditEntry>, AuditError> {
        let mut entries = Vec::new();
        scan_and_verify_sqlite_with_limit(
            path.as_ref(),
            DEFAULT_MAX_AUDIT_RECORD_BYTES,
            |record| {
                if let AuditRecord::Trace(entry) = record {
                    entries.push(entry.clone());
                }
                Ok(())
            },
        )?;
        Ok(entries)
    }

    /// Streams, verifies, and collects all `AuditRecord` items (traces and outcomes) from a SQLite audit database.
    pub fn read_all_records(path: impl AsRef<Path>) -> Result<Vec<AuditRecord>, AuditError> {
        let mut records = Vec::new();
        scan_and_verify_sqlite_with_limit(
            path.as_ref(),
            DEFAULT_MAX_AUDIT_RECORD_BYTES,
            |record| {
                records.push(record.clone());
                Ok(())
            },
        )?;
        Ok(records)
    }
}

struct SqliteInsertRow {
    sequence: u64,
    prev_hash: String,
    entry_hash: String,
    timestamp_ns: i64,
    request_id: String,
    tool_name: String,
    decision_kind: String,
    canonical_digest: String,
    payload_json: String,
}

impl SqliteAuditSink {
    fn append_row_with<T>(
        &self,
        build: impl FnOnce(u64, String) -> Result<(T, SqliteInsertRow), AuditError>,
    ) -> Result<T, AuditError> {
        let mut conn = self.conn.lock().map_err(|_| AuditError::Io {
            message: "SQLite audit sink mutex poisoned".to_owned(),
        })?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| AuditError::Io {
                message: format!("failed to start SQLite audit transaction: {e}"),
            })?;

        let tail: Option<(i64, String)> = tx
            .query_row(
                "SELECT sequence, entry_hash FROM audit_entries ORDER BY sequence DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| AuditError::Io {
                message: format!("failed to query tail audit entry: {e}"),
            })?;

        let (sequence, prev_hash) = match tail {
            Some((last_seq_i64, last_hash)) => {
                let last_seq =
                    u64::try_from(last_seq_i64).map_err(|_| AuditError::ChainIntegrity {
                        sequence: 0,
                        reason: format!("negative sequence `{last_seq_i64}` in SQLite audit table"),
                    })?;
                let next_seq =
                    last_seq
                        .checked_add(1)
                        .ok_or_else(|| AuditError::ChainIntegrity {
                            sequence: last_seq,
                            reason: "audit sequence overflow".to_owned(),
                        })?;
                (next_seq, last_hash)
            }
            None => (0, GENESIS_HASH.to_owned()),
        };

        let (value, row) = build(sequence, prev_hash)?;
        let seq_i64 = i64::try_from(row.sequence).map_err(|_| AuditError::ChainIntegrity {
            sequence: row.sequence,
            reason: "sequence exceeds SQLite INTEGER range".to_owned(),
        })?;
        if row.payload_json.len() > self.max_record_bytes {
            return Err(AuditError::RecordTooLarge {
                sequence: Some(row.sequence),
                size_bytes: row.payload_json.len(),
                max_bytes: self.max_record_bytes,
            });
        }

        tx.execute(
            "INSERT INTO audit_entries (
                sequence, prev_hash, entry_hash, timestamp_ns,
                request_id, tool_name, decision_kind, canonical_digest, trace_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                seq_i64,
                row.prev_hash,
                row.entry_hash,
                row.timestamp_ns,
                row.request_id,
                row.tool_name,
                row.decision_kind,
                row.canonical_digest,
                row.payload_json,
            ],
        )
        .map_err(|e| AuditError::Io {
            message: format!("failed to insert audit entry {}: {e}", row.sequence),
        })?;

        tx.commit().map_err(|e| AuditError::Io {
            message: format!("failed to commit SQLite audit transaction: {e}"),
        })?;

        if let Some(cp_cfg) = &self.checkpoint {
            let next_count = row.sequence.saturating_add(1);
            let cp = AuditCheckpoint::sign(next_count, &row.entry_hash, &cp_cfg.hmac_key)?;
            cp.write_atomic(&cp_cfg.path)?;
        }

        Ok(value)
    }
}

impl AuditSink for SqliteAuditSink {
    fn append(&self, trace: &ExecutionTrace) -> Result<AuditEntry, AuditError> {
        self.append_row_with(|sequence, prev_hash| {
            let entry = AuditEntry::new(sequence, prev_hash, trace.clone())?;
            let payload_json =
                serde_json::to_string(&entry.trace).map_err(|e| AuditError::Serialization {
                    message: format!("failed to serialize ExecutionTrace for SQLite: {e}"),
                })?;
            let row = SqliteInsertRow {
                sequence: entry.sequence,
                prev_hash: entry.prev_hash.clone(),
                entry_hash: entry.entry_hash.clone(),
                timestamp_ns: entry.trace.timestamp_ns,
                request_id: entry.trace.request.id.as_str().to_owned(),
                tool_name: entry.trace.request.tool_name.clone(),
                decision_kind: decision_kind_str(entry.trace.decision.kind).to_owned(),
                canonical_digest: entry.trace.canonical_digest.clone(),
                payload_json,
            };
            Ok((entry, row))
        })
    }

    fn append_outcome(
        &self,
        outcome: &ExecutionOutcomeRecord,
    ) -> Result<AuditOutcomeEntry, AuditError> {
        self.append_row_with(|sequence, prev_hash| {
            let entry = AuditOutcomeEntry::new(sequence, prev_hash, outcome.clone())?;
            let payload_json =
                serde_json::to_string(&entry.outcome).map_err(|e| AuditError::Serialization {
                    message: format!("failed to serialize ExecutionOutcomeRecord for SQLite: {e}"),
                })?;
            let row = SqliteInsertRow {
                sequence: entry.sequence,
                prev_hash: entry.prev_hash.clone(),
                entry_hash: entry.entry_hash.clone(),
                timestamp_ns: entry.outcome.timestamp_ns,
                request_id: entry.outcome.request_id.as_str().to_owned(),
                tool_name: entry.outcome.tool_name.clone(),
                decision_kind: OUTCOME_RECORD_TYPE.to_owned(),
                canonical_digest: entry.outcome.trace_canonical_digest.clone(),
                payload_json,
            };
            Ok((entry, row))
        })
    }

    fn flush(&self) -> Result<(), AuditError> {
        let conn = self.conn.lock().map_err(|_| AuditError::Io {
            message: "SQLite audit sink mutex poisoned".to_owned(),
        })?;
        conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .map_err(|e| AuditError::Io {
                message: format!("failed to checkpoint SQLite WAL: {e}"),
            })?;
        Ok(())
    }
}

pub(crate) fn scan_and_verify_sqlite_with_limit<F>(
    path: &Path,
    max_record_bytes: usize,
    visitor: F,
) -> Result<(u64, String), AuditError>
where
    F: FnMut(&AuditRecord) -> Result<(), AuditError>,
{
    let conn = Connection::open(path).map_err(|e| AuditError::Io {
        message: format!("failed to open SQLite audit DB `{}`: {e}", path.display()),
    })?;
    conn.execute_batch("PRAGMA busy_timeout = 5000;")
        .map_err(|e| AuditError::Io {
            message: format!("failed to set SQLite busy_timeout: {e}"),
        })?;
    scan_and_verify_connection_with_limit(&conn, max_record_bytes, visitor)
}

fn scan_and_verify_connection_with_limit<F>(
    conn: &Connection,
    max_record_bytes: usize,
    mut visitor: F,
) -> Result<(u64, String), AuditError>
where
    F: FnMut(&AuditRecord) -> Result<(), AuditError>,
{
    let max_i64 = i64::try_from(max_record_bytes).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(
            "SELECT sequence, prev_hash, entry_hash, timestamp_ns, request_id, tool_name, decision_kind, canonical_digest, length(CAST(trace_json AS BLOB)), CASE WHEN length(CAST(trace_json AS BLOB)) <= ?1 THEN trace_json ELSE NULL END FROM audit_entries ORDER BY sequence ASC",
        )
        .map_err(|e| AuditError::Io {
            message: format!("failed to prepare SQLite audit scan query: {e}"),
        })?;

    let mut rows = stmt.query(params![max_i64]).map_err(|e| AuditError::Io {
        message: format!("failed to query SQLite audit entries: {e}"),
    })?;

    let mut expected_seq: u64 = 0;
    let mut expected_prev = GENESIS_HASH.to_owned();

    while let Some(row) = rows.next().map_err(|e| AuditError::Io {
        message: format!("failed to read SQLite audit row: {e}"),
    })? {
        let seq_i64: i64 = row.get(0).map_err(|e| AuditError::Io {
            message: format!("failed to read `sequence` column: {e}"),
        })?;
        let sequence = u64::try_from(seq_i64).map_err(|_| AuditError::ChainIntegrity {
            sequence: expected_seq,
            reason: format!("negative sequence `{seq_i64}` in SQLite audit table"),
        })?;
        let prev_hash: String = row.get(1).map_err(|e| AuditError::Io {
            message: format!("failed to read `prev_hash` column: {e}"),
        })?;
        let entry_hash: String = row.get(2).map_err(|e| AuditError::Io {
            message: format!("failed to read `entry_hash` column: {e}"),
        })?;
        let timestamp_ns: i64 = row.get(3).map_err(|e| AuditError::Io {
            message: format!("failed to read `timestamp_ns` column: {e}"),
        })?;
        let request_id: String = row.get(4).map_err(|e| AuditError::Io {
            message: format!("failed to read `request_id` column: {e}"),
        })?;
        let tool_name: String = row.get(5).map_err(|e| AuditError::Io {
            message: format!("failed to read `tool_name` column: {e}"),
        })?;
        let decision_kind: String = row.get(6).map_err(|e| AuditError::Io {
            message: format!("failed to read `decision_kind` column: {e}"),
        })?;
        let canonical_digest: String = row.get(7).map_err(|e| AuditError::Io {
            message: format!("failed to read `canonical_digest` column: {e}"),
        })?;
        let trace_len_i64: i64 = row.get(8).map_err(|e| AuditError::Io {
            message: format!("failed to read `trace_json` length: {e}"),
        })?;
        let trace_len = usize::try_from(trace_len_i64).unwrap_or(usize::MAX);
        let trace_json_opt: Option<String> = row.get(9).map_err(|e| AuditError::Io {
            message: format!("failed to read `trace_json` column: {e}"),
        })?;
        let Some(trace_json) = trace_json_opt else {
            return Err(AuditError::RecordTooLarge {
                sequence: Some(sequence),
                size_bytes: trace_len,
                max_bytes: max_record_bytes,
            });
        };

        let record = if decision_kind == OUTCOME_RECORD_TYPE {
            let outcome: ExecutionOutcomeRecord =
                serde_json::from_str(&trace_json).map_err(|e| AuditError::Serialization {
                    message: format!("corrupt outcome trace_json at sequence {sequence}: {e}"),
                })?;
            let entry = AuditOutcomeEntry {
                record_type: OUTCOME_RECORD_TYPE.to_owned(),
                sequence,
                prev_hash,
                entry_hash,
                outcome,
            };
            verify_outcome_entry(&entry, expected_seq, &expected_prev)?;

            if timestamp_ns != entry.outcome.timestamp_ns {
                return Err(AuditError::ChainIntegrity {
                    sequence,
                    reason: format!(
                        "SQLite `timestamp_ns` column ({timestamp_ns}) does not match outcome ({})",
                        entry.outcome.timestamp_ns
                    ),
                });
            }
            if request_id != entry.outcome.request_id.as_str() {
                return Err(AuditError::ChainIntegrity {
                    sequence,
                    reason: format!(
                        "SQLite `request_id` column (`{request_id}`) does not match outcome (`{}`)",
                        entry.outcome.request_id.as_str()
                    ),
                });
            }
            if tool_name != entry.outcome.tool_name {
                return Err(AuditError::ChainIntegrity {
                    sequence,
                    reason: format!(
                        "SQLite `tool_name` column (`{tool_name}`) does not match outcome (`{}`)",
                        entry.outcome.tool_name
                    ),
                });
            }
            if canonical_digest != entry.outcome.trace_canonical_digest {
                return Err(AuditError::ChainIntegrity {
                    sequence,
                    reason: format!(
                        "SQLite `canonical_digest` column (`{canonical_digest}`) does not match outcome (`{}`)",
                        entry.outcome.trace_canonical_digest
                    ),
                });
            }

            AuditRecord::Outcome(entry)
        } else {
            let trace: ExecutionTrace =
                serde_json::from_str(&trace_json).map_err(|e| AuditError::Serialization {
                    message: format!("corrupt trace_json at sequence {sequence}: {e}"),
                })?;

            let entry = AuditEntry {
                sequence,
                prev_hash,
                entry_hash,
                trace,
            };

            verify_entry(&entry, expected_seq, &expected_prev)?;

            if timestamp_ns != entry.trace.timestamp_ns {
                return Err(AuditError::ChainIntegrity {
                    sequence,
                    reason: format!(
                        "SQLite `timestamp_ns` column ({timestamp_ns}) does not match trace ({})",
                        entry.trace.timestamp_ns
                    ),
                });
            }
            if request_id != entry.trace.request.id.as_str() {
                return Err(AuditError::ChainIntegrity {
                    sequence,
                    reason: format!(
                        "SQLite `request_id` column (`{request_id}`) does not match trace (`{}`)",
                        entry.trace.request.id.as_str()
                    ),
                });
            }
            if tool_name != entry.trace.request.tool_name {
                return Err(AuditError::ChainIntegrity {
                    sequence,
                    reason: format!(
                        "SQLite `tool_name` column (`{tool_name}`) does not match trace (`{}`)",
                        entry.trace.request.tool_name
                    ),
                });
            }
            let expected_decision_kind = decision_kind_str(entry.trace.decision.kind);
            if decision_kind != expected_decision_kind {
                return Err(AuditError::ChainIntegrity {
                    sequence,
                    reason: format!(
                        "SQLite `decision_kind` column (`{decision_kind}`) does not match trace (`{expected_decision_kind}`)"
                    ),
                });
            }
            if canonical_digest != entry.trace.canonical_digest {
                return Err(AuditError::ChainIntegrity {
                    sequence,
                    reason: format!(
                        "SQLite `canonical_digest` column (`{canonical_digest}`) does not match trace (`{}`)",
                        entry.trace.canonical_digest
                    ),
                });
            }

            AuditRecord::Trace(entry)
        };

        visitor(&record)?;

        expected_prev = record.entry_hash().to_owned();
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| AuditError::ChainIntegrity {
                sequence: expected_seq,
                reason: "audit sequence overflow".to_owned(),
            })?;
    }

    Ok((expected_seq, expected_prev))
}

const fn decision_kind_str(kind: DecisionKind) -> &'static str {
    match kind {
        DecisionKind::Allow => "allow",
        DecisionKind::Deny => "deny",
        DecisionKind::RequireApproval => "require_approval",
    }
}
