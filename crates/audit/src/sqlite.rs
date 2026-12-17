use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agent_guard_core::{DecisionKind, ExecutionTrace};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::entry::{AuditEntry, GENESIS_HASH, verify_entry};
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

/// Append-only SQLite `AuditSink` using WAL mode, immutability triggers, and a SHA-256 hash chain.
#[derive(Debug)]
pub struct SqliteAuditSink {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl SqliteAuditSink {
    /// Opens or creates a SQLite audit database at `path`, enables WAL mode and append-only
    /// triggers, and verifies the integrity of any existing hash chain.
    pub fn open(path: impl AsRef<Path>, fsync: bool) -> Result<Self, AuditError> {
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

        scan_and_verify_connection(&conn, |_| Ok(()))?;

        Ok(Self {
            conn: Mutex::new(conn),
            path: path_ref.to_path_buf(),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Streams and verifies the entire hash chain in `path` in O(1) memory, returning the entry count.
    pub fn verify_file(path: impl AsRef<Path>) -> Result<u64, AuditError> {
        scan_and_verify_sqlite(path.as_ref(), |_| Ok(()))
    }

    /// Streams, verifies, and collects all `AuditEntry` records from a SQLite audit database.
    pub fn read_all(path: impl AsRef<Path>) -> Result<Vec<AuditEntry>, AuditError> {
        let mut entries = Vec::new();
        scan_and_verify_sqlite(path.as_ref(), |entry| {
            entries.push(entry.clone());
            Ok(())
        })?;
        Ok(entries)
    }
}

impl AuditSink for SqliteAuditSink {
    fn append(&self, trace: &ExecutionTrace) -> Result<AuditEntry, AuditError> {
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

        let entry = AuditEntry::new(sequence, prev_hash, trace.clone())?;
        let seq_i64 = i64::try_from(entry.sequence).map_err(|_| AuditError::ChainIntegrity {
            sequence: entry.sequence,
            reason: "sequence exceeds SQLite INTEGER range".to_owned(),
        })?;
        let trace_json =
            serde_json::to_string(&entry.trace).map_err(|e| AuditError::Serialization {
                message: format!("failed to serialize ExecutionTrace for SQLite: {e}"),
            })?;

        tx.execute(
            "INSERT INTO audit_entries (
                sequence, prev_hash, entry_hash, timestamp_ns,
                request_id, tool_name, decision_kind, canonical_digest, trace_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                seq_i64,
                entry.prev_hash,
                entry.entry_hash,
                entry.trace.timestamp_ns,
                entry.trace.request.id.as_str(),
                entry.trace.request.tool_name,
                decision_kind_str(entry.trace.decision.kind),
                entry.trace.canonical_digest,
                trace_json,
            ],
        )
        .map_err(|e| AuditError::Io {
            message: format!("failed to insert audit entry {}: {e}", entry.sequence),
        })?;

        tx.commit().map_err(|e| AuditError::Io {
            message: format!("failed to commit SQLite audit transaction: {e}"),
        })?;

        Ok(entry)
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

pub(crate) fn scan_and_verify_sqlite<F>(path: &Path, visitor: F) -> Result<u64, AuditError>
where
    F: FnMut(&AuditEntry) -> Result<(), AuditError>,
{
    let conn = Connection::open(path).map_err(|e| AuditError::Io {
        message: format!("failed to open SQLite audit DB `{}`: {e}", path.display()),
    })?;
    conn.execute_batch("PRAGMA busy_timeout = 5000;")
        .map_err(|e| AuditError::Io {
            message: format!("failed to set SQLite busy_timeout: {e}"),
        })?;
    scan_and_verify_connection(&conn, visitor)
}

fn scan_and_verify_connection<F>(conn: &Connection, mut visitor: F) -> Result<u64, AuditError>
where
    F: FnMut(&AuditEntry) -> Result<(), AuditError>,
{
    let mut stmt = conn
        .prepare(
            "SELECT sequence, prev_hash, entry_hash, timestamp_ns, request_id, tool_name, decision_kind, canonical_digest, trace_json FROM audit_entries ORDER BY sequence ASC",
        )
        .map_err(|e| AuditError::Io {
            message: format!("failed to prepare SQLite audit scan query: {e}"),
        })?;

    let mut rows = stmt.query([]).map_err(|e| AuditError::Io {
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
        let trace_json: String = row.get(8).map_err(|e| AuditError::Io {
            message: format!("failed to read `trace_json` column: {e}"),
        })?;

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

        visitor(&entry)?;

        expected_prev.clone_from(&entry.entry_hash);
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| AuditError::ChainIntegrity {
                sequence: expected_seq,
                reason: "audit sequence overflow".to_owned(),
            })?;
    }

    Ok(expected_seq)
}

const fn decision_kind_str(kind: DecisionKind) -> &'static str {
    match kind {
        DecisionKind::Allow => "allow",
        DecisionKind::Deny => "deny",
        DecisionKind::RequireApproval => "require_approval",
    }
}
