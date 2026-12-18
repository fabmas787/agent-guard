pub mod checkpoint;
pub mod entry;
pub mod error;
pub mod jsonl;
pub mod redaction;
pub mod replay;
pub mod sink;
#[cfg(feature = "sqlite")]
pub mod sqlite;
pub mod summary;

pub use checkpoint::{AuditCheckpoint, DEFAULT_MAX_AUDIT_RECORD_BYTES};
pub use entry::{
    AuditEntry, AuditOutcomeEntry, AuditRecord, GENESIS_HASH, OUTCOME_RECORD_TYPE, verify_chain,
    verify_record_chain,
};
pub use error::AuditError;
pub use jsonl::JsonlAuditSink;
#[cfg(feature = "sqlite")]
pub use redaction::export_redacted_sqlite;
pub use redaction::{
    DiagnosticAuditRecord, REDACTED_EXPORT_KIND, REDACTED_EXPORT_WARNING, REDACTION_VERSION,
    RedactedAuditExport, RedactionConfig, export_redacted_jsonl, redact_json_value,
    redact_secret_text,
};
pub use replay::{ReplayDrift, ReplayEngine, ReplayOptions, ReplayReport};
pub use sink::AuditSink;
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteAuditSink;
#[cfg(feature = "sqlite")]
pub use summary::summarize_sqlite_file;
pub use summary::{AuditSummary, summarize_jsonl_file, summarize_records};
