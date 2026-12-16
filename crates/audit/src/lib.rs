pub mod entry;
pub mod error;
pub mod jsonl;
pub mod replay;
pub mod sink;
#[cfg(feature = "sqlite")]
pub mod sqlite;

pub use entry::{AuditEntry, GENESIS_HASH, verify_chain};
pub use error::AuditError;
pub use jsonl::JsonlAuditSink;
pub use replay::{ReplayDrift, ReplayEngine, ReplayReport};
pub use sink::{AuditSink, InMemoryAuditSink};
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteAuditSink;
