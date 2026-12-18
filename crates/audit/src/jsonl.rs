use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agent_guard_core::{ExecutionOutcomeRecord, ExecutionTrace};

use crate::checkpoint::{AuditCheckpoint, DEFAULT_MAX_AUDIT_RECORD_BYTES};
use crate::entry::{AuditEntry, AuditOutcomeEntry, AuditRecord, GENESIS_HASH, verify_record};
use crate::error::AuditError;
use crate::sink::AuditSink;

struct FileLockGuard(File);

impl FileLockGuard {
    fn lock(file: &File) -> Result<Self, AuditError> {
        let cloned = file.try_clone().map_err(|e| AuditError::Io {
            message: format!("failed to clone audit file handle for locking: {e}"),
        })?;
        cloned.lock().map_err(|e| AuditError::Io {
            message: format!("failed to acquire exclusive lock on audit file: {e}"),
        })?;
        Ok(Self(cloned))
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn read_bounded_audit_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    sequence_hint: Option<u64>,
) -> Result<Option<String>, AuditError> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf().map_err(|e| AuditError::Io {
            message: format!("failed to read audit line: {e}"),
        })?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let line = String::from_utf8(buf).map_err(|e| AuditError::Serialization {
                message: format!("invalid UTF-8 in audit line: {e}"),
            })?;
            return Ok(Some(line));
        }

        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let next_len = buf.len().saturating_add(pos);
            if next_len > max_bytes {
                return Err(AuditError::RecordTooLarge {
                    sequence: sequence_hint,
                    size_bytes: next_len,
                    max_bytes,
                });
            }
            if let Some(slice) = avail.get(..pos) {
                buf.extend_from_slice(slice);
            }
            reader.consume(pos.saturating_add(1));
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let line = String::from_utf8(buf).map_err(|e| AuditError::Serialization {
                message: format!("invalid UTF-8 in audit line: {e}"),
            })?;
            return Ok(Some(line));
        }

        let next_len = buf.len().saturating_add(avail.len());
        if next_len > max_bytes {
            return Err(AuditError::RecordTooLarge {
                sequence: sequence_hint,
                size_bytes: next_len,
                max_bytes,
            });
        }
        buf.extend_from_slice(avail);
        let avail_len = avail.len();
        reader.consume(avail_len);
    }
}

fn is_redacted_export_json(line: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    val.get("export_kind").is_some()
        || val.get("replayable") == Some(&serde_json::Value::Bool(false))
}

/// Streams a JSONL reader with an explicit per-record byte limit before allocation.
pub(crate) fn scan_and_verify_stream_with_limit<R: BufRead>(
    mut reader: R,
    start_seq: u64,
    start_prev: String,
    max_record_bytes: usize,
    mut on_record: impl FnMut(&AuditRecord) -> Result<(), AuditError>,
) -> Result<(u64, String, usize), AuditError> {
    let mut expected_seq = start_seq;
    let mut expected_prev = start_prev;
    let mut count = 0usize;
    let mut line_idx = 0usize;

    while let Some(line) =
        read_bounded_audit_line(&mut reader, max_record_bytes, Some(expected_seq))?
    {
        line_idx = line_idx.saturating_add(1);
        if line.trim().is_empty() {
            continue;
        }
        if is_redacted_export_json(&line) {
            return Err(AuditError::Serialization {
                message: format!(
                    "line {line_idx} is a redacted diagnostic audit export (replayable=false) and cannot be verified or replayed as a raw audit chain"
                ),
            });
        }
        let record: AuditRecord =
            serde_json::from_str(&line).map_err(|e| AuditError::Serialization {
                message: format!("invalid JSON at line {line_idx}: {e}"),
            })?;
        verify_record(&record, expected_seq, &expected_prev)?;
        on_record(&record)?;
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| AuditError::ChainIntegrity {
                sequence: expected_seq,
                reason: "audit sequence overflow".to_owned(),
            })?;
        expected_prev = record.entry_hash().to_owned();
        count = count.saturating_add(1);
    }

    Ok((expected_seq, expected_prev, count))
}

struct JsonlState {
    file: File,
    next_sequence: u64,
    last_hash: String,
    known_len: u64,
    poisoned: bool,
}

struct CheckpointConfig {
    path: PathBuf,
    hmac_key: Vec<u8>,
}

/// Append-only, tamper-evident JSONL audit sink with SHA-256 hash chaining.
pub struct JsonlAuditSink {
    state: Mutex<JsonlState>,
    fsync_on_append: bool,
    max_record_bytes: usize,
    checkpoint: Option<CheckpointConfig>,
}

impl JsonlAuditSink {
    /// Opens or creates a JSONL audit log at `path`.
    ///
    /// If the file already contains entries, the entire hash chain is verified in streaming
    /// O(1) memory under an exclusive file lock before resuming; any tampering fails closed.
    pub fn open(path: impl AsRef<Path>, fsync_on_append: bool) -> Result<Self, AuditError> {
        Self::open_with_options(path, fsync_on_append, DEFAULT_MAX_AUDIT_RECORD_BYTES)
    }

    /// Opens or creates a JSONL audit log with a custom per-record byte limit.
    pub fn open_with_options(
        path: impl AsRef<Path>,
        fsync_on_append: bool,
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

        let mut opts = OpenOptions::new();
        opts.read(true).create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(path_ref).map_err(|e| AuditError::Io {
            message: format!("failed to open `{}`: {e}", path_ref.display()),
        })?;

        let lock = FileLockGuard::lock(&file)?;
        file.seek(SeekFrom::Start(0)).map_err(|e| AuditError::Io {
            message: format!("failed to seek `{}`: {e}", path_ref.display()),
        })?;
        let (next_sequence, last_hash, _) = scan_and_verify_stream_with_limit(
            BufReader::new(&file),
            0,
            GENESIS_HASH.to_owned(),
            max_record_bytes,
            |_| Ok(()),
        )?;
        let known_len = file
            .metadata()
            .map_err(|e| AuditError::Io {
                message: format!("failed to stat `{}`: {e}", path_ref.display()),
            })?
            .len();
        drop(lock);

        Ok(Self {
            state: Mutex::new(JsonlState {
                file,
                next_sequence,
                last_hash,
                known_len,
                poisoned: false,
            }),
            fsync_on_append,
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
        let state = self.state.lock().map_err(|_| AuditError::Io {
            message: "JSONL audit sink mutex poisoned".to_owned(),
        })?;
        if path.exists() {
            let cp = AuditCheckpoint::load_and_verify(&path, &key)?;
            cp.verify_against_chain(state.next_sequence, &state.last_hash)?;
        } else {
            let cp = AuditCheckpoint::sign(state.next_sequence, &state.last_hash, &key)?;
            cp.write_atomic(&path)?;
        }
        drop(state);
        self.checkpoint = Some(CheckpointConfig {
            path,
            hmac_key: key,
        });
        Ok(self)
    }

    /// Reads and deserializes all `AuditEntry` lines from a JSONL file.
    pub fn read_entries(path: impl AsRef<Path>) -> Result<Vec<AuditEntry>, AuditError> {
        Self::read_entries_with_limit(path, DEFAULT_MAX_AUDIT_RECORD_BYTES)
    }

    /// Reads and deserializes all `AuditEntry` lines from a JSONL file with a per-line byte limit.
    pub fn read_entries_with_limit(
        path: impl AsRef<Path>,
        max_record_bytes: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let records = Self::read_records_with_limit(path, max_record_bytes)?;
        Ok(records
            .into_iter()
            .filter_map(|rec| match rec {
                AuditRecord::Trace(entry) => Some(entry),
                AuditRecord::Outcome(_) => None,
            })
            .collect())
    }

    /// Reads and deserializes all `AuditRecord` lines (traces and outcomes) from a JSONL file.
    pub fn read_records(path: impl AsRef<Path>) -> Result<Vec<AuditRecord>, AuditError> {
        Self::read_records_with_limit(path, DEFAULT_MAX_AUDIT_RECORD_BYTES)
    }

    /// Reads and deserializes all `AuditRecord` lines from a JSONL file with a per-line byte limit.
    pub fn read_records_with_limit(
        path: impl AsRef<Path>,
        max_record_bytes: usize,
    ) -> Result<Vec<AuditRecord>, AuditError> {
        let path_ref = path.as_ref();
        let file = File::open(path_ref).map_err(|e| AuditError::Io {
            message: format!("failed to open `{}`: {e}", path_ref.display()),
        })?;
        let mut reader = BufReader::new(file);
        let mut records = Vec::new();
        let mut line_idx = 0usize;

        while let Some(line) = read_bounded_audit_line(&mut reader, max_record_bytes, None)? {
            line_idx = line_idx.saturating_add(1);
            if line.trim().is_empty() {
                continue;
            }
            let record: AuditRecord =
                serde_json::from_str(&line).map_err(|e| AuditError::Serialization {
                    message: format!("invalid JSON at line {line_idx}: {e}"),
                })?;
            records.push(record);
        }

        Ok(records)
    }

    /// Streams a JSONL audit file in O(1) memory, verifies its full hash chain, and returns the entry count.
    pub fn verify_file(path: impl AsRef<Path>) -> Result<usize, AuditError> {
        Self::verify_file_with_limit(path, DEFAULT_MAX_AUDIT_RECORD_BYTES)
    }

    /// Streams and verifies a JSONL audit file with a custom per-record byte limit.
    pub fn verify_file_with_limit(
        path: impl AsRef<Path>,
        max_record_bytes: usize,
    ) -> Result<usize, AuditError> {
        let path_ref = path.as_ref();
        let file = File::open(path_ref).map_err(|e| AuditError::Io {
            message: format!("failed to open `{}`: {e}", path_ref.display()),
        })?;
        let (_, _, count) = scan_and_verify_stream_with_limit(
            BufReader::new(file),
            0,
            GENESIS_HASH.to_owned(),
            max_record_bytes,
            |_| Ok(()),
        )?;
        Ok(count)
    }

    /// Verifies a JSONL audit file against an external HMAC-signed checkpoint.
    pub fn verify_file_with_checkpoint(
        path: impl AsRef<Path>,
        checkpoint_path: impl AsRef<Path>,
        hmac_key: &[u8],
        max_record_bytes: usize,
    ) -> Result<usize, AuditError> {
        let cp = AuditCheckpoint::load_and_verify(checkpoint_path.as_ref(), hmac_key)?;
        let path_ref = path.as_ref();
        let file = File::open(path_ref).map_err(|e| AuditError::Io {
            message: format!("failed to open `{}`: {e}", path_ref.display()),
        })?;
        let (next_seq, head_hash, count) = scan_and_verify_stream_with_limit(
            BufReader::new(file),
            0,
            GENESIS_HASH.to_owned(),
            max_record_bytes,
            |_| Ok(()),
        )?;
        cp.verify_against_chain(next_seq, &head_hash)?;
        Ok(count)
    }
}

impl JsonlAuditSink {
    fn append_record_with<T>(
        &self,
        build: impl FnOnce(u64, String) -> Result<(T, String, String), AuditError>,
    ) -> Result<T, AuditError> {
        let mut state = self.state.lock().map_err(|_| AuditError::Io {
            message: "JSONL audit sink mutex poisoned".to_owned(),
        })?;
        if state.poisoned {
            return Err(AuditError::Io {
                message: "JSONL audit sink is poisoned after a prior I/O failure".to_owned(),
            });
        }

        let _lock = FileLockGuard::lock(&state.file)?;
        let current_len = state
            .file
            .metadata()
            .map_err(|e| AuditError::Io {
                message: format!("failed to stat audit file: {e}"),
            })?
            .len();

        if current_len < state.known_len {
            state.poisoned = true;
            return Err(AuditError::ChainIntegrity {
                sequence: state.next_sequence,
                reason: "audit file truncated externally".to_owned(),
            });
        }

        // Catch up if another process appended entries while we did not hold the file lock.
        if current_len > state.known_len {
            let known_len = state.known_len;
            state
                .file
                .seek(SeekFrom::Start(known_len))
                .map_err(|e| AuditError::Io {
                    message: format!("failed to seek audit file: {e}"),
                })?;
            let start_seq = state.next_sequence;
            let start_prev = state.last_hash.clone();
            let (next_seq, last_hash, _) = scan_and_verify_stream_with_limit(
                BufReader::new(&state.file),
                start_seq,
                start_prev,
                self.max_record_bytes,
                |_| Ok(()),
            )?;
            state.next_sequence = next_seq;
            state.last_hash = last_hash;
        }

        state
            .file
            .seek(SeekFrom::End(0))
            .map_err(|e| AuditError::Io {
                message: format!("failed to seek audit end: {e}"),
            })?;

        let seq = state.next_sequence;
        let (value, entry_hash, mut encoded) = build(seq, state.last_hash.clone())?;
        if encoded.len() > self.max_record_bytes {
            return Err(AuditError::RecordTooLarge {
                sequence: Some(seq),
                size_bytes: encoded.len(),
                max_bytes: self.max_record_bytes,
            });
        }
        encoded.push('\n');

        if let Err(e) = state.file.write_all(encoded.as_bytes()) {
            state.poisoned = true;
            return Err(AuditError::Io {
                message: format!("failed to write audit entry: {e}"),
            });
        }
        if self.fsync_on_append
            && let Err(e) = state.file.sync_data()
        {
            state.poisoned = true;
            return Err(AuditError::Io {
                message: format!("failed to sync audit file: {e}"),
            });
        }

        state.next_sequence =
            state
                .next_sequence
                .checked_add(1)
                .ok_or_else(|| AuditError::ChainIntegrity {
                    sequence: state.next_sequence,
                    reason: "audit sequence overflow".to_owned(),
                })?;
        state.last_hash = entry_hash;
        state.known_len = state
            .file
            .metadata()
            .map_err(|e| AuditError::Io {
                message: format!("failed to stat audit file after append: {e}"),
            })?
            .len();

        if let Some(cp_cfg) = &self.checkpoint {
            let cp =
                AuditCheckpoint::sign(state.next_sequence, &state.last_hash, &cp_cfg.hmac_key)?;
            cp.write_atomic(&cp_cfg.path)?;
        }

        Ok(value)
    }
}

impl AuditSink for JsonlAuditSink {
    fn append(&self, trace: &ExecutionTrace) -> Result<AuditEntry, AuditError> {
        self.append_record_with(|seq, prev_hash| {
            let entry = AuditEntry::new(seq, prev_hash, trace.clone())?;
            let encoded = serde_json::to_string(&entry).map_err(|e| AuditError::Serialization {
                message: format!("failed to serialize AuditEntry: {e}"),
            })?;
            let hash = entry.entry_hash.clone();
            Ok((entry, hash, encoded))
        })
    }

    fn append_outcome(
        &self,
        outcome: &ExecutionOutcomeRecord,
    ) -> Result<AuditOutcomeEntry, AuditError> {
        self.append_record_with(|seq, prev_hash| {
            let entry = AuditOutcomeEntry::new(seq, prev_hash, outcome.clone())?;
            let encoded = serde_json::to_string(&entry).map_err(|e| AuditError::Serialization {
                message: format!("failed to serialize AuditOutcomeEntry: {e}"),
            })?;
            let hash = entry.entry_hash.clone();
            Ok((entry, hash, encoded))
        })
    }

    fn flush(&self) -> Result<(), AuditError> {
        let mut state = self.state.lock().map_err(|_| AuditError::Io {
            message: "JSONL audit sink mutex poisoned".to_owned(),
        })?;
        if state.poisoned {
            return Err(AuditError::Io {
                message: "JSONL audit sink is poisoned after a prior I/O failure".to_owned(),
            });
        }
        state.file.flush().map_err(|e| AuditError::Io {
            message: format!("failed to flush audit file: {e}"),
        })
    }
}
