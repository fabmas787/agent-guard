use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

use agent_guard_core::ExecutionTrace;

use crate::entry::{AuditEntry, GENESIS_HASH, verify_entry};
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

/// Streams a JSONL reader in O(1) memory, verifying sequence, prev_hash, and digests.
pub(crate) fn scan_and_verify_stream<R: BufRead>(
    reader: R,
    start_seq: u64,
    start_prev: String,
    mut on_entry: impl FnMut(&AuditEntry) -> Result<(), AuditError>,
) -> Result<(u64, String, usize), AuditError> {
    let mut expected_seq = start_seq;
    let mut expected_prev = start_prev;
    let mut count = 0usize;

    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|e| AuditError::Io {
            message: format!("failed to read line {}: {e}", line_idx.saturating_add(1)),
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry =
            serde_json::from_str(&line).map_err(|e| AuditError::Serialization {
                message: format!("invalid JSON at line {}: {e}", line_idx.saturating_add(1)),
            })?;
        verify_entry(&entry, expected_seq, &expected_prev)?;
        on_entry(&entry)?;
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| AuditError::ChainIntegrity {
                sequence: expected_seq,
                reason: "audit sequence overflow".to_owned(),
            })?;
        expected_prev = entry.entry_hash;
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

/// Append-only, tamper-evident JSONL audit sink with SHA-256 hash chaining.
pub struct JsonlAuditSink {
    state: Mutex<JsonlState>,
    fsync_on_append: bool,
}

impl JsonlAuditSink {
    /// Opens or creates a JSONL audit log at `path`.
    ///
    /// If the file already contains entries, the entire hash chain is verified in streaming
    /// O(1) memory under an exclusive file lock before resuming; any tampering fails closed.
    pub fn open(path: impl AsRef<Path>, fsync_on_append: bool) -> Result<Self, AuditError> {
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
        let (next_sequence, last_hash, _) = scan_and_verify_stream(
            BufReader::new(&file),
            0,
            GENESIS_HASH.to_owned(),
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
        })
    }

    /// Reads and deserializes all `AuditEntry` lines from a JSONL file.
    pub fn read_entries(path: impl AsRef<Path>) -> Result<Vec<AuditEntry>, AuditError> {
        let path_ref = path.as_ref();
        let file = File::open(path_ref).map_err(|e| AuditError::Io {
            message: format!("failed to open `{}`: {e}", path_ref.display()),
        })?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();

        for (line_idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|e| AuditError::Io {
                message: format!("failed to read line {}: {e}", line_idx.saturating_add(1)),
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry =
                serde_json::from_str(&line).map_err(|e| AuditError::Serialization {
                    message: format!("invalid JSON at line {}: {e}", line_idx.saturating_add(1)),
                })?;
            entries.push(entry);
        }

        Ok(entries)
    }

    /// Streams a JSONL audit file in O(1) memory, verifies its full hash chain, and returns the entry count.
    pub fn verify_file(path: impl AsRef<Path>) -> Result<usize, AuditError> {
        let path_ref = path.as_ref();
        let file = File::open(path_ref).map_err(|e| AuditError::Io {
            message: format!("failed to open `{}`: {e}", path_ref.display()),
        })?;
        let (_, _, count) =
            scan_and_verify_stream(BufReader::new(file), 0, GENESIS_HASH.to_owned(), |_| Ok(()))?;
        Ok(count)
    }
}

impl AuditSink for JsonlAuditSink {
    fn append(&self, trace: &ExecutionTrace) -> Result<AuditEntry, AuditError> {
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
            let (next_seq, last_hash, _) =
                scan_and_verify_stream(BufReader::new(&state.file), start_seq, start_prev, |_| {
                    Ok(())
                })?;
            state.next_sequence = next_seq;
            state.last_hash = last_hash;
        }

        state
            .file
            .seek(SeekFrom::End(0))
            .map_err(|e| AuditError::Io {
                message: format!("failed to seek audit end: {e}"),
            })?;

        let entry = AuditEntry::new(state.next_sequence, state.last_hash.clone(), trace.clone())?;
        let mut encoded = serde_json::to_string(&entry).map_err(|e| AuditError::Serialization {
            message: format!("failed to serialize AuditEntry: {e}"),
        })?;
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
        state.last_hash.clone_from(&entry.entry_hash);
        state.known_len = state
            .file
            .metadata()
            .map_err(|e| AuditError::Io {
                message: format!("failed to stat audit file after append: {e}"),
            })?
            .len();

        Ok(entry)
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
