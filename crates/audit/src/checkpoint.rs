use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use agent_guard_core::{MIN_HMAC_KEY_BYTES, constant_time_eq, hmac_sha256};
use serde::{Deserialize, Serialize};

use crate::entry::GENESIS_HASH;
use crate::error::AuditError;

pub const DEFAULT_MAX_AUDIT_RECORD_BYTES: usize = 4 * 1024 * 1024;
const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024;
const CHECKPOINT_MAC_DOMAIN: &[u8] = b"agent-guard.checkpoint.v1";

/// Authenticated external checkpoint binding an audit log's length and head hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    pub entry_count: u64,
    pub last_sequence: Option<u64>,
    pub head_hash: String,
    pub hmac_hex: String,
}

impl AuditCheckpoint {
    pub fn sign(entry_count: u64, head_hash: &str, key: &[u8]) -> Result<Self, AuditError> {
        validate_hmac_key(key)?;
        let last_sequence = entry_count.checked_sub(1);
        let msg = compute_checkpoint_mac_message(entry_count, last_sequence, head_hash);
        let mac = hmac_sha256(key, &msg);
        Ok(Self {
            entry_count,
            last_sequence,
            head_hash: head_hash.to_owned(),
            hmac_hex: hex::encode(mac),
        })
    }

    pub fn verify_hmac(&self, key: &[u8]) -> Result<(), AuditError> {
        validate_hmac_key(key)?;
        let expected_last = self.entry_count.checked_sub(1);
        if self.last_sequence != expected_last {
            return Err(AuditError::ChainIntegrity {
                sequence: self.entry_count,
                reason: "checkpoint last_sequence does not match entry_count".to_owned(),
            });
        }
        let provided = hex::decode(&self.hmac_hex).map_err(|_| AuditError::ChainIntegrity {
            sequence: self.entry_count,
            reason: "checkpoint hmac_hex is not valid hex".to_owned(),
        })?;
        if provided.len() != 32 {
            return Err(AuditError::ChainIntegrity {
                sequence: self.entry_count,
                reason: "checkpoint hmac_hex has invalid length".to_owned(),
            });
        }
        let msg =
            compute_checkpoint_mac_message(self.entry_count, self.last_sequence, &self.head_hash);
        let expected = hmac_sha256(key, &msg);
        if !constant_time_eq(&provided, &expected) {
            return Err(AuditError::ChainIntegrity {
                sequence: self.entry_count,
                reason: "checkpoint HMAC verification failed".to_owned(),
            });
        }
        Ok(())
    }

    pub fn verify_against_chain(
        &self,
        actual_count: u64,
        actual_head_hash: &str,
    ) -> Result<(), AuditError> {
        if actual_count != self.entry_count {
            return Err(AuditError::ChainIntegrity {
                sequence: actual_count,
                reason: format!(
                    "audit log length ({actual_count}) does not match checkpoint ({}) (possible truncation or rewrite)",
                    self.entry_count
                ),
            });
        }
        let expected_head = if self.entry_count == 0 {
            GENESIS_HASH
        } else {
            self.head_hash.as_str()
        };
        if actual_head_hash != expected_head {
            return Err(AuditError::ChainIntegrity {
                sequence: actual_count,
                reason: format!(
                    "audit log head hash `{actual_head_hash}` does not match checkpoint `{expected_head}`"
                ),
            });
        }
        Ok(())
    }

    pub fn load_and_verify(path: &Path, key: &[u8]) -> Result<Self, AuditError> {
        let meta = fs::metadata(path).map_err(|e| AuditError::Io {
            message: format!("failed to stat checkpoint `{}`: {e}", path.display()),
        })?;
        if meta.len() > MAX_CHECKPOINT_BYTES {
            return Err(AuditError::RecordTooLarge {
                sequence: None,
                size_bytes: usize::try_from(meta.len()).unwrap_or(usize::MAX),
                max_bytes: usize::try_from(MAX_CHECKPOINT_BYTES).unwrap_or(usize::MAX),
            });
        }
        let mut file = File::open(path).map_err(|e| AuditError::Io {
            message: format!("failed to open checkpoint `{}`: {e}", path.display()),
        })?;
        let mut raw = String::new();
        file.read_to_string(&mut raw).map_err(|e| AuditError::Io {
            message: format!("failed to read checkpoint `{}`: {e}", path.display()),
        })?;
        let checkpoint: Self =
            serde_json::from_str(&raw).map_err(|e| AuditError::Serialization {
                message: format!("invalid checkpoint JSON in `{}`: {e}", path.display()),
            })?;
        checkpoint.verify_hmac(key)?;
        Ok(checkpoint)
    }

    pub fn write_atomic(&self, path: &Path) -> Result<(), AuditError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| AuditError::Io {
                message: format!(
                    "failed to create checkpoint directory `{}`: {e}",
                    parent.display()
                ),
            })?;
        }
        let tmp_path = path.with_extension("checkpoint.tmp");
        let encoded =
            serde_json::to_string_pretty(self).map_err(|e| AuditError::Serialization {
                message: format!("failed to serialize checkpoint: {e}"),
            })?;

        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).map_err(|e| AuditError::Io {
            message: format!(
                "failed to create temp checkpoint `{}`: {e}",
                tmp_path.display()
            ),
        })?;
        file.write_all(encoded.as_bytes())
            .map_err(|e| AuditError::Io {
                message: format!("failed to write checkpoint `{}`: {e}", tmp_path.display()),
            })?;
        file.sync_data().map_err(|e| AuditError::Io {
            message: format!("failed to sync checkpoint `{}`: {e}", tmp_path.display()),
        })?;
        drop(file);
        fs::rename(&tmp_path, path).map_err(|e| AuditError::Io {
            message: format!(
                "failed to rename checkpoint `{}` -> `{}`: {e}",
                tmp_path.display(),
                path.display()
            ),
        })?;
        Ok(())
    }
}

fn validate_hmac_key(key: &[u8]) -> Result<(), AuditError> {
    if key.len() < MIN_HMAC_KEY_BYTES {
        return Err(AuditError::ChainIntegrity {
            sequence: 0,
            reason: format!("checkpoint HMAC key must be at least {MIN_HMAC_KEY_BYTES} bytes"),
        });
    }
    Ok(())
}

fn compute_checkpoint_mac_message(
    entry_count: u64,
    last_sequence: Option<u64>,
    head_hash: &str,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(CHECKPOINT_MAC_DOMAIN);
    msg.extend_from_slice(&entry_count.to_le_bytes());
    match last_sequence {
        Some(seq) => {
            msg.push(1);
            msg.extend_from_slice(&seq.to_le_bytes());
        }
        None => msg.push(0),
    }
    msg.extend_from_slice(&(head_hash.len() as u64).to_le_bytes());
    msg.extend_from_slice(head_hash.as_bytes());
    msg
}
