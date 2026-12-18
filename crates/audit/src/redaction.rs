use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Write};
use std::path::Path;

use agent_guard_core::{DecisionKind, ExecutionOutcomeKind, ExecutionRoute, ReasonCode, RequestId};
use serde::{Deserialize, Serialize};

use crate::checkpoint::DEFAULT_MAX_AUDIT_RECORD_BYTES;
use crate::entry::{AuditRecord, GENESIS_HASH, OUTCOME_RECORD_TYPE};
use crate::error::AuditError;
use crate::jsonl::scan_and_verify_stream_with_limit;

pub const REDACTED_EXPORT_KIND: &str = "diagnostic_redacted";
pub const REDACTION_VERSION: u32 = 1;
pub const REDACTED_EXPORT_WARNING: &str = "Diagnostic redacted export: sensitive credentials, payloads, and secret patterns have been scrubbed. This export is NOT replayable.";

const DEFAULT_SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "auth",
    "credential",
    "private_key",
    "access_key",
    "client_secret",
    "cookie",
    "session",
    "bearer",
    "key",
];

const DEFAULT_CONTENT_KEYS: &[&str] = &[
    "content", "contents", "data", "edits", "oldtext", "newtext", "old_text", "new_text", "body",
    "payload",
];

const TEXT_SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "auth",
    "credential",
    "private_key",
    "access_key",
    "client_secret",
    "cookie",
    "session",
];

const TOKEN_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "xoxp_",
    "AIza",
];

/// Configuration controlling how diagnostic audit exports scrub sensitive fields and payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionConfig {
    pub redact_contents: bool,
    pub include_raw_arguments: bool,
    pub sensitive_keys: BTreeSet<String>,
    pub content_keys: BTreeSet<String>,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            redact_contents: true,
            include_raw_arguments: false,
            sensitive_keys: DEFAULT_SENSITIVE_KEYS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            content_keys: DEFAULT_CONTENT_KEYS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

fn is_word_boundary_before(input: &str, byte_idx: usize) -> bool {
    if byte_idx == 0 {
        return true;
    }
    match input
        .get(..byte_idx)
        .and_then(|prefix| prefix.chars().next_back())
    {
        Some(ch) => !(ch.is_ascii_alphanumeric() || ch == '_'),
        None => true,
    }
}

fn scan_token_end(rest: &str) -> usize {
    let mut end = 0usize;
    for (idx, ch) in rest.char_indices() {
        if ch.is_ascii() && is_token_char(ch as u8) {
            end = idx.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    end
}

fn scan_quoted_or_unquoted_value_end(rest: &str) -> usize {
    let mut chars = rest.char_indices();
    let Some((_, first)) = chars.next() else {
        return 0;
    };
    if first == '"' || first == '\'' {
        let quote = first;
        let mut escaped = false;
        for (idx, ch) in chars {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == quote {
                return idx.saturating_add(ch.len_utf8());
            }
        }
        return rest.len();
    }

    let mut end = 0usize;
    for (idx, ch) in rest.char_indices() {
        if ch.is_whitespace() || matches!(ch, ',' | ';' | ')' | ']' | '}' | '"') {
            break;
        }
        end = idx.saturating_add(ch.len_utf8());
    }
    end
}

fn starts_with_ascii_ignore_case<'a>(haystack: &'a str, needle: &str) -> Option<&'a str> {
    let prefix = haystack.get(..needle.len())?;
    if prefix.eq_ignore_ascii_case(needle) {
        Some(prefix)
    } else {
        None
    }
}

/// Deterministic zero-dependency linear scanner that scrubs secret patterns from arbitrary text.
#[must_use]
pub fn redact_secret_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;

    while pos < input.len() {
        let Some(tail) = input.get(pos..) else {
            break;
        };

        // 1. PEM private key blocks.
        if tail.starts_with("-----BEGIN ")
            && let Some(line_end_rel) = tail.find("-----")
            && let Some(after_begin) = tail.get(11..)
            && let Some(header_end_rel) = after_begin.find("-----")
            && let Some(header) = after_begin.get(..header_end_rel)
            && header.contains("PRIVATE KEY")
        {
            let _ = line_end_rel;
            if let Some(end_marker_rel) = tail.find("-----END ")
                && let Some(after_end) = tail.get(end_marker_rel.saturating_add(9)..)
                && let Some(close_rel) = after_end.find("-----")
            {
                let block_len = end_marker_rel
                    .saturating_add(9)
                    .saturating_add(close_rel)
                    .saturating_add(5);
                out.push_str("[REDACTED_PEM_KEY]");
                pos = pos.saturating_add(block_len);
                continue;
            }
            out.push_str("[REDACTED_PEM_KEY]");
            break;
        }

        // 2. Bearer <token>
        if is_word_boundary_before(input, pos)
            && let Some(bearer_prefix) = starts_with_ascii_ignore_case(tail, "bearer ")
            && let Some(after_bearer) = tail.get(bearer_prefix.len()..)
        {
            let ws_len = after_bearer
                .char_indices()
                .take_while(|(_, c)| *c == ' ' || *c == '\t')
                .last()
                .map_or(0, |(idx, c)| idx.saturating_add(c.len_utf8()));
            if let Some(token_start) = after_bearer.get(ws_len..) {
                let tok_len = scan_token_end(token_start);
                if tok_len > 0 {
                    out.push_str(bearer_prefix);
                    if let Some(ws) = after_bearer.get(..ws_len) {
                        out.push_str(ws);
                    }
                    out.push_str("[REDACTED]");
                    pos = pos
                        .saturating_add(bearer_prefix.len())
                        .saturating_add(ws_len)
                        .saturating_add(tok_len);
                    continue;
                }
            }
        }

        // 3. Known token prefixes (sk-, ghp_, gho_, github_pat_, AKIA, xoxb-, xoxp_, AIza).
        if is_word_boundary_before(input, pos)
            && let Some(prefix) = TOKEN_PREFIXES.iter().find(|p| tail.starts_with(*p))
            && let Some(after_prefix) = tail.get(prefix.len()..)
        {
            let rest_len = scan_token_end(after_prefix);
            if rest_len >= 4 {
                out.push_str("[REDACTED_TOKEN]");
                pos = pos.saturating_add(prefix.len()).saturating_add(rest_len);
                continue;
            }
        }

        // 4. key=value or key: value for sensitive key names.
        if is_word_boundary_before(input, pos) {
            let mut matched_kv = false;
            for key in TEXT_SECRET_KEYS {
                if let Some(matched_key) = starts_with_ascii_ignore_case(tail, key)
                    && let Some(after_key) = tail.get(matched_key.len()..)
                {
                    let (sep_len, rest) = if let Some(r) = after_key.strip_prefix('=') {
                        (1usize, r)
                    } else if let Some(r) = after_key.strip_prefix(':') {
                        let ws = r
                            .char_indices()
                            .take_while(|(_, c)| *c == ' ' || *c == '\t')
                            .last()
                            .map_or(0, |(idx, c)| idx.saturating_add(c.len_utf8()));
                        (1usize.saturating_add(ws), r.get(ws..).unwrap_or(""))
                    } else {
                        continue;
                    };

                    if starts_with_ascii_ignore_case(rest, "bearer ").is_some() {
                        continue;
                    }
                    let val_len = scan_quoted_or_unquoted_value_end(rest);
                    if val_len > 0 {
                        out.push_str(matched_key);
                        if let Some(sep) = after_key.get(..sep_len) {
                            out.push_str(sep);
                        }
                        out.push_str("[REDACTED]");
                        pos = pos
                            .saturating_add(matched_key.len())
                            .saturating_add(sep_len)
                            .saturating_add(val_len);
                        matched_kv = true;
                        break;
                    }
                }
            }
            if matched_kv {
                continue;
            }
        }

        let Some(ch) = tail.chars().next() else {
            break;
        };
        out.push(ch);
        pos = pos.saturating_add(ch.len_utf8());
    }

    out
}

fn is_sensitive_key(key: &str, cfg: &RedactionConfig) -> bool {
    let lower = key.to_ascii_lowercase();
    cfg.sensitive_keys.contains(&lower)
        || lower.ends_with("_key")
        || lower.ends_with("_secret")
        || lower.ends_with("_token")
        || lower.ends_with("_password")
        || lower.ends_with("_passwd")
}

fn is_content_key(key: &str, cfg: &RedactionConfig) -> bool {
    let lower = key.to_ascii_lowercase();
    cfg.content_keys.contains(&lower)
}

/// Recursively redacts sensitive keys, content payloads, and secret text in a `serde_json::Value`.
#[must_use]
pub fn redact_json_value(value: &serde_json::Value, cfg: &RedactionConfig) -> serde_json::Value {
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            value.clone()
        }
        serde_json::Value::String(s) => serde_json::Value::String(redact_secret_text(s)),
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(|v| redact_json_value(v, cfg)).collect())
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let redacted_val = if is_sensitive_key(k, cfg) {
                    serde_json::Value::String("[REDACTED]".to_owned())
                } else if cfg.redact_contents && is_content_key(k, cfg) {
                    serde_json::Value::String("[REDACTED_CONTENT]".to_owned())
                } else {
                    redact_json_value(v, cfg)
                };
                out.insert(k.clone(), redacted_val);
            }
            serde_json::Value::Object(out)
        }
    }
}

/// Redacted diagnostic representation of an `AuditRecord` preserving hash-chain identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticAuditRecord {
    pub export_kind: String,
    pub replayable: bool,
    pub record_type: String,
    pub sequence: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub original_canonical_digest: String,
    pub timestamp_ns: i64,
    pub request_id: RequestId,
    pub tool_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_kind: Option<DecisionKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deciding_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<ExecutionRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ExecutionOutcomeKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl DiagnosticAuditRecord {
    #[must_use]
    pub fn from_record(record: &AuditRecord, cfg: &RedactionConfig) -> Self {
        match record {
            AuditRecord::Trace(entry) => {
                let args = if cfg.include_raw_arguments {
                    let mut raw_cfg = cfg.clone();
                    raw_cfg.redact_contents = false;
                    redact_json_value(&entry.trace.request.arguments, &raw_cfg)
                } else {
                    redact_json_value(&entry.trace.request.arguments, cfg)
                };
                Self {
                    export_kind: REDACTED_EXPORT_KIND.to_owned(),
                    replayable: false,
                    record_type: "policy_trace".to_owned(),
                    sequence: entry.sequence,
                    prev_hash: entry.prev_hash.clone(),
                    entry_hash: entry.entry_hash.clone(),
                    original_canonical_digest: entry.trace.canonical_digest.clone(),
                    timestamp_ns: entry.trace.timestamp_ns,
                    request_id: entry.trace.request.id.clone(),
                    tool_name: entry.trace.request.tool_name.clone(),
                    namespace: entry.trace.request.namespace.clone(),
                    session_id: entry.trace.request.actor.session_id.clone(),
                    actor_agent_id: Some(entry.trace.request.actor.agent_id.clone()),
                    arguments: Some(args),
                    decision_kind: Some(entry.trace.decision.kind),
                    reason_code: Some(entry.trace.decision.reason_code.clone()),
                    reason: Some(redact_secret_text(&entry.trace.decision.reason)),
                    deciding_rule_id: entry.trace.decision.deciding_rule_id.clone(),
                    route: None,
                    outcome: None,
                    error_code: None,
                    error_message: None,
                }
            }
            AuditRecord::Outcome(entry) => Self {
                export_kind: REDACTED_EXPORT_KIND.to_owned(),
                replayable: false,
                record_type: OUTCOME_RECORD_TYPE.to_owned(),
                sequence: entry.sequence,
                prev_hash: entry.prev_hash.clone(),
                entry_hash: entry.entry_hash.clone(),
                original_canonical_digest: entry.outcome.trace_canonical_digest.clone(),
                timestamp_ns: entry.outcome.timestamp_ns,
                request_id: entry.outcome.request_id.clone(),
                tool_name: entry.outcome.tool_name.clone(),
                namespace: entry.outcome.namespace.clone(),
                session_id: entry.outcome.session_id.clone(),
                actor_agent_id: None,
                arguments: None,
                decision_kind: None,
                reason_code: None,
                reason: None,
                deciding_rule_id: None,
                route: Some(entry.outcome.route),
                outcome: Some(entry.outcome.outcome),
                error_code: entry.outcome.error_code,
                error_message: entry
                    .outcome
                    .error_message
                    .as_deref()
                    .map(redact_secret_text),
            },
        }
    }
}

/// Top-level JSON document envelope for redacted diagnostic audit exports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedAuditExport {
    pub export_kind: String,
    pub replayable: bool,
    pub redaction_version: u32,
    pub preserves_original_hashes: bool,
    pub warning: String,
    pub record_count: usize,
    pub records: Vec<DiagnosticAuditRecord>,
}

impl RedactedAuditExport {
    #[must_use]
    pub fn new(records: Vec<DiagnosticAuditRecord>) -> Self {
        let record_count = records.len();
        Self {
            export_kind: REDACTED_EXPORT_KIND.to_owned(),
            replayable: false,
            redaction_version: REDACTION_VERSION,
            preserves_original_hashes: true,
            warning: REDACTED_EXPORT_WARNING.to_owned(),
            record_count,
            records,
        }
    }
}

fn write_diagnostic_line<W: Write>(
    writer: &mut W,
    diag: &DiagnosticAuditRecord,
) -> Result<(), AuditError> {
    let encoded = serde_json::to_string(diag).map_err(|e| AuditError::Serialization {
        message: format!("failed to serialize DiagnosticAuditRecord: {e}"),
    })?;
    writer
        .write_all(encoded.as_bytes())
        .map_err(|e| AuditError::Io {
            message: format!("failed to write redacted audit line: {e}"),
        })?;
    writer.write_all(b"\n").map_err(|e| AuditError::Io {
        message: format!("failed to write newline to redacted export: {e}"),
    })?;
    Ok(())
}

fn write_export_document<W: Write>(
    writer: &mut W,
    records: Vec<DiagnosticAuditRecord>,
) -> Result<(), AuditError> {
    let export = RedactedAuditExport::new(records);
    serde_json::to_writer_pretty(&mut *writer, &export).map_err(|e| AuditError::Serialization {
        message: format!("failed to serialize RedactedAuditExport: {e}"),
    })?;
    writer.write_all(b"\n").map_err(|e| AuditError::Io {
        message: format!("failed to write trailing newline to redacted export: {e}"),
    })?;
    Ok(())
}

/// Verifies the JSONL audit hash chain and writes a redacted diagnostic export.
pub fn export_redacted_jsonl<W: Write>(
    audit_path: impl AsRef<Path>,
    mut out_writer: W,
    cfg: &RedactionConfig,
    as_json_document: bool,
) -> Result<usize, AuditError> {
    let path_ref = audit_path.as_ref();
    let file = File::open(path_ref).map_err(|e| AuditError::Io {
        message: format!("failed to open `{}`: {e}", path_ref.display()),
    })?;
    let mut records = Vec::new();
    let mut count = 0usize;

    scan_and_verify_stream_with_limit(
        BufReader::new(file),
        0,
        GENESIS_HASH.to_owned(),
        DEFAULT_MAX_AUDIT_RECORD_BYTES,
        |record| {
            let diag = DiagnosticAuditRecord::from_record(record, cfg);
            count = count.saturating_add(1);
            if as_json_document {
                records.push(diag);
            } else {
                write_diagnostic_line(&mut out_writer, &diag)?;
            }
            Ok(())
        },
    )?;

    if as_json_document {
        write_export_document(&mut out_writer, records)?;
    }
    out_writer.flush().map_err(|e| AuditError::Io {
        message: format!("failed to flush redacted export: {e}"),
    })?;
    Ok(count)
}

/// Verifies the SQLite audit hash chain and writes a redacted diagnostic export.
#[cfg(feature = "sqlite")]
pub fn export_redacted_sqlite<W: Write>(
    audit_path: impl AsRef<Path>,
    mut out_writer: W,
    cfg: &RedactionConfig,
    as_json_document: bool,
) -> Result<usize, AuditError> {
    let mut records = Vec::new();
    let mut count = 0usize;

    crate::sqlite::scan_and_verify_sqlite_with_limit(
        audit_path.as_ref(),
        DEFAULT_MAX_AUDIT_RECORD_BYTES,
        |record| {
            let diag = DiagnosticAuditRecord::from_record(record, cfg);
            count = count.saturating_add(1);
            if as_json_document {
                records.push(diag);
            } else {
                write_diagnostic_line(&mut out_writer, &diag)?;
            }
            Ok(())
        },
    )?;

    if as_json_document {
        write_export_document(&mut out_writer, records)?;
    }
    out_writer.flush().map_err(|e| AuditError::Io {
        message: format!("failed to flush redacted export: {e}"),
    })?;
    Ok(count)
}
