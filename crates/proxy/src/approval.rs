use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::sync::Mutex;

use agent_guard_audit::redact_secret_text;
use agent_guard_core::{
    ApprovalChallenge, ApprovalOutcome, ApprovalProvider, ApprovalReceipt, ApprovalSigner, Clock,
    CoreError,
};
use serde_json::Value;

static TTY_LOCK: Mutex<()> = Mutex::new(());

pub const DEFAULT_MAX_ARG_DISPLAY_BYTES: usize = 512;

const DEFAULT_REDACTED_FIELDS: [&str; 11] = [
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
    "key",
];

/// Approval provider that either rejects immediately (non-interactive) or prompts `/dev/tty`.
#[derive(Debug, Clone)]
pub struct TerminalApprovalProvider {
    signer: Option<ApprovalSigner>,
    approver: String,
    redacted_fields: BTreeSet<String>,
    max_arg_display_bytes: usize,
}

impl TerminalApprovalProvider {
    /// Non-interactive provider that always rejects `RequireApproval` challenges.
    #[must_use]
    pub fn non_interactive() -> Self {
        Self {
            signer: None,
            approver: "non-interactive".to_owned(),
            redacted_fields: default_redacted_fields(),
            max_arg_display_bytes: DEFAULT_MAX_ARG_DISPLAY_BYTES,
        }
    }

    /// Interactive provider that prompts an operator via `/dev/tty` and signs receipts with `signer`.
    #[must_use]
    pub fn tty(approver: impl Into<String>, signer: ApprovalSigner) -> Self {
        Self {
            signer: Some(signer),
            approver: approver.into(),
            redacted_fields: default_redacted_fields(),
            max_arg_display_bytes: DEFAULT_MAX_ARG_DISPLAY_BYTES,
        }
    }

    #[must_use]
    pub fn with_redacted_fields(mut self, fields: BTreeSet<String>) -> Self {
        self.redacted_fields = fields.into_iter().map(|f| f.to_ascii_lowercase()).collect();
        self
    }

    #[must_use]
    pub const fn with_max_arg_display_bytes(mut self, max_bytes: usize) -> Self {
        self.max_arg_display_bytes = max_bytes;
        self
    }
}

fn default_redacted_fields() -> BTreeSet<String> {
    DEFAULT_REDACTED_FIELDS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

impl ApprovalProvider for TerminalApprovalProvider {
    fn request_approval(
        &self,
        challenge: &ApprovalChallenge,
        clock: &dyn Clock,
    ) -> Result<ApprovalReceipt, CoreError> {
        let Some(signer) = &self.signer else {
            return Err(CoreError::ApprovalRejected {
                request_id: challenge.request_id().to_string(),
                reason: "non-interactive mode: approval required".to_owned(),
            });
        };

        let Ok(_tty_guard) = TTY_LOCK.lock() else {
            return signer.sign(
                challenge,
                &self.approver,
                ApprovalOutcome::Rejected {
                    reason: "terminal approval lock poisoned (fail-closed)".to_owned(),
                },
                clock.now_ns(),
            );
        };

        let Ok(tty_read) = OpenOptions::new().read(true).open("/dev/tty") else {
            return signer.sign(
                challenge,
                &self.approver,
                ApprovalOutcome::Rejected {
                    reason: "no controlling /dev/tty available for interactive approval".to_owned(),
                },
                clock.now_ns(),
            );
        };

        let Ok(tty_write) = OpenOptions::new().write(true).open("/dev/tty") else {
            return signer.sign(
                challenge,
                &self.approver,
                ApprovalOutcome::Rejected {
                    reason: "cannot open /dev/tty for writing approval prompt".to_owned(),
                },
                clock.now_ns(),
            );
        };

        let mut reader = BufReader::new(tty_read);
        let mut writer = BufWriter::new(tty_write);
        prompt_approval_with_options(
            challenge,
            &self.approver,
            signer,
            &self.redacted_fields,
            self.max_arg_display_bytes,
            clock,
            &mut reader,
            &mut writer,
        )
    }
}

/// Escapes control characters and Unicode Bidi/format characters before printing untrusted text to a terminal.
#[must_use]
pub fn sanitize_terminal_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if is_unsafe_terminal_char(c) {
            match c {
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                _ => out.extend(c.escape_unicode()),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_unsafe_terminal_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Formats `value` for terminal display with configured sensitive keys replaced by unquoted
/// `<REDACTED>` (visibly distinct from literal JSON strings) and bounded to `max_bytes`.
#[must_use]
pub fn format_redacted_arguments(
    value: &Value,
    redacted_fields: &BTreeSet<String>,
    max_bytes: usize,
) -> String {
    let mut rendered = String::new();
    render_redacted_value(value, redacted_fields, &mut rendered);
    let total_bytes = rendered.len();
    if total_bytes <= max_bytes {
        return rendered;
    }
    let mut cut = max_bytes;
    while cut > 0 && !rendered.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    let prefix = rendered.get(..cut).unwrap_or("");
    format!("{prefix}... <TRUNCATED: {total_bytes} bytes total>")
}

fn render_redacted_value(value: &Value, redacted_fields: &BTreeSet<String>, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            let scrubbed = redact_secret_text(s);
            let safe = sanitize_terminal_text(&scrubbed);
            let quoted =
                serde_json::to_string(&safe).unwrap_or_else(|_| "\"<unprintable>\"".to_owned());
            out.push_str(&quoted);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                render_redacted_value(item, redacted_fields, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let safe_key = sanitize_terminal_text(k);
                let quoted_key =
                    serde_json::to_string(&safe_key).unwrap_or_else(|_| "\"<key>\"".to_owned());
                out.push_str(&quoted_key);
                out.push_str(": ");
                if redacted_fields.contains(&k.to_ascii_lowercase()) {
                    out.push_str("<REDACTED>");
                } else {
                    render_redacted_value(v, redacted_fields, out);
                }
            }
            out.push('}');
        }
    }
}

/// Deterministic I/O-injected approval prompt helper using default redaction and display bounds.
pub fn prompt_approval_with_io<R: BufRead, W: Write>(
    challenge: &ApprovalChallenge,
    approver: &str,
    signer: &ApprovalSigner,
    clock: &dyn Clock,
    reader: &mut R,
    writer: &mut W,
) -> Result<ApprovalReceipt, CoreError> {
    let redacted = default_redacted_fields();
    prompt_approval_with_options(
        challenge,
        approver,
        signer,
        &redacted,
        DEFAULT_MAX_ARG_DISPLAY_BYTES,
        clock,
        reader,
        writer,
    )
}

/// Deterministic I/O-injected approval prompt helper with explicit redaction and display bounds.
#[allow(clippy::too_many_arguments)]
pub fn prompt_approval_with_options<R: BufRead, W: Write>(
    challenge: &ApprovalChallenge,
    approver: &str,
    signer: &ApprovalSigner,
    redacted_fields: &BTreeSet<String>,
    max_arg_display_bytes: usize,
    clock: &dyn Clock,
    reader: &mut R,
    writer: &mut W,
) -> Result<ApprovalReceipt, CoreError> {
    let safe_request_id = sanitize_terminal_text(challenge.request_id().as_str());
    let safe_tool = sanitize_terminal_text(challenge.tool_name());
    let safe_args = format_redacted_arguments(
        challenge.arguments(),
        redacted_fields,
        max_arg_display_bytes,
    );
    let safe_reason = sanitize_terminal_text(challenge.reason());
    let prompt = format!(
        "\n[agent-guard] Approval required\n  request_id: {safe_request_id}\n  tool:       {safe_tool}\n  arguments:  {safe_args}\n  digest:     {}\n  reason:     {safe_reason}\nAllow execution? [y/N]: ",
        challenge.canonical_digest(),
    );
    writer
        .write_all(prompt.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|e| CoreError::PolicySource {
            message: format!("failed to write approval prompt: {e}"),
        })?;

    let mut line = String::new();
    let bytes_read = reader
        .read_line(&mut line)
        .map_err(|e| CoreError::PolicySource {
            message: format!("failed to read approval response: {e}"),
        })?;

    let answer = line.trim().to_ascii_lowercase();
    let outcome = if bytes_read > 0 && (answer == "y" || answer == "yes") {
        ApprovalOutcome::Approved
    } else {
        ApprovalOutcome::Rejected {
            reason: "operator declined approval".to_owned(),
        }
    };

    signer.sign(challenge, approver, outcome, clock.now_ns())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::json;

    use super::format_redacted_arguments;

    #[test]
    fn redacts_inline_secrets_in_string_arguments() -> Result<(), Box<dyn std::error::Error>> {
        let fields = BTreeSet::new();
        let val = json!({
            "note": "Authorization: Bearer sk-secret9876543210",
            "password": "my-password"
        });
        let rendered = format_redacted_arguments(&val, &fields, 1024);
        assert!(!rendered.contains("sk-secret9876543210"));
        assert!(rendered.contains("my-password"));

        let default_fields = super::default_redacted_fields();
        let rendered_default = format_redacted_arguments(&val, &default_fields, 1024);
        assert!(!rendered_default.contains("sk-secret9876543210"));
        assert!(!rendered_default.contains("my-password"));
        assert!(rendered_default.contains("<REDACTED>"));
        Ok(())
    }
}
