use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::sync::Mutex;

use agent_guard_core::{
    ApprovalChallenge, ApprovalOutcome, ApprovalProvider, ApprovalReceipt, Clock, CoreError,
};

static TTY_LOCK: Mutex<()> = Mutex::new(());

/// Approval provider that either rejects immediately (non-interactive) or prompts `/dev/tty`.
#[derive(Debug, Clone)]
pub struct TerminalApprovalProvider {
    interactive: bool,
    approver: String,
}

impl TerminalApprovalProvider {
    /// Non-interactive provider that always rejects `RequireApproval` challenges.
    #[must_use]
    pub fn non_interactive() -> Self {
        Self {
            interactive: false,
            approver: "non-interactive".to_owned(),
        }
    }

    /// Interactive provider that prompts an operator via `/dev/tty` (failing closed if unavailable).
    #[must_use]
    pub fn tty(approver: impl Into<String>) -> Self {
        Self {
            interactive: true,
            approver: approver.into(),
        }
    }

    fn rejected_receipt(
        &self,
        challenge: &ApprovalChallenge,
        clock: &dyn Clock,
        reason: &str,
    ) -> ApprovalReceipt {
        ApprovalReceipt {
            request_id: challenge.request_id().clone(),
            canonical_digest: challenge.canonical_digest().to_owned(),
            approver: self.approver.clone(),
            outcome: ApprovalOutcome::Rejected {
                reason: reason.to_owned(),
            },
            decided_at_ns: clock.now_ns(),
        }
    }
}

impl ApprovalProvider for TerminalApprovalProvider {
    fn request_approval(
        &self,
        challenge: &ApprovalChallenge,
        clock: &dyn Clock,
    ) -> Result<ApprovalReceipt, CoreError> {
        if !self.interactive {
            return Ok(self.rejected_receipt(
                challenge,
                clock,
                "non-interactive mode: approval required",
            ));
        }

        let Ok(_tty_guard) = TTY_LOCK.lock() else {
            return Ok(self.rejected_receipt(
                challenge,
                clock,
                "terminal approval lock poisoned (fail-closed)",
            ));
        };

        let Ok(tty_read) = OpenOptions::new().read(true).open("/dev/tty") else {
            return Ok(self.rejected_receipt(
                challenge,
                clock,
                "no controlling /dev/tty available for interactive approval",
            ));
        };

        let Ok(tty_write) = OpenOptions::new().write(true).open("/dev/tty") else {
            return Ok(self.rejected_receipt(
                challenge,
                clock,
                "cannot open /dev/tty for writing approval prompt",
            ));
        };

        let mut reader = BufReader::new(tty_read);
        let mut writer = BufWriter::new(tty_write);
        prompt_approval_with_io(challenge, &self.approver, clock, &mut reader, &mut writer)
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

/// Deterministic I/O-injected approval prompt helper (also used in tests without a real TTY).
pub fn prompt_approval_with_io<R: BufRead, W: Write>(
    challenge: &ApprovalChallenge,
    approver: &str,
    clock: &dyn Clock,
    reader: &mut R,
    writer: &mut W,
) -> Result<ApprovalReceipt, CoreError> {
    let safe_request_id = sanitize_terminal_text(challenge.request_id().as_str());
    let safe_reason = sanitize_terminal_text(challenge.reason());
    let prompt = format!(
        "\n[agent-guard] Approval required\n  request_id: {safe_request_id}\n  digest:     {}\n  reason:     {safe_reason}\nAllow execution? [y/N]: ",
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

    Ok(ApprovalReceipt {
        request_id: challenge.request_id().clone(),
        canonical_digest: challenge.canonical_digest().to_owned(),
        approver: approver.to_owned(),
        outcome,
        decided_at_ns: clock.now_ns(),
    })
}
