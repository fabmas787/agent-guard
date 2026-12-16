use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, BufWriter, Write};

use agent_guard_core::{
    ApprovalChallenge, ApprovalOutcome, ApprovalProvider, ApprovalReceipt, Clock, CoreError,
};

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
}

impl ApprovalProvider for TerminalApprovalProvider {
    fn request_approval(
        &self,
        challenge: &ApprovalChallenge,
        clock: &dyn Clock,
    ) -> Result<ApprovalReceipt, CoreError> {
        if !self.interactive {
            return Ok(ApprovalReceipt {
                request_id: challenge.request_id().clone(),
                canonical_digest: challenge.canonical_digest().to_owned(),
                approver: self.approver.clone(),
                outcome: ApprovalOutcome::Rejected {
                    reason: "non-interactive mode: approval required".to_owned(),
                },
                decided_at_ns: clock.now_ns(),
            });
        }

        let Ok(tty_read) = OpenOptions::new().read(true).open("/dev/tty") else {
            return Ok(ApprovalReceipt {
                request_id: challenge.request_id().clone(),
                canonical_digest: challenge.canonical_digest().to_owned(),
                approver: self.approver.clone(),
                outcome: ApprovalOutcome::Rejected {
                    reason: "no controlling /dev/tty available for interactive approval".to_owned(),
                },
                decided_at_ns: clock.now_ns(),
            });
        };

        let Ok(tty_write) = OpenOptions::new().write(true).open("/dev/tty") else {
            return Ok(ApprovalReceipt {
                request_id: challenge.request_id().clone(),
                canonical_digest: challenge.canonical_digest().to_owned(),
                approver: self.approver.clone(),
                outcome: ApprovalOutcome::Rejected {
                    reason: "cannot open /dev/tty for writing approval prompt".to_owned(),
                },
                decided_at_ns: clock.now_ns(),
            });
        };

        let mut reader = BufReader::new(tty_read);
        let mut writer = BufWriter::new(tty_write);
        prompt_approval_with_io(challenge, &self.approver, clock, &mut reader, &mut writer)
    }
}

/// Deterministic I/O-injected approval prompt helper (also used in tests without a real TTY).
pub fn prompt_approval_with_io<R: BufRead, W: Write>(
    challenge: &ApprovalChallenge,
    approver: &str,
    clock: &dyn Clock,
    reader: &mut R,
    writer: &mut W,
) -> Result<ApprovalReceipt, CoreError> {
    let prompt = format!(
        "\n[agent-guard] Approval required\n  request_id: {}\n  digest:     {}\n  reason:     {}\nAllow execution? [y/N]: ",
        challenge.request_id(),
        challenge.canonical_digest(),
        challenge.reason()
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
