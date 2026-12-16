use serde::{Deserialize, Serialize};

use crate::request::RequestId;

/// Unforgeable affine capability token required by every `GuardedExecutor`.
///
/// `ExecutionPermit` intentionally does not implement `Clone`, `Copy`, `Default`,
/// or `Deserialize`, and its constructor is `pub(crate)` so it can only be issued
/// by `PolicyEngine` on an `Allow` verdict or validated explicit approval.
#[derive(Debug, PartialEq, Eq)]
pub struct ExecutionPermit {
    request_id: RequestId,
    canonical_digest: String,
    issued_at_ns: i64,
    approved_by: Option<String>,
    _private: (),
}

impl ExecutionPermit {
    #[must_use]
    pub(crate) const fn new(
        request_id: RequestId,
        canonical_digest: String,
        issued_at_ns: i64,
        approved_by: Option<String>,
    ) -> Self {
        Self {
            request_id,
            canonical_digest,
            issued_at_ns,
            approved_by,
            _private: (),
        }
    }

    #[must_use]
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    #[must_use]
    pub fn canonical_digest(&self) -> &str {
        &self.canonical_digest
    }

    #[must_use]
    pub const fn issued_at_ns(&self) -> i64 {
        self.issued_at_ns
    }

    #[must_use]
    pub fn approved_by(&self) -> Option<&str> {
        self.approved_by.as_deref()
    }
}

/// Cryptographically bound challenge emitted when a policy returns `RequireApproval`.
///
/// Intentionally does not implement `Clone` or `Deserialize` and carries a private
/// constructor so it cannot be forged or replayed outside `crates/core`.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ApprovalChallenge {
    request_id: RequestId,
    canonical_digest: String,
    ruleset_digest: String,
    reason: String,
    issued_at_ns: i64,
    #[serde(skip)]
    _private: (),
}

impl ApprovalChallenge {
    #[must_use]
    pub(crate) const fn new(
        request_id: RequestId,
        canonical_digest: String,
        ruleset_digest: String,
        reason: String,
        issued_at_ns: i64,
    ) -> Self {
        Self {
            request_id,
            canonical_digest,
            ruleset_digest,
            reason,
            issued_at_ns,
            _private: (),
        }
    }

    #[must_use]
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    #[must_use]
    pub fn canonical_digest(&self) -> &str {
        &self.canonical_digest
    }

    #[must_use]
    pub fn ruleset_digest(&self) -> &str {
        &self.ruleset_digest
    }

    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    #[must_use]
    pub const fn issued_at_ns(&self) -> i64 {
        self.issued_at_ns
    }
}

/// Outcome returned by an `ApprovalProvider`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApprovalOutcome {
    Approved,
    Rejected { reason: String },
}

/// Signed/structured receipt produced by an `ApprovalProvider`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalReceipt {
    pub request_id: RequestId,
    pub canonical_digest: String,
    pub approver: String,
    pub outcome: ApprovalOutcome,
    pub decided_at_ns: i64,
}
