use serde::{Deserialize, Serialize};

/// Final verdict emitted by `PolicyEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Allow,
    Deny,
    RequireApproval,
}

/// Machine-readable reason code explaining why a decision was reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    AllowedByRule,
    ApprovedByHuman,
    DeniedByRule,
    ApprovalRequiredByRule,
    DefaultDenyNoMatchingRule,
    RuleEvaluationError,
    MalformedRequest,
    RuntimeVerificationBlocked,
    ApprovalDeniedOrUnavailable,
    Custom(String),
}

/// Verdict returned by an individual `PolicyRule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleVerdict {
    Allow {
        reason: Option<String>,
    },
    Deny {
        reason_code: ReasonCode,
        reason: String,
    },
    RequireApproval {
        reason: String,
    },
    Abstain,
}

/// Record of a single rule's evaluation outcome within an `ExecutionTrace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHit {
    pub rule_id: String,
    pub verdict: RuleVerdict,
}

/// Aggregated policy decision produced by `PolicyEngine::evaluate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub kind: DecisionKind,
    pub reason_code: ReasonCode,
    pub reason: String,
    pub deciding_rule_id: Option<String>,
}

impl PolicyDecision {
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self.kind, DecisionKind::Allow)
    }

    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self.kind, DecisionKind::Deny)
    }

    #[must_use]
    pub const fn requires_approval(&self) -> bool {
        matches!(self.kind, DecisionKind::RequireApproval)
    }
}
