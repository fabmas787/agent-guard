use sha2::{Digest, Sha256};

use crate::clock::{Clock, FixedClock};
use crate::decision::{DecisionKind, PolicyDecision, ReasonCode, RuleHit, RuleVerdict};
use crate::error::CoreError;
use crate::permit::{ApprovalChallenge, ApprovalOutcome, ApprovalReceipt, ExecutionPermit};
use crate::request::{PolicyContext, ToolRequest};
use crate::rule::PolicyRule;
use crate::trace::{ExecutionTrace, TRACE_SCHEMA_VERSION};
use crate::traits::PolicySource;

/// Controls whether `PolicyEngine::evaluate` stops on the first `Deny` or evaluates all rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EvaluationStrategy {
    #[default]
    ShortCircuitOnDeny,
    EvaluateAll,
}

/// Complete output of a `PolicyEngine::evaluate` invocation.
#[derive(Debug)]
pub struct EvaluationOutcome {
    pub decision: PolicyDecision,
    pub trace: ExecutionTrace,
    pub permit: Option<ExecutionPermit>,
    pub approval_challenge: Option<ApprovalChallenge>,
}

/// Deterministic, fail-closed policy evaluation engine.
pub struct PolicyEngine {
    rules: Vec<Box<dyn PolicyRule>>,
    strategy: EvaluationStrategy,
    ruleset_digest: String,
}

impl PolicyEngine {
    /// Creates a `PolicyEngine` with the given rules and evaluation strategy.
    #[must_use]
    pub fn new(rules: Vec<Box<dyn PolicyRule>>, strategy: EvaluationStrategy) -> Self {
        let ruleset_digest = compute_ruleset_digest(&rules);
        Self {
            rules,
            strategy,
            ruleset_digest,
        }
    }

    /// Creates a `PolicyEngine` using `EvaluationStrategy::ShortCircuitOnDeny`.
    #[must_use]
    pub fn with_default_strategy(rules: Vec<Box<dyn PolicyRule>>) -> Self {
        Self::new(rules, EvaluationStrategy::default())
    }

    /// Loads rules from a `PolicySource` and constructs a `PolicyEngine`.
    pub fn from_source(
        source: &dyn PolicySource,
        strategy: EvaluationStrategy,
    ) -> Result<Self, CoreError> {
        let rules = source.load_rules()?;
        Ok(Self::new(rules, strategy))
    }

    #[must_use]
    pub const fn strategy(&self) -> EvaluationStrategy {
        self.strategy
    }

    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn ruleset_digest(&self) -> &str {
        &self.ruleset_digest
    }

    /// Evaluates `req` against all configured rules deterministically using `clock`.
    ///
    /// Guarantees fail-closed semantics: malformed requests, empty rulesets, unanimous
    /// `Abstain`, or rule evaluation errors always produce `DecisionKind::Deny` and
    /// `permit: None`. `ExecutionPermit` is issued solely on `DecisionKind::Allow`.
    pub fn evaluate(
        &self,
        req: &ToolRequest,
        ctx: &PolicyContext,
        clock: &dyn Clock,
    ) -> Result<EvaluationOutcome, CoreError> {
        let timestamp_ns = clock.now_ns();
        let eval_clock = FixedClock::new(timestamp_ns);
        let canonical_digest = ExecutionTrace::compute_canonical_digest(req, ctx)?;

        if let Err(err) = req.validate() {
            let decision = PolicyDecision {
                kind: DecisionKind::Deny,
                reason_code: ReasonCode::MalformedRequest,
                reason: err.to_string(),
                deciding_rule_id: None,
            };
            let trace = ExecutionTrace {
                schema_version: TRACE_SCHEMA_VERSION,
                timestamp_ns,
                request: req.clone(),
                context: ctx.clone(),
                decision: decision.clone(),
                rule_hits: Vec::new(),
                canonical_digest,
            };
            return Ok(EvaluationOutcome {
                decision,
                trace,
                permit: None,
                approval_challenge: None,
            });
        }

        let mut rule_hits = Vec::with_capacity(self.rules.len());
        let mut first_deny: Option<(String, ReasonCode, String)> = None;
        let mut first_approval: Option<(String, String)> = None;
        let mut first_allow: Option<(String, String)> = None;

        for rule in &self.rules {
            let rule_id = rule.id().to_owned();
            match rule.evaluate(req, ctx, &eval_clock) {
                Ok(verdict) => match &verdict {
                    RuleVerdict::Deny {
                        reason_code,
                        reason,
                    } => {
                        if first_deny.is_none() {
                            first_deny =
                                Some((rule_id.clone(), reason_code.clone(), reason.clone()));
                        }
                        rule_hits.push(RuleHit { rule_id, verdict });
                        if self.strategy == EvaluationStrategy::ShortCircuitOnDeny {
                            break;
                        }
                    }
                    RuleVerdict::RequireApproval { reason } => {
                        if first_approval.is_none() {
                            first_approval = Some((rule_id.clone(), reason.clone()));
                        }
                        rule_hits.push(RuleHit { rule_id, verdict });
                    }
                    RuleVerdict::Allow { reason } => {
                        if first_allow.is_none() {
                            let msg = reason
                                .clone()
                                .unwrap_or_else(|| format!("allowed by rule `{rule_id}`"));
                            first_allow = Some((rule_id.clone(), msg));
                        }
                        rule_hits.push(RuleHit { rule_id, verdict });
                    }
                    RuleVerdict::Abstain => {
                        rule_hits.push(RuleHit { rule_id, verdict });
                    }
                },
                Err(err) => {
                    let reason = format!("rule evaluation error: {err}");
                    if first_deny.is_none() {
                        first_deny = Some((
                            rule_id.clone(),
                            ReasonCode::RuleEvaluationError,
                            reason.clone(),
                        ));
                    }
                    rule_hits.push(RuleHit {
                        rule_id,
                        verdict: RuleVerdict::Deny {
                            reason_code: ReasonCode::RuleEvaluationError,
                            reason,
                        },
                    });
                    if self.strategy == EvaluationStrategy::ShortCircuitOnDeny {
                        break;
                    }
                }
            }
        }

        let (decision, permit, approval_challenge) = if let Some((rule_id, reason_code, reason)) =
            first_deny
        {
            (
                PolicyDecision {
                    kind: DecisionKind::Deny,
                    reason_code,
                    reason,
                    deciding_rule_id: Some(rule_id),
                },
                None,
                None,
            )
        } else if let Some((rule_id, reason)) = first_approval {
            let challenge = ApprovalChallenge::new(
                req.id.clone(),
                canonical_digest.clone(),
                self.ruleset_digest.clone(),
                reason.clone(),
                timestamp_ns,
            );
            (
                PolicyDecision {
                    kind: DecisionKind::RequireApproval,
                    reason_code: ReasonCode::ApprovalRequiredByRule,
                    reason,
                    deciding_rule_id: Some(rule_id),
                },
                None,
                Some(challenge),
            )
        } else if let Some((rule_id, reason)) = first_allow {
            let permit =
                ExecutionPermit::new(req.id.clone(), canonical_digest.clone(), timestamp_ns, None);
            (
                PolicyDecision {
                    kind: DecisionKind::Allow,
                    reason_code: ReasonCode::AllowedByRule,
                    reason,
                    deciding_rule_id: Some(rule_id),
                },
                Some(permit),
                None,
            )
        } else {
            (
                PolicyDecision {
                    kind: DecisionKind::Deny,
                    reason_code: ReasonCode::DefaultDenyNoMatchingRule,
                    reason: "no rule matched; fail-closed default deny".to_owned(),
                    deciding_rule_id: None,
                },
                None,
                None,
            )
        };

        let trace = ExecutionTrace {
            schema_version: TRACE_SCHEMA_VERSION,
            timestamp_ns,
            request: req.clone(),
            context: ctx.clone(),
            decision: decision.clone(),
            rule_hits,
            canonical_digest,
        };

        Ok(EvaluationOutcome {
            decision,
            trace,
            permit,
            approval_challenge,
        })
    }

    /// Validates an `ApprovalReceipt` against an `ApprovalChallenge` (consumed by value)
    /// and the original `(req, ctx)` canonical digest, issuing an `ExecutionPermit` and
    /// approval `ExecutionTrace`.
    pub fn issue_approved_permit(
        &self,
        req: &ToolRequest,
        ctx: &PolicyContext,
        challenge: ApprovalChallenge,
        receipt: &ApprovalReceipt,
        clock: &dyn Clock,
    ) -> Result<(ExecutionPermit, ExecutionTrace), CoreError> {
        req.validate()?;
        let expected_digest = ExecutionTrace::compute_canonical_digest(req, ctx)?;

        if challenge.request_id() != &req.id || receipt.request_id != req.id {
            return Err(CoreError::InvalidRequest {
                reason: "approval challenge/receipt request_id does not match ToolRequest"
                    .to_owned(),
            });
        }

        if challenge.ruleset_digest() != self.ruleset_digest {
            return Err(CoreError::ApprovalDigestMismatch {
                expected: self.ruleset_digest.clone(),
                actual: challenge.ruleset_digest().to_owned(),
            });
        }

        if challenge.canonical_digest() != expected_digest {
            return Err(CoreError::ApprovalDigestMismatch {
                expected: expected_digest,
                actual: challenge.canonical_digest().to_owned(),
            });
        }

        if receipt.canonical_digest != expected_digest {
            return Err(CoreError::ApprovalDigestMismatch {
                expected: expected_digest,
                actual: receipt.canonical_digest.clone(),
            });
        }

        if receipt.approver.trim().is_empty() {
            return Err(CoreError::ApprovalRejected {
                request_id: req.id.to_string(),
                reason: "approver must not be empty".to_owned(),
            });
        }

        if receipt.decided_at_ns < challenge.issued_at_ns() {
            return Err(CoreError::ApprovalRejected {
                request_id: req.id.to_string(),
                reason: "approval receipt timestamp precedes challenge issuance".to_owned(),
            });
        }

        let now_ns = clock.now_ns();

        match &receipt.outcome {
            ApprovalOutcome::Approved => {}
            ApprovalOutcome::Rejected { reason } => {
                return Err(CoreError::ApprovalRejected {
                    request_id: req.id.to_string(),
                    reason: reason.clone(),
                });
            }
        }

        let decision = PolicyDecision {
            kind: DecisionKind::Allow,
            reason_code: ReasonCode::ApprovedByHuman,
            reason: format!("approved by `{}`", receipt.approver),
            deciding_rule_id: None,
        };

        let permit = ExecutionPermit::new(
            req.id.clone(),
            expected_digest.clone(),
            now_ns,
            Some(receipt.approver.clone()),
        );

        let trace = ExecutionTrace {
            schema_version: TRACE_SCHEMA_VERSION,
            timestamp_ns: now_ns,
            request: req.clone(),
            context: ctx.clone(),
            decision,
            rule_hits: Vec::new(),
            canonical_digest: expected_digest,
        };

        Ok((permit, trace))
    }
}

fn compute_ruleset_digest(rules: &[Box<dyn PolicyRule>]) -> String {
    let mut hasher = Sha256::new();
    for rule in rules {
        let id_bytes = rule.id().as_bytes();
        hasher.update((id_bytes.len() as u64).to_le_bytes());
        hasher.update(id_bytes);
        let fp = rule.config_fingerprint();
        hasher.update((fp.len() as u64).to_le_bytes());
        hasher.update(&fp);
    }
    hex::encode(hasher.finalize())
}
