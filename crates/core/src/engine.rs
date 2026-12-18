use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use crate::clock::{Clock, FixedClock};
use crate::decision::{DecisionKind, PolicyDecision, ReasonCode, RuleHit, RuleVerdict};
use crate::error::CoreError;
use crate::permit::{
    ApprovalChallenge, ApprovalEvidence, ApprovalOutcome, ApprovalReceipt, ApprovalVerifier,
    ExecutionPermit,
};
use crate::request::{PolicyContext, RequestId, ToolRequest};
use crate::rule::PolicyRule;
use crate::trace::{ExecutionTrace, TRACE_SCHEMA_VERSION};
use crate::traits::PolicySource;

const MAX_PENDING_CHALLENGES: usize = 10_000;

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

#[derive(Debug, Clone)]
struct PendingChallenge {
    request_id: RequestId,
    canonical_digest: String,
    ruleset_digest: String,
    issued_at_ns: i64,
}

#[derive(Debug, Default)]
struct PendingChallengeStore {
    entries: BTreeMap<String, PendingChallenge>,
    order: VecDeque<String>,
}

impl PendingChallengeStore {
    fn insert(&mut self, challenge_id: String, entry: PendingChallenge) {
        while self.entries.len() >= MAX_PENDING_CHALLENGES {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(challenge_id.clone());
        self.entries.insert(challenge_id, entry);
    }

    fn take(&mut self, challenge_id: &str) -> Option<PendingChallenge> {
        let removed = self.entries.remove(challenge_id)?;
        if let Some(pos) = self.order.iter().rposition(|id| id == challenge_id) {
            self.order.remove(pos);
        }
        Some(removed)
    }
}

/// Deterministic, fail-closed policy evaluation engine.
pub struct PolicyEngine {
    rules: Vec<Box<dyn PolicyRule>>,
    strategy: EvaluationStrategy,
    ruleset_digest: String,
    approval_verifier: Option<ApprovalVerifier>,
    challenge_seq: AtomicU64,
    pending_challenges: Mutex<PendingChallengeStore>,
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
            approval_verifier: None,
            challenge_seq: AtomicU64::new(0),
            pending_challenges: Mutex::new(PendingChallengeStore::default()),
        }
    }

    /// Configures the trusted `ApprovalVerifier` required for `issue_approved_permit` and
    /// cryptographic approval replay verification.
    #[must_use]
    pub fn with_approval_verifier(mut self, verifier: ApprovalVerifier) -> Self {
        self.approval_verifier = Some(verifier);
        self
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
                approval_evidence: None,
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
            let seq = self
                .challenge_seq
                .fetch_add(1, Ordering::SeqCst)
                .saturating_add(1);
            let digest_prefix = self
                .ruleset_digest
                .get(..12)
                .unwrap_or(&self.ruleset_digest);
            let challenge_id = format!("chg-{digest_prefix}-{seq}");
            let tool_name = match &req.namespace {
                Some(ns) => format!("{ns}::{}", req.tool_name),
                None => req.tool_name.clone(),
            };
            {
                let mut store = self.pending_challenges.lock().map_err(|_| {
                    CoreError::ApprovalAuthenticationFailed {
                        reason: "pending challenge store mutex poisoned".to_owned(),
                    }
                })?;
                store.insert(
                    challenge_id.clone(),
                    PendingChallenge {
                        request_id: req.id.clone(),
                        canonical_digest: canonical_digest.clone(),
                        ruleset_digest: self.ruleset_digest.clone(),
                        issued_at_ns: timestamp_ns,
                    },
                );
            }
            let challenge = ApprovalChallenge::new(
                challenge_id,
                req.id.clone(),
                tool_name,
                req.arguments.clone(),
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
            approval_evidence: None,
        };

        Ok(EvaluationOutcome {
            decision,
            trace,
            permit,
            approval_challenge,
        })
    }

    /// Validates an authenticated `ApprovalReceipt` against a one-use `ApprovalChallenge`
    /// and the original `(req, ctx)` canonical digest, issuing an `ExecutionPermit` and
    /// approval `ExecutionTrace`.
    pub fn issue_approved_permit(
        &self,
        req: &ToolRequest,
        ctx: &PolicyContext,
        challenge: &ApprovalChallenge,
        receipt: &ApprovalReceipt,
        clock: &dyn Clock,
    ) -> Result<(ExecutionPermit, ExecutionTrace), CoreError> {
        req.validate()?;
        let expected_digest = ExecutionTrace::compute_canonical_digest(req, ctx)?;

        let verifier = self.approval_verifier.as_ref().ok_or_else(|| {
            CoreError::ApprovalAuthenticationFailed {
                reason: "no trusted approval verifier configured on PolicyEngine".to_owned(),
            }
        })?;

        if challenge.request_id() != &req.id || receipt.request_id() != &req.id {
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

        if receipt.ruleset_digest() != self.ruleset_digest {
            return Err(CoreError::ApprovalDigestMismatch {
                expected: self.ruleset_digest.clone(),
                actual: receipt.ruleset_digest().to_owned(),
            });
        }

        if challenge.canonical_digest() != expected_digest {
            return Err(CoreError::ApprovalDigestMismatch {
                expected: expected_digest,
                actual: challenge.canonical_digest().to_owned(),
            });
        }

        if receipt.canonical_digest() != expected_digest {
            return Err(CoreError::ApprovalDigestMismatch {
                expected: expected_digest,
                actual: receipt.canonical_digest().to_owned(),
            });
        }

        if receipt.challenge_id() != challenge.challenge_id() {
            return Err(CoreError::ApprovalRejected {
                request_id: req.id.to_string(),
                reason: "approval receipt challenge_id does not match challenge".to_owned(),
            });
        }

        if receipt.issued_at_ns() != challenge.issued_at_ns() {
            return Err(CoreError::ApprovalRejected {
                request_id: req.id.to_string(),
                reason: "approval receipt issued_at_ns does not match challenge".to_owned(),
            });
        }

        if receipt.approver().trim().is_empty() {
            return Err(CoreError::ApprovalRejected {
                request_id: req.id.to_string(),
                reason: "approver must not be empty".to_owned(),
            });
        }

        if receipt.decided_at_ns() < challenge.issued_at_ns() {
            return Err(CoreError::ApprovalRejected {
                request_id: req.id.to_string(),
                reason: "approval receipt timestamp precedes challenge issuance".to_owned(),
            });
        }

        // Authenticate the receipt before mutating pending challenge state.
        verifier.verify_receipt(receipt)?;

        let consumed = {
            let mut store = self.pending_challenges.lock().map_err(|_| {
                CoreError::ApprovalAuthenticationFailed {
                    reason: "pending challenge store mutex poisoned".to_owned(),
                }
            })?;
            store.take(challenge.challenge_id())
        };

        let Some(pending) = consumed else {
            return Err(CoreError::ApprovalRejected {
                request_id: req.id.to_string(),
                reason: "approval challenge unknown or already consumed".to_owned(),
            });
        };

        if pending.request_id != req.id
            || pending.canonical_digest != expected_digest
            || pending.ruleset_digest != self.ruleset_digest
            || pending.issued_at_ns != challenge.issued_at_ns()
        {
            return Err(CoreError::ApprovalRejected {
                request_id: req.id.to_string(),
                reason: "pending approval challenge binding mismatch".to_owned(),
            });
        }

        let now_ns = clock.now_ns();

        match receipt.outcome() {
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
            reason: format!("approved by `{}`", receipt.approver()),
            deciding_rule_id: None,
        };

        let permit = ExecutionPermit::new(
            req.id.clone(),
            expected_digest.clone(),
            now_ns,
            Some(receipt.approver().to_owned()),
        );

        let trace = ExecutionTrace {
            schema_version: TRACE_SCHEMA_VERSION,
            timestamp_ns: now_ns,
            request: req.clone(),
            context: ctx.clone(),
            decision,
            rule_hits: Vec::new(),
            canonical_digest: expected_digest,
            approval_evidence: Some(receipt.to_evidence()),
        };

        Ok((permit, trace))
    }

    /// Cryptographically verifies `approval_evidence` on a recorded `ApprovedByHuman` trace.
    pub fn verify_approval_trace<'a>(
        &self,
        trace: &'a ExecutionTrace,
    ) -> Result<&'a ApprovalEvidence, CoreError> {
        let evidence = trace.approval_evidence.as_ref().ok_or_else(|| {
            CoreError::ApprovalAuthenticationFailed {
                reason: "approved trace is missing cryptographic approval_evidence".to_owned(),
            }
        })?;
        if evidence.ruleset_digest != self.ruleset_digest {
            return Err(CoreError::ApprovalDigestMismatch {
                expected: self.ruleset_digest.clone(),
                actual: evidence.ruleset_digest.clone(),
            });
        }
        let verifier = self.approval_verifier.as_ref().ok_or_else(|| {
            CoreError::ApprovalAuthenticationFailed {
                reason: "no trusted approval verifier configured for replay".to_owned(),
            }
        })?;
        verifier.verify_approved_evidence(&trace.request.id, &trace.canonical_digest, evidence)?;
        Ok(evidence)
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
