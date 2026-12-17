use std::sync::Mutex;

use agent_guard_core::{
    ActorContext, ApprovalChallenge, ApprovalOutcome, ApprovalProvider, ApprovalReceipt, Clock,
    CoreError, DecisionKind, EvaluationStrategy, ExecutionPermit, FixedClock, GuardedExecutor,
    PolicyContext, PolicyEngine, PolicyRule, PolicySource, ReasonCode, RequestId, RuleVerdict,
    ToolRequest,
};
use serde_json::json;

struct StaticRule {
    id: &'static str,
    verdict: RuleVerdict,
}

impl PolicyRule for StaticRule {
    fn id(&self) -> &str {
        self.id
    }

    fn evaluate(
        &self,
        _req: &ToolRequest,
        _ctx: &PolicyContext,
        _clock: &dyn Clock,
    ) -> Result<RuleVerdict, CoreError> {
        Ok(self.verdict.clone())
    }
}

struct FailingRule {
    id: &'static str,
}

impl PolicyRule for FailingRule {
    fn id(&self) -> &str {
        self.id
    }

    fn evaluate(
        &self,
        _req: &ToolRequest,
        _ctx: &PolicyContext,
        _clock: &dyn Clock,
    ) -> Result<RuleVerdict, CoreError> {
        Err(CoreError::RuleEvaluation {
            rule_id: self.id.to_owned(),
            message: "simulated internal rule failure".to_owned(),
        })
    }
}

struct WindowedCounterRule {
    id: &'static str,
    window_ns: i64,
    max_calls: u32,
    state: Mutex<(i64, u32)>,
}

impl WindowedCounterRule {
    fn new(id: &'static str, window_ns: i64, max_calls: u32, initial_ns: i64) -> Self {
        Self {
            id,
            window_ns,
            max_calls,
            state: Mutex::new((initial_ns, 0)),
        }
    }
}

impl PolicyRule for WindowedCounterRule {
    fn id(&self) -> &str {
        self.id
    }

    fn evaluate(
        &self,
        _req: &ToolRequest,
        _ctx: &PolicyContext,
        clock: &dyn Clock,
    ) -> Result<RuleVerdict, CoreError> {
        let now = clock.now_ns();
        let mut guard = self.state.lock().map_err(|_| CoreError::RuleEvaluation {
            rule_id: self.id.to_owned(),
            message: "poisoned mutex".to_owned(),
        })?;
        if now.saturating_sub(guard.0) >= self.window_ns {
            guard.0 = now;
            guard.1 = 0;
        }
        if guard.1 >= self.max_calls {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason: "rate limit exceeded".to_owned(),
            });
        }
        guard.1 = guard.1.saturating_add(1);
        Ok(RuleVerdict::Allow {
            reason: Some("within rate limit".to_owned()),
        })
    }
}

struct MockExecutor;

impl GuardedExecutor for MockExecutor {
    type Output = String;
    type Error = CoreError;

    fn execute(
        &self,
        permit: ExecutionPermit,
        req: &ToolRequest,
    ) -> Result<Self::Output, Self::Error> {
        Ok(format!(
            "executed `{}` for request `{}` (approved_by={:?})",
            req.tool_name,
            permit.request_id(),
            permit.approved_by()
        ))
    }
}

struct MockApprovalProvider {
    outcome: ApprovalOutcome,
    approver: &'static str,
}

impl ApprovalProvider for MockApprovalProvider {
    fn request_approval(
        &self,
        challenge: &ApprovalChallenge,
        clock: &dyn Clock,
    ) -> Result<ApprovalReceipt, CoreError> {
        Ok(ApprovalReceipt {
            request_id: challenge.request_id().clone(),
            canonical_digest: challenge.canonical_digest().to_owned(),
            approver: self.approver.to_owned(),
            outcome: self.outcome.clone(),
            decided_at_ns: clock.now_ns(),
        })
    }
}

struct StaticPolicySource;

impl PolicySource for StaticPolicySource {
    fn load_rules(&self) -> Result<Vec<Box<dyn PolicyRule>>, CoreError> {
        Ok(vec![Box::new(StaticRule {
            id: "allow-from-source",
            verdict: RuleVerdict::Allow {
                reason: Some("loaded from source".to_owned()),
            },
        })])
    }
}

fn sample_request() -> ToolRequest {
    ToolRequest::new(
        RequestId::new("req-001"),
        "fs_read",
        json!({"path": "/workspace/README.md"}),
        ActorContext::new("agent-alpha").with_role("reader"),
    )
}

fn sample_context() -> PolicyContext {
    PolicyContext::new("test").with_workspace_root("/workspace")
}

#[test]
fn positive_allow_issues_permit_and_executes() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000_000);
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(StaticRule {
        id: "allow-fs-read",
        verdict: RuleVerdict::Allow {
            reason: Some("read allowed".to_owned()),
        },
    })]);

    let req = sample_request();
    let ctx = sample_context();
    let outcome = engine.evaluate(&req, &ctx, &clock)?;

    assert!(outcome.decision.is_allowed());
    assert_eq!(outcome.decision.reason_code, ReasonCode::AllowedByRule);
    assert!(outcome.approval_challenge.is_none());

    let permit = outcome
        .permit
        .ok_or("expected ExecutionPermit on Allow decision")?;
    assert_eq!(permit.request_id(), &req.id);
    assert_eq!(permit.issued_at_ns(), 1_000_000);
    assert!(permit.approved_by().is_none());

    let result = MockExecutor.execute(permit, &req)?;
    assert!(result.contains("executed `fs_read`"));
    Ok(())
}

#[test]
fn direct_deny_blocks_without_permit() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(2_000);
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(StaticRule {
        id: "deny-all",
        verdict: RuleVerdict::Deny {
            reason_code: ReasonCode::DeniedByRule,
            reason: "explicitly denied".to_owned(),
        },
    })]);

    let outcome = engine.evaluate(&sample_request(), &sample_context(), &clock)?;
    assert!(outcome.decision.is_denied());
    assert_eq!(outcome.decision.reason_code, ReasonCode::DeniedByRule);
    assert_eq!(
        outcome.decision.deciding_rule_id.as_deref(),
        Some("deny-all")
    );
    assert!(outcome.permit.is_none());
    assert!(outcome.approval_challenge.is_none());
    Ok(())
}

#[test]
fn deny_overrides_allow_in_both_orders_and_strategies() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(3_000);
    let req = sample_request();
    let ctx = sample_context();

    for strategy in [
        EvaluationStrategy::ShortCircuitOnDeny,
        EvaluationStrategy::EvaluateAll,
    ] {
        let allow_then_deny = PolicyEngine::new(
            vec![
                Box::new(StaticRule {
                    id: "r-allow",
                    verdict: RuleVerdict::Allow { reason: None },
                }),
                Box::new(StaticRule {
                    id: "r-deny",
                    verdict: RuleVerdict::Deny {
                        reason_code: ReasonCode::DeniedByRule,
                        reason: "blocked".to_owned(),
                    },
                }),
                Box::new(StaticRule {
                    id: "r-after",
                    verdict: RuleVerdict::Allow { reason: None },
                }),
            ],
            strategy,
        );

        let outcome = allow_then_deny.evaluate(&req, &ctx, &clock)?;
        assert!(outcome.decision.is_denied());
        assert!(outcome.permit.is_none());
        if strategy == EvaluationStrategy::ShortCircuitOnDeny {
            assert_eq!(outcome.trace.rule_hits.len(), 2);
        } else {
            assert_eq!(outcome.trace.rule_hits.len(), 3);
        }

        let deny_then_allow = PolicyEngine::new(
            vec![
                Box::new(StaticRule {
                    id: "r-deny",
                    verdict: RuleVerdict::Deny {
                        reason_code: ReasonCode::DeniedByRule,
                        reason: "blocked first".to_owned(),
                    },
                }),
                Box::new(StaticRule {
                    id: "r-allow",
                    verdict: RuleVerdict::Allow { reason: None },
                }),
            ],
            strategy,
        );
        let outcome2 = deny_then_allow.evaluate(&req, &ctx, &clock)?;
        assert!(outcome2.decision.is_denied());
        assert!(outcome2.permit.is_none());
    }

    Ok(())
}

#[test]
fn deny_overrides_require_approval() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(4_000);
    let engine = PolicyEngine::new(
        vec![
            Box::new(StaticRule {
                id: "r-approval",
                verdict: RuleVerdict::RequireApproval {
                    reason: "needs human".to_owned(),
                },
            }),
            Box::new(StaticRule {
                id: "r-deny",
                verdict: RuleVerdict::Deny {
                    reason_code: ReasonCode::DeniedByRule,
                    reason: "forbidden".to_owned(),
                },
            }),
        ],
        EvaluationStrategy::EvaluateAll,
    );

    let outcome = engine.evaluate(&sample_request(), &sample_context(), &clock)?;
    assert!(outcome.decision.is_denied());
    assert!(outcome.permit.is_none());
    assert!(outcome.approval_challenge.is_none());
    Ok(())
}

#[test]
fn fail_closed_on_empty_ruleset_and_unanimous_abstain() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(5_000);
    let req = sample_request();
    let ctx = sample_context();

    let empty_engine = PolicyEngine::with_default_strategy(Vec::new());
    let empty_outcome = empty_engine.evaluate(&req, &ctx, &clock)?;
    assert!(empty_outcome.decision.is_denied());
    assert_eq!(
        empty_outcome.decision.reason_code,
        ReasonCode::DefaultDenyNoMatchingRule
    );
    assert!(empty_outcome.permit.is_none());

    let abstain_engine = PolicyEngine::with_default_strategy(vec![Box::new(StaticRule {
        id: "r-abstain",
        verdict: RuleVerdict::Abstain,
    })]);
    let abstain_outcome = abstain_engine.evaluate(&req, &ctx, &clock)?;
    assert!(abstain_outcome.decision.is_denied());
    assert_eq!(
        abstain_outcome.decision.reason_code,
        ReasonCode::DefaultDenyNoMatchingRule
    );
    assert!(abstain_outcome.permit.is_none());

    Ok(())
}

#[test]
fn fail_closed_on_rule_evaluation_error_even_after_allow() -> Result<(), Box<dyn std::error::Error>>
{
    let clock = FixedClock::new(6_000);
    let engine = PolicyEngine::with_default_strategy(vec![
        Box::new(StaticRule {
            id: "r-allow",
            verdict: RuleVerdict::Allow { reason: None },
        }),
        Box::new(FailingRule { id: "r-broken" }),
    ]);

    let outcome = engine.evaluate(&sample_request(), &sample_context(), &clock)?;
    assert!(outcome.decision.is_denied());
    assert_eq!(
        outcome.decision.reason_code,
        ReasonCode::RuleEvaluationError
    );
    assert_eq!(
        outcome.decision.deciding_rule_id.as_deref(),
        Some("r-broken")
    );
    assert!(outcome.permit.is_none());
    Ok(())
}

#[test]
fn fail_closed_on_malformed_requests() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(7_000);
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(StaticRule {
        id: "allow-all",
        verdict: RuleVerdict::Allow { reason: None },
    })]);

    let empty_tool = ToolRequest::new(
        RequestId::new("req-bad-1"),
        "   ",
        json!({}),
        ActorContext::new("agent"),
    );
    let out1 = engine.evaluate(&empty_tool, &sample_context(), &clock)?;
    assert!(out1.decision.is_denied());
    assert_eq!(out1.decision.reason_code, ReasonCode::MalformedRequest);
    assert!(out1.permit.is_none());

    let nul_tool = ToolRequest::new(
        RequestId::new("req-bad-2"),
        "fs_read\0evil",
        json!({}),
        ActorContext::new("agent"),
    );
    let out2 = engine.evaluate(&nul_tool, &sample_context(), &clock)?;
    assert!(out2.decision.is_denied());
    assert_eq!(out2.decision.reason_code, ReasonCode::MalformedRequest);
    assert!(out2.permit.is_none());

    Ok(())
}

#[test]
fn fail_closed_on_request_id_control_characters() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(7_500);
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(StaticRule {
        id: "allow-all",
        verdict: RuleVerdict::Allow { reason: None },
    })]);
    let ctx = sample_context();

    for bad_id in [
        "req-\x1b[31mevil",
        "\x1b",
        "req-\nid",
        "req-\rid",
        "req-\0id",
    ] {
        let req = ToolRequest::new(
            RequestId::new(bad_id),
            "fs_read",
            json!({"path": "/workspace/README.md"}),
            ActorContext::new("agent"),
        );
        let validation_err = req
            .validate()
            .err()
            .ok_or("expected control char RequestId validation error")?;
        assert_eq!(
            validation_err,
            CoreError::InvalidRequest {
                reason: "request id must not contain control characters".to_owned(),
            }
        );

        let outcome = engine.evaluate(&req, &ctx, &clock)?;
        assert!(outcome.decision.is_denied());
        assert_eq!(outcome.decision.reason_code, ReasonCode::MalformedRequest);
        assert!(outcome.permit.is_none());
        assert!(outcome.approval_challenge.is_none());
    }

    Ok(())
}

#[test]
fn require_approval_withholds_permit_until_valid_receipt() -> Result<(), Box<dyn std::error::Error>>
{
    let clock = FixedClock::new(10_000);
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(StaticRule {
        id: "require-human",
        verdict: RuleVerdict::RequireApproval {
            reason: "destructive tool".to_owned(),
        },
    })]);

    let req = sample_request();
    let ctx = sample_context();
    let outcome = engine.evaluate(&req, &ctx, &clock)?;

    assert!(outcome.decision.requires_approval());
    assert!(outcome.permit.is_none());

    let challenge = outcome
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    assert_eq!(challenge.canonical_digest(), outcome.trace.canonical_digest);

    // Tampered receipt digest must fail (consumes challenge by value).
    let tampered_receipt = ApprovalReceipt {
        request_id: req.id.clone(),
        canonical_digest: "0000tampered".to_owned(),
        approver: "alice".to_owned(),
        outcome: ApprovalOutcome::Approved,
        decided_at_ns: clock.now_ns(),
    };
    let err = engine.issue_approved_permit(&req, &ctx, challenge, &tampered_receipt, &clock);
    assert!(matches!(err, Err(CoreError::ApprovalDigestMismatch { .. })));

    // Rejected receipt must fail.
    let challenge_rej = engine
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    let reject_provider = MockApprovalProvider {
        outcome: ApprovalOutcome::Rejected {
            reason: "operator declined".to_owned(),
        },
        approver: "alice",
    };
    let rejected_receipt = reject_provider.request_approval(&challenge_rej, &clock)?;
    let err_rej =
        engine.issue_approved_permit(&req, &ctx, challenge_rej, &rejected_receipt, &clock);
    assert!(matches!(err_rej, Err(CoreError::ApprovalRejected { .. })));

    // Valid receipt issues ExecutionPermit + ApprovedByHuman trace.
    let challenge_ok = engine
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    clock.advance_ns(500);
    let approve_provider = MockApprovalProvider {
        outcome: ApprovalOutcome::Approved,
        approver: "alice",
    };
    let valid_receipt = approve_provider.request_approval(&challenge_ok, &clock)?;
    let (permit, approval_trace) =
        engine.issue_approved_permit(&req, &ctx, challenge_ok, &valid_receipt, &clock)?;

    assert_eq!(permit.approved_by(), Some("alice"));
    assert_eq!(approval_trace.decision.kind, DecisionKind::Allow);
    assert_eq!(
        approval_trace.decision.reason_code,
        ReasonCode::ApprovedByHuman
    );
    assert!(approval_trace.verify_digest()?);

    let exec_out = MockExecutor.execute(permit, &req)?;
    assert!(exec_out.contains("approved_by=Some(\"alice\")"));
    Ok(())
}

#[test]
fn issue_approved_permit_rejects_cross_engine_and_invalid_receipts()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(20_000);
    let engine_a = PolicyEngine::with_default_strategy(vec![Box::new(StaticRule {
        id: "require-a",
        verdict: RuleVerdict::RequireApproval {
            reason: "needs approval".to_owned(),
        },
    })]);
    let engine_b = PolicyEngine::with_default_strategy(vec![Box::new(StaticRule {
        id: "require-b",
        verdict: RuleVerdict::RequireApproval {
            reason: "needs approval".to_owned(),
        },
    })]);

    let req = sample_request();
    let ctx = sample_context();

    // Cross-engine challenge must fail.
    let challenge_a = engine_a
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    let receipt_a = ApprovalReceipt {
        request_id: req.id.clone(),
        canonical_digest: challenge_a.canonical_digest().to_owned(),
        approver: "alice".to_owned(),
        outcome: ApprovalOutcome::Approved,
        decided_at_ns: clock.now_ns(),
    };
    let cross_err = engine_b.issue_approved_permit(&req, &ctx, challenge_a, &receipt_a, &clock);
    assert!(matches!(
        cross_err,
        Err(CoreError::ApprovalDigestMismatch { .. })
    ));

    // Empty approver must fail.
    let challenge_empty = engine_a
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    let empty_approver = ApprovalReceipt {
        request_id: req.id.clone(),
        canonical_digest: challenge_empty.canonical_digest().to_owned(),
        approver: "   ".to_owned(),
        outcome: ApprovalOutcome::Approved,
        decided_at_ns: clock.now_ns(),
    };
    let empty_err =
        engine_a.issue_approved_permit(&req, &ctx, challenge_empty, &empty_approver, &clock);
    assert!(matches!(empty_err, Err(CoreError::ApprovalRejected { .. })));

    // Backdated receipt must fail.
    let challenge_backdated = engine_a
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    let backdated = ApprovalReceipt {
        request_id: req.id.clone(),
        canonical_digest: challenge_backdated.canonical_digest().to_owned(),
        approver: "alice".to_owned(),
        outcome: ApprovalOutcome::Approved,
        decided_at_ns: 19_999,
    };
    let back_err =
        engine_a.issue_approved_permit(&req, &ctx, challenge_backdated, &backdated, &clock);
    assert!(matches!(back_err, Err(CoreError::ApprovalRejected { .. })));

    Ok(())
}

#[test]
fn stateful_rule_is_deterministically_driven_by_fixed_clock()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000);
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(WindowedCounterRule::new(
        "rate-limit",
        100,
        2,
        1_000,
    ))]);

    let req = sample_request();
    let ctx = sample_context();

    assert!(engine.evaluate(&req, &ctx, &clock)?.decision.is_allowed());
    assert!(engine.evaluate(&req, &ctx, &clock)?.decision.is_allowed());

    let third = engine.evaluate(&req, &ctx, &clock)?;
    assert!(third.decision.is_denied());
    assert!(third.permit.is_none());

    // Advance clock past the 100ns window -> deterministic reset.
    clock.advance_ns(100);
    assert!(engine.evaluate(&req, &ctx, &clock)?.decision.is_allowed());
    Ok(())
}

#[test]
fn policy_engine_loads_from_policy_source() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(9_000);
    let engine =
        PolicyEngine::from_source(&StaticPolicySource, EvaluationStrategy::ShortCircuitOnDeny)?;
    assert_eq!(engine.rule_count(), 1);
    let outcome = engine.evaluate(&sample_request(), &sample_context(), &clock)?;
    assert!(outcome.decision.is_allowed());
    Ok(())
}

struct FingerprintedRule {
    id: &'static str,
    fingerprint: Vec<u8>,
}

impl PolicyRule for FingerprintedRule {
    fn id(&self) -> &str {
        self.id
    }

    fn evaluate(
        &self,
        _req: &ToolRequest,
        _ctx: &PolicyContext,
        _clock: &dyn Clock,
    ) -> Result<RuleVerdict, CoreError> {
        Ok(RuleVerdict::RequireApproval {
            reason: "needs approval".to_owned(),
        })
    }

    fn config_fingerprint(&self) -> Vec<u8> {
        self.fingerprint.clone()
    }
}

struct TickingClock {
    ticks: std::sync::atomic::AtomicI64,
}

impl Clock for TickingClock {
    fn now_ns(&self) -> i64 {
        self.ticks
            .fetch_add(100, std::sync::atomic::Ordering::SeqCst)
    }
}

struct TimestampRecordingRule {
    id: &'static str,
    seen: Mutex<Vec<i64>>,
}

impl PolicyRule for TimestampRecordingRule {
    fn id(&self) -> &str {
        self.id
    }

    fn evaluate(
        &self,
        _req: &ToolRequest,
        _ctx: &PolicyContext,
        clock: &dyn Clock,
    ) -> Result<RuleVerdict, CoreError> {
        let mut guard = self.seen.lock().map_err(|_| CoreError::RuleEvaluation {
            rule_id: self.id.to_owned(),
            message: "mutex poisoned".to_owned(),
        })?;
        guard.push(clock.now_ns());
        Ok(RuleVerdict::Allow { reason: None })
    }
}

#[test]
fn ruleset_digest_includes_config_fingerprint_even_with_same_rule_id()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(30_000);
    let engine_v1 = PolicyEngine::with_default_strategy(vec![Box::new(FingerprintedRule {
        id: "shared-id",
        fingerprint: b"v1".to_vec(),
    })]);
    let engine_v2 = PolicyEngine::with_default_strategy(vec![Box::new(FingerprintedRule {
        id: "shared-id",
        fingerprint: b"v2".to_vec(),
    })]);

    assert_ne!(engine_v1.ruleset_digest(), engine_v2.ruleset_digest());

    let req = sample_request();
    let ctx = sample_context();
    let challenge = engine_v1
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    let receipt = ApprovalReceipt {
        request_id: req.id.clone(),
        canonical_digest: challenge.canonical_digest().to_owned(),
        approver: "alice".to_owned(),
        outcome: ApprovalOutcome::Approved,
        decided_at_ns: clock.now_ns(),
    };
    let err = engine_v2.issue_approved_permit(&req, &ctx, challenge, &receipt, &clock);
    assert!(matches!(err, Err(CoreError::ApprovalDigestMismatch { .. })));
    Ok(())
}

#[test]
fn evaluate_freezes_clock_across_all_rules_in_single_evaluation()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = TickingClock {
        ticks: std::sync::atomic::AtomicI64::new(5_000),
    };
    let r1 = std::sync::Arc::new(TimestampRecordingRule {
        id: "r1",
        seen: Mutex::new(Vec::new()),
    });
    let r2 = std::sync::Arc::new(TimestampRecordingRule {
        id: "r2",
        seen: Mutex::new(Vec::new()),
    });

    struct ArcRule(std::sync::Arc<TimestampRecordingRule>);
    impl PolicyRule for ArcRule {
        fn id(&self) -> &str {
            self.0.id()
        }
        fn evaluate(
            &self,
            req: &ToolRequest,
            ctx: &PolicyContext,
            clock: &dyn Clock,
        ) -> Result<RuleVerdict, CoreError> {
            self.0.evaluate(req, ctx, clock)
        }
    }

    let engine = PolicyEngine::with_default_strategy(vec![
        Box::new(ArcRule(std::sync::Arc::clone(&r1))),
        Box::new(ArcRule(std::sync::Arc::clone(&r2))),
    ]);
    let outcome = engine.evaluate(&sample_request(), &sample_context(), &clock)?;
    assert_eq!(outcome.trace.timestamp_ns, 5_000);
    assert_eq!(*r1.seen.lock().map_err(|_| "poisoned")?, vec![5_000]);
    assert_eq!(*r2.seen.lock().map_err(|_| "poisoned")?, vec![5_000]);
    Ok(())
}
