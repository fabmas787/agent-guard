use std::fs;

use agent_guard_audit::{AuditError, AuditSink, JsonlAuditSink, ReplayEngine};
use agent_guard_core::{
    ActorContext, EvaluationStrategy, FixedClock, PolicyContext, PolicyEngine, RequestId,
    ToolRequest, approval_channel,
};
use agent_guard_policies::{BudgetScope, RateBudgetConfig, RateBudgetRule, ToolListRule};
use serde_json::json;
use tempfile::tempdir;

fn make_stateful_engine() -> Result<PolicyEngine, Box<dyn std::error::Error>> {
    let mut budget_cfg = RateBudgetConfig::new("rate-limit", 1_000);
    budget_cfg.max_calls_per_window = Some(2);
    budget_cfg.scope = BudgetScope::PerActor;

    let budget_rule = RateBudgetRule::from_config(budget_cfg)?;
    let allow_rule = ToolListRule::new("tools", &["fs_read".to_owned()], &[], &[], true)?;

    Ok(PolicyEngine::new(
        vec![Box::new(budget_rule), Box::new(allow_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    ))
}

#[test]
fn replay_engine_reproduces_stateful_session_with_zero_drifts()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let log_path = dir.path().join("session.jsonl");
    let sink = JsonlAuditSink::open(&log_path, false)?;

    let engine_live = make_stateful_engine()?;
    let clock = FixedClock::new(10_000);
    let ctx = PolicyContext::new("prod");

    let timestamps = [10_000_i64, 10_100, 10_200, 11_000];
    for (idx, ts) in timestamps.iter().enumerate() {
        clock.set_ns(*ts);
        let req = ToolRequest::new(
            RequestId::new(format!("req-{idx}")),
            "fs_read",
            json!({"path": "/workspace/file.txt"}),
            ActorContext::new("alice"),
        );
        let outcome = engine_live.evaluate(&req, &ctx, &clock)?;
        // Calls 0, 1 allowed; call 2 denied by rate limit; call 3 allowed after window reset.
        if idx == 2 {
            assert!(outcome.decision.is_denied());
        } else {
            assert!(outcome.decision.is_allowed());
        }
        sink.append(&outcome.trace)?;
    }
    sink.flush()?;

    // Replay with a fresh stateful engine instance -> must match 4/4 with zero drifts.
    let engine_replay = make_stateful_engine()?;
    let report = ReplayEngine::replay_jsonl_file(&engine_replay, &log_path)?;
    assert_eq!(report.total_entries, 4);
    assert_eq!(report.matched, 4);
    assert!(report.is_clean());
    assert!(report.drifts.is_empty());

    Ok(())
}

#[test]
fn replay_engine_detects_policy_drift_and_rejects_tampered_logs()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let log_path = dir.path().join("drift.jsonl");
    let sink = JsonlAuditSink::open(&log_path, false)?;

    let engine_v1 = make_stateful_engine()?;
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("prod");

    for idx in 0..2 {
        clock.advance_ns(10);
        let req = ToolRequest::new(
            RequestId::new(format!("req-{idx}")),
            "fs_read",
            json!({"path": "/workspace/file.txt"}),
            ActorContext::new("alice"),
        );
        let outcome = engine_v1.evaluate(&req, &ctx, &clock)?;
        sink.append(&outcome.trace)?;
    }
    sink.flush()?;

    // Stricter v2 engine denies `fs_read` -> replay must report 2 drifts.
    let stricter_rule = ToolListRule::new("tools", &[], &["fs_read".to_owned()], &[], true)?;
    let engine_v2 = PolicyEngine::new(
        vec![Box::new(stricter_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let report = ReplayEngine::replay_jsonl_file(&engine_v2, &log_path)?;
    assert_eq!(report.total_entries, 2);
    assert_eq!(report.matched, 0);
    assert!(!report.is_clean());
    assert_eq!(report.drifts.len(), 2);

    // Tampered log must fail closed before replaying.
    let content = fs::read_to_string(&log_path)?;
    let tampered = content.replacen("req-0", "req-X", 1);
    fs::write(&log_path, tampered)?;
    let err = ReplayEngine::replay_jsonl_file(&engine_v2, &log_path);
    assert!(matches!(err, Err(AuditError::TraceDigestMismatch { .. })));

    Ok(())
}

#[test]
fn replay_engine_handles_approved_by_human_without_false_drift_or_double_budget()
-> Result<(), Box<dyn std::error::Error>> {
    use agent_guard_core::{ApprovalOutcome, ApprovalVerifier, Clock};

    let dir = tempdir()?;
    let log_path = dir.path().join("approval_replay.jsonl");
    let sink = JsonlAuditSink::open(&log_path, false)?;
    let (signer, verifier) = approval_channel(b"0123456789abcdef0123456789abcdef")?;

    let make_engine =
        |v: Option<ApprovalVerifier>| -> Result<PolicyEngine, Box<dyn std::error::Error>> {
            let mut budget_cfg = RateBudgetConfig::new("rate-limit", 10_000);
            budget_cfg.max_calls_per_window = Some(2);
            budget_cfg.scope = BudgetScope::PerActor;
            let budget_rule = RateBudgetRule::from_config(budget_cfg)?;
            let tools_rule = ToolListRule::new(
                "tools",
                &["read_file".to_owned()],
                &[],
                &["write_file".to_owned()],
                true,
            )?;
            let mut engine = PolicyEngine::new(
                vec![Box::new(budget_rule), Box::new(tools_rule)],
                EvaluationStrategy::ShortCircuitOnDeny,
            );
            if let Some(ver) = v {
                engine = engine.with_approval_verifier(ver);
            }
            Ok(engine)
        };

    let engine_live = make_engine(Some(verifier.clone()))?;
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("prod");

    let write_req = ToolRequest::new(
        RequestId::new("req-approve"),
        "write_file",
        json!({"path": "/workspace/out.txt"}),
        ActorContext::new("alice"),
    );
    let eval1 = engine_live.evaluate(&write_req, &ctx, &clock)?;
    assert!(eval1.decision.requires_approval());
    sink.append(&eval1.trace)?;

    let challenge = eval1
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    clock.advance_ns(100);
    let receipt = signer.sign(
        &challenge,
        "operator",
        ApprovalOutcome::Approved,
        clock.now_ns(),
    )?;
    let (_permit, approval_trace) =
        engine_live.issue_approved_permit(&write_req, &ctx, &challenge, &receipt, &clock)?;
    sink.append(&approval_trace)?;

    // 2nd budget call must still be allowed (approval trace must not double-count budget).
    clock.advance_ns(100);
    let read_req = ToolRequest::new(
        RequestId::new("req-read"),
        "read_file",
        json!({"path": "/workspace/in.txt"}),
        ActorContext::new("alice"),
    );
    let eval2 = engine_live.evaluate(&read_req, &ctx, &clock)?;
    assert!(eval2.decision.is_allowed());
    sink.append(&eval2.trace)?;
    sink.flush()?;

    // Replay with fresh engine + verifier -> 3/3 matched, 0 drifts.
    let report = ReplayEngine::replay_jsonl_file(&make_engine(Some(verifier))?, &log_path)?;
    assert_eq!(report.total_entries, 3);
    assert_eq!(report.matched, 3);
    assert!(report.is_clean());

    // Replay WITHOUT verifier must NOT accept ApprovedByHuman -> drifts starting at entry 1.
    let unverified_report = ReplayEngine::replay_jsonl_file(&make_engine(None)?, &log_path)?;
    assert!(!unverified_report.is_clean());
    assert_eq!(
        unverified_report.drifts.first().map(|d| d.sequence),
        Some(1)
    );

    // If `write_file` is moved to denylist, both RequireApproval and ApprovedByHuman drift.
    let stricter_engine = PolicyEngine::new(
        vec![Box::new(ToolListRule::new(
            "tools",
            &["read_file".to_owned()],
            &["write_file".to_owned()],
            &[],
            true,
        )?)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let drift_report = ReplayEngine::replay_jsonl_file(&stricter_engine, &log_path)?;
    assert_eq!(drift_report.drifts.len(), 2);

    Ok(())
}

#[test]
fn replay_engine_handles_closure_traces_without_double_budget()
-> Result<(), Box<dyn std::error::Error>> {
    use agent_guard_core::{
        ApprovalOutcome, ApprovalVerifier, Clock, DecisionKind, ExecutionTrace, PolicyDecision,
        ReasonCode, TRACE_SCHEMA_VERSION,
    };

    let dir = tempdir()?;
    let log_path = dir.path().join("closure_replay.jsonl");
    let sink = JsonlAuditSink::open(&log_path, false)?;
    let (signer, verifier) = approval_channel(b"0123456789abcdef0123456789abcdef")?;

    let make_engine = |v: ApprovalVerifier| -> Result<PolicyEngine, Box<dyn std::error::Error>> {
        let mut budget_cfg = RateBudgetConfig::new("rate-limit", 10_000);
        budget_cfg.max_calls_per_window = Some(3);
        budget_cfg.scope = BudgetScope::PerActor;
        let budget_rule = RateBudgetRule::from_config(budget_cfg)?;
        let tools_rule = ToolListRule::new(
            "tools",
            &["read_file".to_owned()],
            &[],
            &["write_file".to_owned()],
            true,
        )?;
        Ok(PolicyEngine::new(
            vec![Box::new(budget_rule), Box::new(tools_rule)],
            EvaluationStrategy::ShortCircuitOnDeny,
        )
        .with_approval_verifier(v))
    };

    let engine_live = make_engine(verifier.clone())?;
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("prod");

    // 1. RequireApproval -> ApprovalDeniedOrUnavailable (budget 1/3)
    let req1 = ToolRequest::new(
        RequestId::new("req-deny-approval"),
        "write_file",
        json!({"path": "/workspace/denied.txt"}),
        ActorContext::new("alice"),
    );
    let eval1 = engine_live.evaluate(&req1, &ctx, &clock)?;
    assert!(eval1.decision.requires_approval());
    sink.append(&eval1.trace)?;

    clock.advance_ns(50);
    let denied_closure = ExecutionTrace {
        schema_version: TRACE_SCHEMA_VERSION,
        timestamp_ns: clock.now_ns(),
        request: req1,
        context: ctx.clone(),
        decision: PolicyDecision {
            kind: DecisionKind::Deny,
            reason_code: ReasonCode::ApprovalDeniedOrUnavailable,
            reason: "operator rejected approval".to_owned(),
            deciding_rule_id: None,
        },
        rule_hits: vec![],
        canonical_digest: eval1.trace.canonical_digest,
        approval_evidence: None,
    };
    sink.append(&denied_closure)?;

    // 2. Allow -> RuntimeVerificationBlocked (budget 2/3)
    clock.advance_ns(50);
    let req2 = ToolRequest::new(
        RequestId::new("req-runtime-block"),
        "read_file",
        json!({"path": "/workspace/escape"}),
        ActorContext::new("alice"),
    );
    let eval2 = engine_live.evaluate(&req2, &ctx, &clock)?;
    assert!(eval2.decision.is_allowed());
    sink.append(&eval2.trace)?;

    clock.advance_ns(50);
    let blocked_closure = ExecutionTrace {
        schema_version: TRACE_SCHEMA_VERSION,
        timestamp_ns: clock.now_ns(),
        request: req2,
        context: ctx.clone(),
        decision: PolicyDecision {
            kind: DecisionKind::Deny,
            reason_code: ReasonCode::RuntimeVerificationBlocked,
            reason: "symlink escape blocked at runtime".to_owned(),
            deciding_rule_id: None,
        },
        rule_hits: vec![],
        canonical_digest: eval2.trace.canonical_digest,
        approval_evidence: None,
    };
    sink.append(&blocked_closure)?;

    // 3. RequireApproval -> ApprovedByHuman -> RuntimeVerificationBlocked (budget 3/3)
    clock.advance_ns(50);
    let req3 = ToolRequest::new(
        RequestId::new("req-approved-then-blocked"),
        "write_file",
        json!({"path": "/workspace/approved_escape"}),
        ActorContext::new("alice"),
    );
    let eval3 = engine_live.evaluate(&req3, &ctx, &clock)?;
    assert!(eval3.decision.requires_approval());
    sink.append(&eval3.trace)?;

    let challenge = eval3
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    clock.advance_ns(50);
    let receipt = signer.sign(
        &challenge,
        "operator",
        ApprovalOutcome::Approved,
        clock.now_ns(),
    )?;
    let (_permit, approval_trace) =
        engine_live.issue_approved_permit(&req3, &ctx, &challenge, &receipt, &clock)?;
    sink.append(&approval_trace)?;

    clock.advance_ns(50);
    let approved_blocked_closure = ExecutionTrace {
        schema_version: TRACE_SCHEMA_VERSION,
        timestamp_ns: clock.now_ns(),
        request: req3,
        context: ctx,
        decision: PolicyDecision {
            kind: DecisionKind::Deny,
            reason_code: ReasonCode::RuntimeVerificationBlocked,
            reason: "post-approval runtime verification blocked".to_owned(),
            deciding_rule_id: None,
        },
        rule_hits: vec![],
        canonical_digest: eval3.trace.canonical_digest,
        approval_evidence: None,
    };
    sink.append(&approved_blocked_closure)?;
    sink.flush()?;

    // Replay with a fresh engine (max 3 calls): all 7 entries must match with 0 drifts.
    let report = ReplayEngine::replay_jsonl_file(&make_engine(verifier)?, &log_path)?;
    assert_eq!(report.total_entries, 7);
    assert_eq!(report.matched, 7);
    assert!(report.is_clean(), "expected clean replay: {report:?}");

    Ok(())
}

#[test]
fn replay_engine_detects_drift_for_orphan_and_duplicate_closure_traces()
-> Result<(), Box<dyn std::error::Error>> {
    use agent_guard_core::{
        DecisionKind, ExecutionTrace, PolicyDecision, ReasonCode, TRACE_SCHEMA_VERSION,
    };

    let engine = PolicyEngine::new(
        vec![Box::new(ToolListRule::new(
            "tools",
            &["read_file".to_owned()],
            &[],
            &["write_file".to_owned()],
            true,
        )?)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let ctx = PolicyContext::new("prod");

    // 1. Orphan ApprovalDeniedOrUnavailable without preceding RequireApproval.
    {
        let dir = tempdir()?;
        let path = dir.path().join("orphan_approval_denied.jsonl");
        let sink = JsonlAuditSink::open(&path, false)?;
        let req = ToolRequest::new(
            RequestId::new("orphan-1"),
            "write_file",
            json!({"path": "/workspace/x"}),
            ActorContext::new("alice"),
        );
        let digest = ExecutionTrace::compute_canonical_digest(&req, &ctx)?;
        let trace = ExecutionTrace {
            schema_version: TRACE_SCHEMA_VERSION,
            timestamp_ns: 1_000,
            request: req,
            context: ctx.clone(),
            decision: PolicyDecision {
                kind: DecisionKind::Deny,
                reason_code: ReasonCode::ApprovalDeniedOrUnavailable,
                reason: "injected approval denial".to_owned(),
                deciding_rule_id: None,
            },
            rule_hits: vec![],
            canonical_digest: digest,
            approval_evidence: None,
        };
        sink.append(&trace)?;
        sink.flush()?;

        let report = ReplayEngine::replay_jsonl_file(&engine, &path)?;
        assert_eq!(report.total_entries, 1);
        assert_eq!(report.matched, 0);
        assert!(!report.is_clean());
        assert_eq!(report.drifts.len(), 1);
    }

    // 2. Orphan RuntimeVerificationBlocked without preceding Allow.
    {
        let dir = tempdir()?;
        let path = dir.path().join("orphan_runtime_blocked.jsonl");
        let sink = JsonlAuditSink::open(&path, false)?;
        let req = ToolRequest::new(
            RequestId::new("orphan-2"),
            "read_file",
            json!({"path": "/workspace/x"}),
            ActorContext::new("alice"),
        );
        let digest = ExecutionTrace::compute_canonical_digest(&req, &ctx)?;
        let trace = ExecutionTrace {
            schema_version: TRACE_SCHEMA_VERSION,
            timestamp_ns: 2_000,
            request: req,
            context: ctx.clone(),
            decision: PolicyDecision {
                kind: DecisionKind::Deny,
                reason_code: ReasonCode::RuntimeVerificationBlocked,
                reason: "injected runtime block".to_owned(),
                deciding_rule_id: None,
            },
            rule_hits: vec![],
            canonical_digest: digest,
            approval_evidence: None,
        };
        sink.append(&trace)?;
        sink.flush()?;

        let report = ReplayEngine::replay_jsonl_file(&engine, &path)?;
        assert_eq!(report.total_entries, 1);
        assert_eq!(report.matched, 0);
        assert!(!report.is_clean());
        assert_eq!(report.drifts.len(), 1);
    }

    // 3. Duplicate RuntimeVerificationBlocked after a single Allow must drift on the 2nd closure.
    {
        let dir = tempdir()?;
        let path = dir.path().join("duplicate_runtime_blocked.jsonl");
        let sink = JsonlAuditSink::open(&path, false)?;
        let clock = FixedClock::new(3_000);
        let req = ToolRequest::new(
            RequestId::new("dup-1"),
            "read_file",
            json!({"path": "/workspace/x"}),
            ActorContext::new("alice"),
        );
        let eval = engine.evaluate(&req, &ctx, &clock)?;
        sink.append(&eval.trace)?;

        let closure = ExecutionTrace {
            schema_version: TRACE_SCHEMA_VERSION,
            timestamp_ns: 3_100,
            request: req,
            context: ctx,
            decision: PolicyDecision {
                kind: DecisionKind::Deny,
                reason_code: ReasonCode::RuntimeVerificationBlocked,
                reason: "runtime blocked".to_owned(),
                deciding_rule_id: None,
            },
            rule_hits: vec![],
            canonical_digest: eval.trace.canonical_digest,
            approval_evidence: None,
        };
        sink.append(&closure)?;
        sink.append(&closure)?;
        sink.flush()?;

        let report = ReplayEngine::replay_jsonl_file(&engine, &path)?;
        assert_eq!(report.total_entries, 3);
        assert_eq!(report.matched, 2);
        assert_eq!(report.drifts.len(), 1);
        assert_eq!(
            report.drifts.first().map(|d| d.sequence),
            Some(2),
            "expected drift at sequence 2"
        );
    }

    Ok(())
}

#[test]
fn hydrate_engine_preserves_window_total_and_avoids_approval_double_count()
-> Result<(), Box<dyn std::error::Error>> {
    use agent_guard_core::{
        DecisionKind, ExecutionTrace, PolicyDecision, ReasonCode, TRACE_SCHEMA_VERSION,
    };

    let make_engine =
        |max_window: u64, max_total: u64| -> Result<PolicyEngine, Box<dyn std::error::Error>> {
            let mut cfg = RateBudgetConfig::new("budget", 1_000);
            cfg.max_calls_per_window = Some(max_window);
            cfg.max_total_calls = Some(max_total);
            cfg.scope = BudgetScope::PerActor;
            let tools = ToolListRule::new(
                "tools",
                &["read_file".to_owned()],
                &[],
                &["write_file".to_owned()],
                true,
            )?;
            Ok(PolicyEngine::new(
                vec![Box::new(RateBudgetRule::from_config(cfg)?), Box::new(tools)],
                EvaluationStrategy::ShortCircuitOnDeny,
            ))
        };

    let dir = tempdir()?;
    let log_path = dir.path().join("hydrate.jsonl");
    let sink = JsonlAuditSink::open(&log_path, false)?;
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("local");

    let live1 = make_engine(2, 3)?;
    // 1st call: write_file -> RequireApproval + synthetic ApprovedByHuman follow-up.
    // Must count as 1 call, NOT 2!
    let r1 = ToolRequest::new(
        RequestId::new("h1"),
        "write_file",
        json!({"path": "/workspace/a.txt", "content": "x"}),
        ActorContext::new("alice"),
    );
    let eval1 = live1.evaluate(&r1, &ctx, &clock)?;
    assert!(eval1.decision.requires_approval());
    sink.append(&eval1.trace)?;
    sink.append(&ExecutionTrace {
        schema_version: TRACE_SCHEMA_VERSION,
        timestamp_ns: 1_010,
        request: r1,
        context: ctx.clone(),
        decision: PolicyDecision {
            kind: DecisionKind::Allow,
            reason_code: ReasonCode::ApprovedByHuman,
            reason: "approved".to_owned(),
            deciding_rule_id: None,
        },
        rule_hits: vec![],
        canonical_digest: eval1.trace.canonical_digest,
        approval_evidence: None,
    })?;
    sink.flush()?;

    // Restart with fresh engine hydrated from log.
    let live2 = make_engine(2, 3)?;
    let hydrated = ReplayEngine::hydrate_engine_from_jsonl(&live2, &log_path, 1024 * 1024)?;
    assert_eq!(hydrated, 1);

    // 2nd call in same window -> still allowed (only 1 counted so far).
    clock.set_ns(1_100);
    let r2 = ToolRequest::new(
        RequestId::new("h2"),
        "read_file",
        json!({"path": "/workspace/a.txt"}),
        ActorContext::new("alice"),
    );
    let eval2 = live2.evaluate(&r2, &ctx, &clock)?;
    assert!(eval2.decision.is_allowed());
    sink.append(&eval2.trace)?;

    // 3rd call in same window -> denied by max_calls_per_window=2.
    clock.set_ns(1_200);
    let r3 = ToolRequest::new(
        RequestId::new("h3"),
        "read_file",
        json!({"path": "/workspace/a.txt"}),
        ActorContext::new("alice"),
    );
    let eval3 = live2.evaluate(&r3, &ctx, &clock)?;
    assert!(eval3.decision.is_denied());
    sink.append(&eval3.trace)?;

    // 4th call after window reset (t=2_100 >= 1_000 + 1_000) -> allowed (total_calls=3 == max_total).
    clock.set_ns(2_100);
    let r4 = ToolRequest::new(
        RequestId::new("h4"),
        "read_file",
        json!({"path": "/workspace/a.txt"}),
        ActorContext::new("alice"),
    );
    let eval4 = live2.evaluate(&r4, &ctx, &clock)?;
    assert!(eval4.decision.is_allowed());
    sink.append(&eval4.trace)?;

    // 5th call in new window -> denied by max_total_calls=3.
    clock.set_ns(2_200);
    let r5 = ToolRequest::new(
        RequestId::new("h5"),
        "read_file",
        json!({"path": "/workspace/a.txt"}),
        ActorContext::new("alice"),
    );
    let eval5 = live2.evaluate(&r5, &ctx, &clock)?;
    assert!(eval5.decision.is_denied());
    sink.append(&eval5.trace)?;
    sink.flush()?;

    // Verify replay across the combined multi-restart log reports zero drifts
    // (aside from synthetic unsigned ApprovedByHuman which has no HMAC key here).
    let live3 = make_engine(2, 3)?;
    assert_eq!(
        ReplayEngine::hydrate_engine_from_jsonl(&live3, &log_path, 1024 * 1024)?,
        5
    );
    clock.set_ns(3_500);
    let eval6 = live3.evaluate(
        &ToolRequest::new(
            RequestId::new("h6"),
            "read_file",
            json!({"path": "/workspace/a.txt"}),
            ActorContext::new("alice"),
        ),
        &ctx,
        &clock,
    )?;
    assert!(eval6.decision.is_denied());

    // Confirm a clean allow/deny multi-restart log replays with 0 drifts.
    let clean_path = dir.path().join("clean_hydrate.jsonl");
    let clean_sink = JsonlAuditSink::open(&clean_path, false)?;
    let c1 = make_engine(1, 2)?;
    clock.set_ns(10_000);
    let ce1 = c1.evaluate(
        &ToolRequest::new(
            RequestId::new("c1"),
            "read_file",
            json!({}),
            ActorContext::new("bob"),
        ),
        &ctx,
        &clock,
    )?;
    assert!(ce1.decision.is_allowed());
    clean_sink.append(&ce1.trace)?;
    clean_sink.flush()?;

    let c2 = make_engine(1, 2)?;
    assert_eq!(
        ReplayEngine::hydrate_engine_from_jsonl(&c2, &clean_path, 1024 * 1024)?,
        1
    );
    clock.set_ns(10_100);
    let ce2 = c2.evaluate(
        &ToolRequest::new(
            RequestId::new("c2"),
            "read_file",
            json!({}),
            ActorContext::new("bob"),
        ),
        &ctx,
        &clock,
    )?;
    assert!(ce2.decision.is_denied());
    clean_sink.append(&ce2.trace)?;
    clean_sink.flush()?;

    let report = ReplayEngine::replay_jsonl_file(&make_engine(1, 2)?, &clean_path)?;
    assert!(report.is_clean());
    assert_eq!(report.total_entries, 2);

    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn hydrate_engine_from_sqlite_persists_quota_across_restarts()
-> Result<(), Box<dyn std::error::Error>> {
    use agent_guard_audit::SqliteAuditSink;

    let make_engine = |max_window: u64| -> Result<PolicyEngine, Box<dyn std::error::Error>> {
        let mut cfg = RateBudgetConfig::new("budget", 60_000_000_000);
        cfg.max_calls_per_window = Some(max_window);
        cfg.scope = BudgetScope::PerActor;
        let tools = ToolListRule::new("tools", &["read_file".to_owned()], &[], &[], true)?;
        Ok(PolicyEngine::new(
            vec![Box::new(RateBudgetRule::from_config(cfg)?), Box::new(tools)],
            EvaluationStrategy::ShortCircuitOnDeny,
        ))
    };

    let dir = tempdir()?;
    let db_path = dir.path().join("audit.db");
    let sink = SqliteAuditSink::open(&db_path, false)?;
    let clock = FixedClock::new(100_000);
    let ctx = PolicyContext::new("local");

    let e1 = make_engine(1)?;
    let out1 = e1.evaluate(
        &ToolRequest::new(
            RequestId::new("s1"),
            "read_file",
            json!({}),
            ActorContext::new("alice"),
        ),
        &ctx,
        &clock,
    )?;
    assert!(out1.decision.is_allowed());
    sink.append(&out1.trace)?;
    sink.flush()?;
    drop(sink);

    let e2 = make_engine(1)?;
    assert_eq!(
        ReplayEngine::hydrate_engine_from_sqlite(&e2, &db_path, 1024 * 1024)?,
        1
    );
    clock.set_ns(200_000);
    let out2 = e2.evaluate(
        &ToolRequest::new(
            RequestId::new("s2"),
            "read_file",
            json!({}),
            ActorContext::new("alice"),
        ),
        &ctx,
        &clock,
    )?;
    assert!(out2.decision.is_denied());
    let sink2 = SqliteAuditSink::open(&db_path, false)?;
    sink2.append(&out2.trace)?;
    sink2.flush()?;
    drop(sink2);

    let ok_report = ReplayEngine::replay_sqlite_file(&make_engine(1)?, &db_path)?;
    assert!(ok_report.is_clean());
    assert_eq!(ok_report.total_entries, 2);

    let drift_report = ReplayEngine::replay_sqlite_file(&make_engine(5)?, &db_path)?;
    assert_eq!(drift_report.drifts.len(), 1);
    Ok(())
}
