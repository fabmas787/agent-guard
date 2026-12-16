use std::fs;

use agent_guard_audit::{AuditError, AuditSink, JsonlAuditSink, ReplayEngine};
use agent_guard_core::{
    ActorContext, EvaluationStrategy, FixedClock, PolicyContext, PolicyEngine, RequestId,
    ToolRequest,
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
    use agent_guard_core::{ApprovalOutcome, ApprovalReceipt, Clock};

    let dir = tempdir()?;
    let log_path = dir.path().join("approval_replay.jsonl");
    let sink = JsonlAuditSink::open(&log_path, false)?;

    let make_engine = || -> Result<PolicyEngine, Box<dyn std::error::Error>> {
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
        Ok(PolicyEngine::new(
            vec![Box::new(budget_rule), Box::new(tools_rule)],
            EvaluationStrategy::ShortCircuitOnDeny,
        ))
    };

    let engine_live = make_engine()?;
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
    let receipt = ApprovalReceipt {
        request_id: write_req.id.clone(),
        canonical_digest: challenge.canonical_digest().to_owned(),
        approver: "operator".to_owned(),
        outcome: ApprovalOutcome::Approved,
        decided_at_ns: clock.now_ns(),
    };
    let (_permit, approval_trace) =
        engine_live.issue_approved_permit(&write_req, &ctx, challenge, &receipt, &clock)?;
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

    // Replay with fresh engine -> 3/3 matched, 0 drifts.
    let report = ReplayEngine::replay_jsonl_file(&make_engine()?, &log_path)?;
    assert_eq!(report.total_entries, 3);
    assert_eq!(report.matched, 3);
    assert!(report.is_clean());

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
