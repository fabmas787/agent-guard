use std::collections::BTreeMap;

use agent_guard_audit::{
    AuditError, AuditOutcomeEntry, AuditRecord, AuditSink, JsonlAuditSink, ReplayEngine,
    summarize_jsonl_file, verify_record_chain,
};
#[cfg(feature = "sqlite")]
use agent_guard_audit::{SqliteAuditSink, summarize_sqlite_file};
use agent_guard_core::{
    ActorContext, EvaluationStrategy, ExecutionOutcomeKind, ExecutionOutcomeRecord, ExecutionRoute,
    FixedClock, PolicyContext, PolicyEngine, ReasonCode, RequestId, ToolRequest,
};
use agent_guard_policies::{BudgetScope, RateBudgetConfig, RateBudgetRule, ToolListRule};
use serde_json::json;
use tempfile::tempdir;

fn make_budget_engine() -> Result<PolicyEngine, Box<dyn std::error::Error>> {
    let mut budget_cfg = RateBudgetConfig::new("budget", 60_000_000_000);
    budget_cfg.max_calls_per_window = Some(1);
    budget_cfg.scope = BudgetScope::PerActor;
    let budget_rule = RateBudgetRule::from_config(budget_cfg)?;
    let allow_rule = ToolListRule::new("tools", &["read_file".to_owned()], &[], &[], true)?;
    Ok(PolicyEngine::new(
        vec![Box::new(budget_rule), Box::new(allow_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    ))
}

#[test]
fn mixed_trace_and_outcome_chain_replays_without_double_budget_and_summarizes_operations()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let jsonl_path = dir.path().join("mixed.jsonl");
    #[cfg(feature = "sqlite")]
    let sqlite_path = dir.path().join("mixed.db");

    let engine = make_budget_engine()?;

    let clock = FixedClock::new(10_000);
    let ctx = PolicyContext::new("local");
    let req = ToolRequest::new(
        RequestId::new("op-1"),
        "read_file",
        json!({"path": "/workspace/a.txt"}),
        ActorContext::new("agent").with_session_id("sess-1"),
    );

    let eval = engine.evaluate(&req, &ctx, &clock)?;
    assert!(eval.decision.is_allowed());

    let outcome = ExecutionOutcomeRecord::new(
        11_000,
        Some("sess-1".to_owned()),
        req.id.clone(),
        Some("rpc-1".to_owned()),
        req.tool_name.clone(),
        None,
        eval.trace.canonical_digest.clone(),
        ExecutionRoute::LocalGuarded,
        ExecutionOutcomeKind::Succeeded,
    );

    let jsonl_sink = JsonlAuditSink::open(&jsonl_path, false)?;
    jsonl_sink.append(&eval.trace)?;
    jsonl_sink.append_outcome(&outcome)?;
    jsonl_sink.flush()?;

    #[cfg(feature = "sqlite")]
    {
        let sqlite_sink = SqliteAuditSink::open(&sqlite_path, false)?;
        sqlite_sink.append(&eval.trace)?;
        sqlite_sink.append_outcome(&outcome)?;
        sqlite_sink.flush()?;
    }

    assert_eq!(JsonlAuditSink::verify_file(&jsonl_path)?, 2);
    #[cfg(feature = "sqlite")]
    assert_eq!(SqliteAuditSink::verify_file(&sqlite_path)?, 2);

    let records = JsonlAuditSink::read_records(&jsonl_path)?;
    assert_eq!(records.len(), 2);
    verify_record_chain(&records)?;

    #[cfg(feature = "sqlite")]
    {
        let sqlite_records = SqliteAuditSink::read_all_records(&sqlite_path)?;
        assert_eq!(sqlite_records.len(), 2);
        verify_record_chain(&sqlite_records)?;
    }

    // Replay with a fresh engine with budget=1: outcome entry must NOT trigger engine.evaluate.
    let replay_engine = make_budget_engine()?;
    let jsonl_report = ReplayEngine::replay_jsonl_file(&replay_engine, &jsonl_path)?;
    assert!(jsonl_report.is_clean());
    assert_eq!(jsonl_report.total_entries, 1);
    assert_eq!(jsonl_report.matched, 1);
    assert_eq!(jsonl_report.outcome_entries, 1);

    #[cfg(feature = "sqlite")]
    {
        let replay_engine_sqlite = make_budget_engine()?;
        let sqlite_report = ReplayEngine::replay_sqlite_file(&replay_engine_sqlite, &sqlite_path)?;
        assert!(sqlite_report.is_clean());
        assert_eq!(sqlite_report.total_entries, 1);
        assert_eq!(sqlite_report.matched, 1);
        assert_eq!(sqlite_report.outcome_entries, 1);
    }

    // Summary checks
    let jsonl_summary = summarize_jsonl_file(&jsonl_path)?;
    #[cfg(feature = "sqlite")]
    {
        let sqlite_summary = summarize_sqlite_file(&sqlite_path)?;
        assert_eq!(jsonl_summary, sqlite_summary);
    }
    assert_eq!(jsonl_summary.total_events, 2);
    assert_eq!(jsonl_summary.authorization_events, 1);
    assert_eq!(jsonl_summary.outcome_events, 1);
    assert_eq!(jsonl_summary.total_operations, 1);
    assert_eq!(jsonl_summary.legacy_operations_without_outcome, 0);
    assert_eq!(jsonl_summary.by_tool.get("read_file"), Some(&1));
    assert_eq!(jsonl_summary.by_outcome.get("succeeded"), Some(&1));

    Ok(())
}

#[test]
fn summary_groups_approval_denial_and_distinguishes_legacy_vs_unknown()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let log_path = dir.path().join("summary.jsonl");

    let allow_rule = ToolListRule::new(
        "tools",
        &["read_file".to_owned(), "write_file".to_owned()],
        &[],
        &[],
        true,
    )?;
    let engine = PolicyEngine::new(
        vec![Box::new(allow_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );

    // Use a custom approval rule? Even simpler: record a RequireApproval + Denied closure via engine,
    // or evaluate allow + legacy without outcome + explicit Unknown outcome.
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("local");
    let sink = JsonlAuditSink::open(&log_path, false)?;

    // Op 1: Allow WITHOUT outcome (legacy log) -> must be `legacy_no_outcome`, NEVER `succeeded`.
    let req_legacy = ToolRequest::new(
        RequestId::new("req-legacy"),
        "read_file",
        json!({"path": "/workspace/a.txt"}),
        ActorContext::new("agent").with_session_id("s1"),
    );
    let eval_legacy = engine.evaluate(&req_legacy, &ctx, &clock)?;
    sink.append(&eval_legacy.trace)?;

    // Op 2: Allow WITH explicit Unknown outcome -> must be `unknown`.
    let req_unknown = ToolRequest::new(
        RequestId::new("req-unknown"),
        "write_file",
        json!({"path": "/workspace/b.txt"}),
        ActorContext::new("agent").with_session_id("s1"),
    );
    let eval_unknown = engine.evaluate(&req_unknown, &ctx, &clock)?;
    sink.append(&eval_unknown.trace)?;
    sink.append_outcome(&ExecutionOutcomeRecord::new(
        2_000,
        Some("s1".to_owned()),
        req_unknown.id.clone(),
        None,
        req_unknown.tool_name.clone(),
        None,
        eval_unknown.trace.canonical_digest.clone(),
        ExecutionRoute::ForwardedUpstream,
        ExecutionOutcomeKind::Unknown,
    ))?;

    // Op 3: RequireApproval + denial closure trace (2 auth events, 1 operation).
    let req_denied = ToolRequest::new(
        RequestId::new("req-denied"),
        "write_file",
        json!({"path": "/workspace/c.txt"}),
        ActorContext::new("agent").with_session_id("s1"),
    );
    let mut req_approval_trace = engine.evaluate(&req_denied, &ctx, &clock)?.trace;
    req_approval_trace.decision.kind = agent_guard_core::DecisionKind::RequireApproval;
    req_approval_trace.decision.reason_code = ReasonCode::ApprovalRequiredByRule;
    req_approval_trace.decision.deciding_rule_id = Some("approval-rule".to_owned());
    sink.append(&req_approval_trace)?;

    let mut denial_trace = req_approval_trace.clone();
    denial_trace.timestamp_ns = 3_000;
    denial_trace.decision.kind = agent_guard_core::DecisionKind::Deny;
    denial_trace.decision.reason_code = ReasonCode::ApprovalDeniedOrUnavailable;
    denial_trace.decision.deciding_rule_id = Some("approval-rule".to_owned());
    sink.append(&denial_trace)?;
    sink.append_outcome(&ExecutionOutcomeRecord::new(
        3_500,
        Some("s1".to_owned()),
        req_denied.id.clone(),
        None,
        req_denied.tool_name.clone(),
        None,
        denial_trace.canonical_digest.clone(),
        ExecutionRoute::NotExecuted,
        ExecutionOutcomeKind::Blocked,
    ))?;
    sink.flush()?;

    let summary = summarize_jsonl_file(&log_path)?;
    assert_eq!(summary.authorization_events, 4);
    assert_eq!(summary.outcome_events, 2);
    assert_eq!(summary.total_events, 6);
    assert_eq!(summary.total_operations, 3);
    assert_eq!(summary.legacy_operations_without_outcome, 1);

    let mut expected_outcomes = BTreeMap::new();
    expected_outcomes.insert("legacy_no_outcome".to_owned(), 1);
    expected_outcomes.insert("unknown".to_owned(), 1);
    expected_outcomes.insert("blocked".to_owned(), 1);
    assert_eq!(summary.by_outcome, expected_outcomes);
    assert!(!summary.by_outcome.contains_key("succeeded"));

    Ok(())
}

#[test]
fn tampered_outcome_entry_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let log_path = dir.path().join("tamper_outcome.jsonl");

    let allow_rule = ToolListRule::new("tools", &["read_file".to_owned()], &[], &[], true)?;
    let engine = PolicyEngine::new(
        vec![Box::new(allow_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("local");
    let req = ToolRequest::new(
        RequestId::new("req-t1"),
        "read_file",
        json!({"path": "/workspace/a.txt"}),
        ActorContext::new("agent"),
    );
    let eval = engine.evaluate(&req, &ctx, &clock)?;
    let sink = JsonlAuditSink::open(&log_path, false)?;
    sink.append(&eval.trace)?;
    sink.append_outcome(&ExecutionOutcomeRecord::new(
        2_000,
        None,
        req.id.clone(),
        None,
        req.tool_name.clone(),
        None,
        eval.trace.canonical_digest.clone(),
        ExecutionRoute::LocalGuarded,
        ExecutionOutcomeKind::Succeeded,
    ))?;
    sink.flush()?;

    let raw = std::fs::read_to_string(&log_path)?;
    let tampered = raw.replacen("\"succeeded\"", "\"blocked\"", 1);
    std::fs::write(&log_path, tampered)?;

    let err = JsonlAuditSink::verify_file(&log_path)
        .err()
        .ok_or("expected tamper error")?;
    assert!(matches!(err, AuditError::ChainIntegrity { .. }));
    assert!(summarize_jsonl_file(&log_path).is_err());

    let mut records = vec![AuditRecord::Outcome(AuditOutcomeEntry::new(
        0,
        "0".repeat(64),
        ExecutionOutcomeRecord::new(
            100,
            None,
            RequestId::new("r"),
            None,
            "t",
            None,
            "d",
            ExecutionRoute::NotExecuted,
            ExecutionOutcomeKind::Blocked,
        ),
    )?)];
    if let Some(AuditRecord::Outcome(o)) = records.first_mut() {
        o.outcome.schema_version = 99;
    }
    assert!(verify_record_chain(&records).is_err());

    Ok(())
}
