#![cfg(feature = "sqlite")]

use std::sync::Arc;
use std::thread;

use agent_guard_audit::{AuditError, AuditSink, ReplayEngine, SqliteAuditSink};
use agent_guard_core::{
    ActorContext, ApprovalOutcome, ApprovalVerifier, Clock, DecisionKind, EvaluationStrategy,
    FixedClock, PolicyContext, PolicyEngine, PolicyRule, ReasonCode, RequestId, ToolRequest,
    approval_channel,
};
use agent_guard_policies::{BudgetScope, RateBudgetConfig, RateBudgetRule, ToolListRule};
use rusqlite::Connection;
use serde_json::json;
use tempfile::tempdir;

fn allow_all_engine() -> Result<PolicyEngine, Box<dyn std::error::Error>> {
    let rule = ToolListRule::new("allow-all", &["*".to_owned()], &[], &[], true)?;
    Ok(PolicyEngine::new(
        vec![Box::new(rule) as Box<dyn PolicyRule>],
        EvaluationStrategy::ShortCircuitOnDeny,
    ))
}

#[test]
fn sqlite_sink_appends_verifies_resumes_and_uses_wal() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("audit.db");
    let engine = allow_all_engine()?;
    let clock = FixedClock::new(1_000);

    {
        let sink = SqliteAuditSink::open(&db_path, true)?;
        let req1 = ToolRequest::new(
            RequestId::new("sql-1"),
            "read_file",
            json!({ "path": "/workspace/a.txt" }),
            ActorContext::new("agent"),
        );
        let req2 = ToolRequest::new(
            RequestId::new("sql-2"),
            "list_dir",
            json!({ "path": "/workspace" }),
            ActorContext::new("agent"),
        );
        let out1 = engine.evaluate(&req1, &PolicyContext::new("dev"), &clock)?;
        clock.advance_ns(500);
        let out2 = engine.evaluate(&req2, &PolicyContext::new("dev"), &clock)?;
        sink.append(&out1.trace)?;
        sink.append(&out2.trace)?;
        sink.flush()?;
    }

    let raw_conn = Connection::open(&db_path)?;
    let journal_mode: String = raw_conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    assert_eq!(SqliteAuditSink::verify_file(&db_path)?, 2);

    // Reopen and append a 3rd entry to confirm chain resumption.
    let sink = SqliteAuditSink::open(&db_path, false)?;
    let req3 = ToolRequest::new(
        RequestId::new("sql-3"),
        "search_files",
        json!({ "query": "main" }),
        ActorContext::new("agent"),
    );
    clock.advance_ns(500);
    let out3 = engine.evaluate(&req3, &PolicyContext::new("dev"), &clock)?;
    let e3 = sink.append(&out3.trace)?;
    assert_eq!(e3.sequence, 2);
    assert_eq!(SqliteAuditSink::verify_file(&db_path)?, 3);
    assert_eq!(SqliteAuditSink::read_all(&db_path)?.len(), 3);

    Ok(())
}

#[test]
fn sqlite_triggers_block_update_and_delete() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("audit.db");
    let engine = allow_all_engine()?;
    let clock = FixedClock::new(2_000);

    let sink = SqliteAuditSink::open(&db_path, false)?;
    let req = ToolRequest::new(
        RequestId::new("trig-1"),
        "read_file",
        json!({}),
        ActorContext::new("agent"),
    );
    let out = engine.evaluate(&req, &PolicyContext::new("dev"), &clock)?;
    sink.append(&out.trace)?;
    drop(sink);

    let conn = Connection::open(&db_path)?;
    let update_err = conn
        .execute(
            "UPDATE audit_entries SET tool_name = 'tampered' WHERE sequence = 0",
            [],
        )
        .err()
        .ok_or("expected UPDATE trigger to abort")?;
    assert!(update_err.to_string().contains("append-only"));

    let delete_err = conn
        .execute("DELETE FROM audit_entries WHERE sequence = 0", [])
        .err()
        .ok_or("expected DELETE trigger to abort")?;
    assert!(delete_err.to_string().contains("append-only"));

    Ok(())
}

#[test]
fn sqlite_tamper_detection_catches_modification_and_deletion()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("audit.db");
    let engine = allow_all_engine()?;
    let clock = FixedClock::new(3_000);

    {
        let sink = SqliteAuditSink::open(&db_path, false)?;
        for idx in 0..3 {
            let req = ToolRequest::new(
                RequestId::new(format!("t-{idx}")),
                "read_file",
                json!({ "idx": idx }),
                ActorContext::new("agent"),
            );
            let out = engine.evaluate(&req, &PolicyContext::new("dev"), &clock)?;
            sink.append(&out.trace)?;
            clock.advance_ns(100);
        }
    }

    // Simulate offline attacker dropping triggers and mutating row 1.
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "DROP TRIGGER audit_entries_no_update; DROP TRIGGER audit_entries_no_delete;",
        )?;
        conn.execute(
            "UPDATE audit_entries SET trace_json = REPLACE(trace_json, 'read_file', 'write_file') WHERE sequence = 1",
            [],
        )?;
    }

    let verify_err = SqliteAuditSink::verify_file(&db_path)
        .err()
        .ok_or("expected verify_file to detect SQLite tampering")?;
    assert!(matches!(
        verify_err,
        AuditError::TraceDigestMismatch { .. } | AuditError::ChainIntegrity { .. }
    ));

    let open_err = SqliteAuditSink::open(&db_path, false)
        .err()
        .ok_or("expected open to reject tampered SQLite DB")?;
    assert!(matches!(
        open_err,
        AuditError::TraceDigestMismatch { .. } | AuditError::ChainIntegrity { .. }
    ));

    let replay_err = ReplayEngine::replay_sqlite_file(&engine, &db_path)
        .err()
        .ok_or("expected replay_sqlite_file to reject tampered DB")?;
    assert!(matches!(
        replay_err,
        AuditError::TraceDigestMismatch { .. } | AuditError::ChainIntegrity { .. }
    ));

    // Also verify row deletion (sequence gap) is caught.
    let db_path_del = dir.path().join("audit_del.db");
    {
        let sink = SqliteAuditSink::open(&db_path_del, false)?;
        for idx in 0..2 {
            let req = ToolRequest::new(
                RequestId::new(format!("d-{idx}")),
                "read_file",
                json!({ "idx": idx }),
                ActorContext::new("agent"),
            );
            let out = engine.evaluate(&req, &PolicyContext::new("dev"), &clock)?;
            sink.append(&out.trace)?;
        }
    }
    {
        let conn = Connection::open(&db_path_del)?;
        conn.execute_batch("DROP TRIGGER audit_entries_no_delete;")?;
        conn.execute("DELETE FROM audit_entries WHERE sequence = 0", [])?;
    }
    let del_err = SqliteAuditSink::verify_file(&db_path_del)
        .err()
        .ok_or("expected verify_file to detect deleted row")?;
    assert!(matches!(del_err, AuditError::ChainIntegrity { .. }));

    Ok(())
}

#[test]
fn sqlite_tamper_detection_catches_indexed_column_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("nested").join("columns.db");
    let rule = ToolListRule::new(
        "tools",
        &["read_file".to_owned()],
        &["rm_rf".to_owned()],
        &[],
        true,
    )?;
    let engine = PolicyEngine::new(
        vec![Box::new(rule) as Box<dyn PolicyRule>],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let clock = FixedClock::new(5_000);

    {
        let sink = SqliteAuditSink::open(&db_path, false)?;
        let req0 = ToolRequest::new(
            RequestId::new("col-0"),
            "read_file",
            json!({ "path": "/workspace/a.txt" }),
            ActorContext::new("agent"),
        );
        let req1 = ToolRequest::new(
            RequestId::new("col-1"),
            "rm_rf",
            json!({ "path": "/workspace/b.txt" }),
            ActorContext::new("agent"),
        );
        let out0 = engine.evaluate(&req0, &PolicyContext::new("dev"), &clock)?;
        clock.advance_ns(100);
        let out1 = engine.evaluate(&req1, &PolicyContext::new("dev"), &clock)?;
        sink.append(&out0.trace)?;
        sink.append(&out1.trace)?;
        sink.flush()?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&db_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Drop triggers and tamper only indexed columns on sequence = 1, leaving trace_json untouched.
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "DROP TRIGGER audit_entries_no_update; DROP TRIGGER audit_entries_no_delete;",
        )?;
        conn.execute(
            "UPDATE audit_entries SET decision_kind = 'allow', tool_name = 'read_file' WHERE sequence = 1",
            [],
        )?;
    }

    let verify_err = SqliteAuditSink::verify_file(&db_path)
        .err()
        .ok_or("expected verify_file to detect indexed column mismatch")?;
    assert!(matches!(
        verify_err,
        AuditError::ChainIntegrity { sequence: 1, .. }
    ));

    let open_err = SqliteAuditSink::open(&db_path, false)
        .err()
        .ok_or("expected open to detect indexed column mismatch")?;
    assert!(matches!(
        open_err,
        AuditError::ChainIntegrity { sequence: 1, .. }
    ));

    let replay_err = ReplayEngine::replay_sqlite_file(&engine, &db_path)
        .err()
        .ok_or("expected replay_sqlite_file to detect indexed column mismatch")?;
    assert!(matches!(
        replay_err,
        AuditError::ChainIntegrity { sequence: 1, .. }
    ));

    // Also verify tampering timestamp_ns, request_id, or canonical_digest alone fails with ChainIntegrity.
    for (idx, update_sql) in [
        "UPDATE audit_entries SET timestamp_ns = 999999 WHERE sequence = 0",
        "UPDATE audit_entries SET request_id = 'forged-id' WHERE sequence = 0",
        "UPDATE audit_entries SET canonical_digest = '0000' WHERE sequence = 0",
    ]
    .iter()
    .enumerate()
    {
        let extra_db = dir.path().join(format!("extra_col_{idx}.db"));
        {
            let sink = SqliteAuditSink::open(&extra_db, false)?;
            let req = ToolRequest::new(
                RequestId::new("col-extra"),
                "read_file",
                json!({ "path": "/workspace/a.txt" }),
                ActorContext::new("agent"),
            );
            let out = engine.evaluate(&req, &PolicyContext::new("dev"), &clock)?;
            sink.append(&out.trace)?;
        }
        {
            let conn = Connection::open(&extra_db)?;
            conn.execute_batch("DROP TRIGGER audit_entries_no_update;")?;
            conn.execute(update_sql, [])?;
        }
        assert!(matches!(
            SqliteAuditSink::verify_file(&extra_db),
            Err(AuditError::ChainIntegrity { sequence: 0, .. })
        ));
    }

    Ok(())
}

#[test]
fn sqlite_concurrent_sinks_maintain_contiguous_hash_chain() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempdir()?;
    let db_path = Arc::new(dir.path().join("concurrent.db"));
    let engine = Arc::new(allow_all_engine()?);

    // Initialize schema once before spawning worker threads.
    let _init = SqliteAuditSink::open(db_path.as_ref(), false)?;

    let mut handles = Vec::new();
    for worker_id in 0..4_u64 {
        let path = Arc::clone(&db_path);
        let eng = Arc::clone(&engine);
        handles.push(thread::spawn(move || -> Result<(), String> {
            let sink = SqliteAuditSink::open(path.as_ref(), false).map_err(|e| e.to_string())?;
            let clock = FixedClock::new(10_000 + i64::try_from(worker_id).unwrap_or(0));
            for iter in 0..5_u64 {
                let req = ToolRequest::new(
                    RequestId::new(format!("w{worker_id}-i{iter}")),
                    "read_file",
                    json!({ "worker": worker_id, "iter": iter }),
                    ActorContext::new("agent"),
                );
                let out = eng
                    .evaluate(&req, &PolicyContext::new("prod"), &clock)
                    .map_err(|e| e.to_string())?;
                sink.append(&out.trace).map_err(|e| e.to_string())?;
            }
            Ok(())
        }));
    }

    for handle in handles {
        let res = handle
            .join()
            .map_err(|_| "worker thread panicked".to_owned())?;
        res?;
    }

    assert_eq!(SqliteAuditSink::verify_file(db_path.as_ref())?, 20);
    Ok(())
}

#[test]
fn sqlite_replay_engine_reproduces_stateful_session_and_approvals_and_detects_drift()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("replay.db");

    let (signer, verifier) = approval_channel(b"0123456789abcdef0123456789abcdef")?;
    let build_engine = |max_calls: u64,
                        ver: Option<ApprovalVerifier>|
     -> Result<PolicyEngine, Box<dyn std::error::Error>> {
        let list = ToolListRule::new(
            "tools",
            &["read_file".to_owned()],
            &["rm_rf".to_owned()],
            &["write_file".to_owned()],
            true,
        )?;
        let mut budget_cfg = RateBudgetConfig::new("budget", 60_000_000_000);
        budget_cfg.max_calls_per_window = Some(max_calls);
        budget_cfg.scope = BudgetScope::PerActor;
        let budget = RateBudgetRule::from_config(budget_cfg)?;
        let mut engine = PolicyEngine::new(
            vec![Box::new(list), Box::new(budget)],
            EvaluationStrategy::ShortCircuitOnDeny,
        );
        if let Some(v) = ver {
            engine = engine.with_approval_verifier(v);
        }
        Ok(engine)
    };

    let original_engine = build_engine(2, Some(verifier.clone()))?;
    let clock = FixedClock::new(100_000);
    let sink = SqliteAuditSink::open(&db_path, false)?;
    let ctx = PolicyContext::new("prod");

    let req1 = ToolRequest::new(
        RequestId::new("r1"),
        "read_file",
        json!({ "path": "/workspace/a.txt" }),
        ActorContext::new("alice"),
    );
    let out1 = original_engine.evaluate(&req1, &ctx, &clock)?;
    assert_eq!(out1.decision.kind, DecisionKind::Allow);
    sink.append(&out1.trace)?;

    // RequireApproval followed by ApprovedByHuman should replay cleanly with 0 drifts.
    let req2 = ToolRequest::new(
        RequestId::new("r2"),
        "write_file",
        json!({ "path": "/workspace/b.txt" }),
        ActorContext::new("alice"),
    );
    let out2 = original_engine.evaluate(&req2, &ctx, &clock)?;
    assert_eq!(out2.decision.kind, DecisionKind::RequireApproval);
    sink.append(&out2.trace)?;

    let challenge = out2
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    let receipt = signer.sign(
        &challenge,
        "operator",
        ApprovalOutcome::Approved,
        clock.now_ns(),
    )?;
    let (_permit, approval_trace) =
        original_engine.issue_approved_permit(&req2, &ctx, &challenge, &receipt, &clock)?;
    assert_eq!(
        approval_trace.decision.reason_code,
        ReasonCode::ApprovedByHuman
    );
    sink.append(&approval_trace)?;

    let report = ReplayEngine::replay_sqlite_file(&build_engine(2, Some(verifier))?, &db_path)?;
    assert!(report.is_clean(), "expected clean replay: {report:?}");
    assert_eq!(report.total_entries, 3);
    assert_eq!(report.matched, 3);

    // Changing policy (max_calls = 1) must detect drift on entry 1 (r2) and entry 2 (approval).
    let drift_report = ReplayEngine::replay_sqlite_file(&build_engine(1, None)?, &db_path)?;
    assert!(!drift_report.is_clean());
    assert_eq!(drift_report.drifts.len(), 2);

    Ok(())
}

#[test]
fn sqlite_checkpoint_detects_truncation_and_bounds_record_size()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("cp_audit.db");
    let cp_path = dir.path().join("cp_audit.checkpoint.json");
    let hmac_key = b"0123456789abcdef0123456789abcdef";
    let engine = allow_all_engine()?;
    let clock = FixedClock::new(10_000);

    {
        let sink = SqliteAuditSink::open(&db_path, false)?.with_checkpoint(&cp_path, hmac_key)?;
        for idx in 0..2 {
            let req = ToolRequest::new(
                RequestId::new(format!("cp-{idx}")),
                "read_file",
                json!({ "path": "/workspace/a.txt" }),
                ActorContext::new("agent"),
            );
            let out = engine.evaluate(&req, &PolicyContext::new("dev"), &clock)?;
            sink.append(&out.trace)?;
        }
        sink.flush()?;
    }

    assert_eq!(
        SqliteAuditSink::verify_file_with_checkpoint(&db_path, &cp_path, hmac_key, 65_536)?,
        2
    );

    // Oversized SQLite record is rejected before allocating `trace_json`.
    assert!(matches!(
        SqliteAuditSink::verify_file_with_limit(&db_path, 64),
        Err(AuditError::RecordTooLarge { .. })
    ));

    // Clean truncation (delete last row) must fail against external checkpoint.
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch("DROP TRIGGER audit_entries_no_delete;")?;
        conn.execute("DELETE FROM audit_entries WHERE sequence = 1", [])?;
    }
    assert!(matches!(
        SqliteAuditSink::verify_file_with_checkpoint(&db_path, &cp_path, hmac_key, 65_536),
        Err(AuditError::ChainIntegrity { .. })
    ));

    Ok(())
}
