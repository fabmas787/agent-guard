use std::fs;

use agent_guard_audit::{AuditError, AuditSink, GENESIS_HASH, JsonlAuditSink, verify_chain};
use agent_guard_core::{
    ActorContext, EvaluationStrategy, FixedClock, PolicyContext, PolicyEngine, RequestId,
    RuleVerdict, ToolRequest,
};
use agent_guard_policies::ToolListRule;
use serde_json::json;
use tempfile::tempdir;

fn build_engine() -> Result<PolicyEngine, Box<dyn std::error::Error>> {
    let rule = ToolListRule::new(
        "tools",
        &["fs_read".to_owned()],
        &["rm".to_owned()],
        &[],
        true,
    )?;
    Ok(PolicyEngine::new(
        vec![Box::new(rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    ))
}

fn eval_trace(
    engine: &PolicyEngine,
    id: &str,
    tool: &str,
    ts_ns: i64,
) -> Result<agent_guard_core::ExecutionTrace, Box<dyn std::error::Error>> {
    let clock = FixedClock::new(ts_ns);
    let req = ToolRequest::new(
        RequestId::new(id),
        tool,
        json!({"path": "/workspace/a.txt"}),
        ActorContext::new("agent"),
    );
    let ctx = PolicyContext::new("prod");
    Ok(engine.evaluate(&req, &ctx, &clock)?.trace)
}

#[test]
fn jsonl_sink_appends_verifies_and_resumes_chain() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let log_path = dir.path().join("audit.jsonl");
    let engine = build_engine()?;

    {
        let sink = JsonlAuditSink::open(&log_path, false)?;
        let e0 = sink.append(&eval_trace(&engine, "r0", "fs_read", 1_000)?)?;
        let e1 = sink.append(&eval_trace(&engine, "r1", "rm", 2_000)?)?;
        sink.flush()?;

        assert_eq!(e0.sequence, 0);
        assert_eq!(e0.prev_hash, GENESIS_HASH);
        assert_eq!(e1.sequence, 1);
        assert_eq!(e1.prev_hash, e0.entry_hash);
    }

    // Reopen existing file and append a third entry.
    {
        let sink = JsonlAuditSink::open(&log_path, true)?;
        let e2 = sink.append(&eval_trace(&engine, "r2", "fs_read", 3_000)?)?;
        assert_eq!(e2.sequence, 2);
    }

    let count = JsonlAuditSink::verify_file(&log_path)?;
    assert_eq!(count, 3);
    Ok(())
}

#[test]
fn jsonl_tamper_detection_catches_modification_deletion_reordering_and_corruption()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let log_path = dir.path().join("audit.jsonl");
    let engine = build_engine()?;

    let sink = JsonlAuditSink::open(&log_path, false)?;
    sink.append(&eval_trace(&engine, "r0", "fs_read", 1_000)?)?;
    sink.append(&eval_trace(&engine, "r1", "fs_read", 2_000)?)?;
    sink.append(&eval_trace(&engine, "r2", "rm", 3_000)?)?;
    sink.flush()?;

    let original_content = fs::read_to_string(&log_path)?;
    let lines: Vec<&str> = original_content.lines().collect();
    assert_eq!(lines.len(), 3);

    // 1. Tamper tool_name inside entry 1 -> entry_hash / trace digest mismatch.
    let tampered_line = original_content.replacen("\"r1\"", "\"rX\"", 1);
    let tampered_path = dir.path().join("tampered_field.jsonl");
    fs::write(&tampered_path, tampered_line)?;
    assert!(matches!(
        JsonlAuditSink::verify_file(&tampered_path),
        Err(AuditError::TraceDigestMismatch { sequence: 1, .. })
    ));
    // Opening a tampered file must fail closed.
    assert!(JsonlAuditSink::open(&tampered_path, false).is_err());

    // 2. Delete middle line -> sequence gap / chain break.
    let first = lines.first().ok_or("missing line 0")?;
    let third = lines.get(2).ok_or("missing line 2")?;
    let deleted_path = dir.path().join("deleted.jsonl");
    fs::write(&deleted_path, format!("{first}\n{third}\n"))?;
    assert!(matches!(
        JsonlAuditSink::verify_file(&deleted_path),
        Err(AuditError::ChainIntegrity { .. })
    ));

    // 3. Reorder lines -> chain break.
    let second = lines.get(1).ok_or("missing line 1")?;
    let reordered_path = dir.path().join("reordered.jsonl");
    fs::write(&reordered_path, format!("{second}\n{first}\n{third}\n"))?;
    assert!(matches!(
        JsonlAuditSink::verify_file(&reordered_path),
        Err(AuditError::ChainIntegrity { .. })
    ));

    // 4. Corrupted JSON line -> serialization error.
    let corrupt_path = dir.path().join("corrupt.jsonl");
    fs::write(&corrupt_path, format!("{first}\n{{not-valid-json\n"))?;
    assert!(matches!(
        JsonlAuditSink::verify_file(&corrupt_path),
        Err(AuditError::Serialization { .. })
    ));

    // 5. Verify in-memory `verify_chain` rejects empty prev_hash.
    let mut entries = JsonlAuditSink::read_entries(&log_path)?;
    if let Some(entry0) = entries.first_mut() {
        entry0.trace.decision.reason = "tampered reason".to_owned();
    }
    assert!(matches!(
        verify_chain(&entries),
        Err(AuditError::ChainIntegrity { sequence: 0, .. })
    ));

    let _ = RuleVerdict::Abstain;
    Ok(())
}

#[test]
fn jsonl_concurrent_sinks_maintain_contiguous_hash_chain() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempdir()?;
    let log_path = dir.path().join("concurrent.jsonl");

    // Pre-create empty file so both threads open the same audit log concurrently.
    let _initial = JsonlAuditSink::open(&log_path, false)?;

    let mut handles = Vec::new();
    for worker in 0..2u32 {
        let path = log_path.clone();
        handles.push(std::thread::spawn(move || -> Result<(), String> {
            let engine = build_engine().map_err(|e| e.to_string())?;
            let sink = JsonlAuditSink::open(&path, false).map_err(|e| e.to_string())?;
            for i in 0..20u32 {
                let id = format!("w{worker}-r{i}");
                let trace = eval_trace(&engine, &id, "fs_read", i64::from(i + 1) * 1_000)
                    .map_err(|e| e.to_string())?;
                sink.append(&trace).map_err(|e| e.to_string())?;
            }
            Ok(())
        }));
    }

    for handle in handles {
        handle
            .join()
            .map_err(|_| "worker thread panicked")?
            .map_err(|e| format!("worker error: {e}"))?;
    }

    let count = JsonlAuditSink::verify_file(&log_path)?;
    assert_eq!(count, 40);
    Ok(())
}

#[test]
fn jsonl_open_creates_parent_directories_and_sets_0600_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let log_path = dir.path().join("nested").join("audit").join("events.jsonl");
    assert!(!log_path.exists());

    let engine = build_engine()?;
    let sink = JsonlAuditSink::open(&log_path, false)?;
    sink.append(&eval_trace(&engine, "nested-1", "fs_read", 1_000)?)?;
    sink.flush()?;

    assert!(log_path.exists());
    assert_eq!(JsonlAuditSink::verify_file(&log_path)?, 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&log_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    Ok(())
}

#[test]
fn jsonl_checkpoint_detects_rewritten_chain_and_truncation_and_bounds_record_size()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let log_path = dir.path().join("cp_audit.jsonl");
    let cp_path = dir.path().join("cp_audit.checkpoint.json");
    let hmac_key = b"0123456789abcdef0123456789abcdef";
    let engine = build_engine()?;

    {
        let sink = JsonlAuditSink::open(&log_path, false)?.with_checkpoint(&cp_path, hmac_key)?;
        sink.append(&eval_trace(&engine, "r0", "fs_read", 1_000)?)?;
        sink.append(&eval_trace(&engine, "r1", "fs_read", 2_000)?)?;
        sink.flush()?;
    }

    assert_eq!(
        JsonlAuditSink::verify_file_with_checkpoint(&log_path, &cp_path, hmac_key, 65_536)?,
        2
    );

    // 1. Clean truncation (valid prefix of 1 entry instead of 2) must fail against checkpoint.
    let truncated_path = dir.path().join("truncated.jsonl");
    let original = fs::read_to_string(&log_path)?;
    let first_line = original.lines().next().ok_or("missing line 0")?;
    fs::write(&truncated_path, format!("{first_line}\n"))?;
    assert!(matches!(
        JsonlAuditSink::verify_file_with_checkpoint(&truncated_path, &cp_path, hmac_key, 65_536),
        Err(AuditError::ChainIntegrity { .. })
    ));

    // 2. Rewritten valid SHA-256 chain with different content must fail against checkpoint.
    let rewritten_path = dir.path().join("rewritten.jsonl");
    {
        let sink2 = JsonlAuditSink::open(&rewritten_path, false)?;
        sink2.append(&eval_trace(&engine, "evil-0", "fs_read", 1_000)?)?;
        sink2.append(&eval_trace(&engine, "evil-1", "fs_read", 2_000)?)?;
        sink2.flush()?;
    }
    assert!(matches!(
        JsonlAuditSink::verify_file_with_checkpoint(&rewritten_path, &cp_path, hmac_key, 65_536),
        Err(AuditError::ChainIntegrity { .. })
    ));

    // 3. Oversized JSONL record is rejected before unbounded allocation.
    assert!(matches!(
        JsonlAuditSink::verify_file_with_limit(&log_path, 64),
        Err(AuditError::RecordTooLarge { .. })
    ));

    Ok(())
}
