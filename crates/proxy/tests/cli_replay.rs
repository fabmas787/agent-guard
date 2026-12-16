use std::fs;
use std::process::Command;

use agent_guard_audit::{AuditSink, JsonlAuditSink};
use agent_guard_core::{
    ActorContext, EvaluationStrategy, FixedClock, PolicyContext, PolicyEngine, RequestId,
    ToolRequest,
};
use agent_guard_policies::LocalTomlPolicySource;
use serde_json::json;
use tempfile::tempdir;

#[test]
fn cli_replay_verifies_valid_log_and_fails_on_tampered_log()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let policy_path = dir.path().join("policies.toml");
    let audit_path = dir.path().join("audit.jsonl");

    fs::write(
        &policy_path,
        r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_file"]
denylist = ["rm_rf"]
"#,
    )?;

    let source = LocalTomlPolicySource::from_file(&policy_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let sink = JsonlAuditSink::open(&audit_path, false)?;
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("local");

    let req = ToolRequest::new(
        RequestId::new("cli-req-1"),
        "read_file",
        json!({"path": "/workspace/a.txt"}),
        ActorContext::new("agent"),
    );
    let outcome = engine.evaluate(&req, &ctx, &clock)?;
    sink.append(&outcome.trace)?;
    sink.flush()?;

    let bin = env!("CARGO_BIN_EXE_agent-guard");

    // 1. Valid replay exits 0 and reports 0 drifts.
    let ok_out = Command::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--json")
        .output()?;
    assert!(
        ok_out.status.success(),
        "expected replay to succeed, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout_str = String::from_utf8(ok_out.stdout)?;
    assert!(stdout_str.contains("\"matched\": 1"));
    assert!(stdout_str.contains("\"drifts\": []"));

    // 2. Tamper the audit log -> replay must exit non-zero.
    let raw = fs::read_to_string(&audit_path)?;
    fs::write(&audit_path, raw.replacen("cli-req-1", "cli-req-X", 1))?;

    let bad_out = Command::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .output()?;
    assert!(!bad_out.status.success());

    Ok(())
}
