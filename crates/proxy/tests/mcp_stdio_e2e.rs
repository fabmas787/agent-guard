use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;

use agent_guard_audit::{AuditSink, JsonlAuditSink, ReplayEngine};
use agent_guard_core::{
    ActorContext, ApprovalOutcome, EvaluationStrategy, FixedClock, PolicyContext, PolicyEngine,
    RequestId, ToolRequest, approval_channel,
};
use agent_guard_policies::{
    LocalTomlPolicySource, PathTraversalConfig, PathTraversalGuardRule, ToolListRule,
};
use agent_guard_proxy::{
    FsBoundaryMode, GuardPipeline, McpProxyConfig, PipelineOutcome, RuntimePathVerifier,
    SystemClock, prompt_approval_with_io, run_mcp_stdio_proxy,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn write_mock_mcp_server(script_path: &Path, child_log: &Path) -> Result<(), std::io::Error> {
    let script = format!(
        r#"#!/bin/sh
LOG_FILE="{log}"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG_FILE"
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2024-11-05"}}}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"tools":["read_file","write_file","rm_rf"]}}}}'
      ;;
    *'"method":"tools/call"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":3,"result":{{"content":"child-executed-ok"}}}}'
      ;;
  esac
done
"#,
        log = child_log.display()
    );
    fs::write(script_path, script)?;
    let mut perms = fs::metadata(script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(script_path, perms)?;
    Ok(())
}

#[tokio::test]
async fn mcp_stdio_proxy_gates_tool_calls_and_blocks_symlink_escape()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(&workspace)?;

    let canonical_ws = fs::canonicalize(&workspace)?;
    let ws_str = canonical_ws.to_string_lossy().into_owned();

    let safe_file = canonical_ws.join("safe.txt");
    fs::write(&safe_file, "ok")?;

    let outside_secret = dir.path().join("outside_secret.txt");
    fs::write(&outside_secret, "top-secret")?;

    let symlink_escape = canonical_ws.join("escape_link");
    symlink(&outside_secret, &symlink_escape)?;

    let child_script = dir.path().join("mock_mcp.sh");
    let child_log = dir.path().join("child_received.log");
    write_mock_mcp_server(&child_script, &child_log)?;

    let audit_path = dir.path().join("audit.jsonl");

    let tool_rule = ToolListRule::new(
        "tools",
        &["read_file".to_owned()],
        &["rm_rf".to_owned()],
        &["write_file".to_owned()],
        true,
    )?;
    let path_rule =
        PathTraversalGuardRule::from_config(PathTraversalConfig::new("paths", vec![ws_str]))?;

    let engine = PolicyEngine::new(
        vec![Box::new(tool_rule), Box::new(path_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let sink: Arc<dyn AuditSink> = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let clock = Arc::new(SystemClock::new());
    let pipeline = Arc::new(GuardPipeline::new(engine, sink, clock, None));
    let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(
        &canonical_ws,
    ))?);

    let (client_writer_half, proxy_in_half) = tokio::io::duplex(8192);
    let (proxy_out_half, client_reader_half) = tokio::io::duplex(8192);

    let config = McpProxyConfig {
        workspace_root: Some(canonical_ws.clone()),
        environment: "test".to_owned(),
        agent_id: "e2e-agent".to_owned(),
        fs_boundary: FsBoundaryMode::ExternalSandbox,
        ..Default::default()
    };

    let child_cmd = child_script.to_string_lossy().into_owned();
    let proxy_handle = tokio::spawn(async move {
        run_mcp_stdio_proxy(
            BufReader::new(proxy_in_half),
            proxy_out_half,
            &child_cmd,
            &[],
            pipeline,
            verifier,
            config,
        )
        .await
    });

    let safe_path_str = safe_file.to_string_lossy().into_owned();
    let escape_path_str = symlink_escape.to_string_lossy().into_owned();

    let messages = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path": safe_path_str}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rm_rf","arguments":{"path":"/"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"path": escape_path_str}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"write_file","arguments":{"path": safe_path_str}}}),
    ];

    let mut writer = client_writer_half;
    for msg in &messages {
        let encoded = serde_json::to_string(msg)?;
        writer.write_all(encoded.as_bytes()).await?;
        writer.write_all(b"\n").await?;
    }
    writer.flush().await?;
    drop(writer);

    let mut reader = BufReader::new(client_reader_half).lines();
    let mut responses = Vec::new();
    while let Some(line) = reader.next_line().await? {
        let val: Value = serde_json::from_str(&line)?;
        responses.push(val);
    }

    proxy_handle.await??;

    assert_eq!(responses.len(), 6);

    // Check child log: denied / symlink-escaped / approval-required tools were NEVER sent!
    let child_received = fs::read_to_string(&child_log)?;
    assert!(child_received.contains("\"initialize\""));
    assert!(child_received.contains("\"tools/list\""));
    assert!(child_received.contains("safe.txt"));
    assert!(!child_received.contains("rm_rf"));
    assert!(!child_received.contains("escape_link"));
    assert!(!child_received.contains("write_file"));

    // Verify structured JSON-RPC errors for ids 4 (-32001), 5 (-32003), 6 (-32002).
    let find_by_id = |target_id: i64| -> Option<&Value> {
        responses
            .iter()
            .find(|v| v.get("id").and_then(Value::as_i64) == Some(target_id))
    };

    let resp3 = find_by_id(3).ok_or("missing response 3")?;
    assert_eq!(
        resp3
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(Value::as_str),
        Some("child-executed-ok")
    );

    let resp4 = find_by_id(4).ok_or("missing response 4")?;
    assert_eq!(
        resp4
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32001)
    );

    let resp5 = find_by_id(5).ok_or("missing response 5")?;
    assert_eq!(
        resp5
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32003)
    );

    let resp6 = find_by_id(6).ok_or("missing response 6")?;
    assert_eq!(
        resp6
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32002)
    );

    // Audit log must be valid (6 trace entries + 4 outcome records = 10 total records) and replay cleanly with 0 drifts.
    let entry_count = JsonlAuditSink::verify_file(&audit_path)?;
    assert_eq!(entry_count, 10);

    let entries = JsonlAuditSink::read_entries(&audit_path)?;
    assert_eq!(entries.len(), 6);
    assert!(entries.iter().any(|e| {
        e.trace.decision.reason_code == agent_guard_core::ReasonCode::RuntimeVerificationBlocked
    }));
    assert!(entries.iter().any(|e| {
        e.trace.decision.reason_code == agent_guard_core::ReasonCode::ApprovalDeniedOrUnavailable
    }));

    let tool_rule_replay = ToolListRule::new(
        "tools",
        &["read_file".to_owned()],
        &["rm_rf".to_owned()],
        &["write_file".to_owned()],
        true,
    )?;
    let path_rule_replay = PathTraversalGuardRule::from_config(PathTraversalConfig::new(
        "paths",
        vec![canonical_ws.to_string_lossy().into_owned()],
    ))?;
    let replay_engine = PolicyEngine::new(
        vec![Box::new(tool_rule_replay), Box::new(path_rule_replay)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let report = ReplayEngine::replay_jsonl_file(&replay_engine, &audit_path)?;
    assert!(report.is_clean());
    assert_eq!(report.total_entries, 6);
    assert_eq!(report.matched, 6);

    Ok(())
}

#[test]
fn terminal_approval_prompt_io_handles_yes_no_redaction_and_truncation()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(50_000);
    let (signer, verifier) = approval_channel(b"0123456789abcdef0123456789abcdef")?;
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(ToolListRule::new(
        "tools",
        &[],
        &[],
        &["write_file".to_owned()],
        true,
    )?)])
    .with_approval_verifier(verifier);

    let req = ToolRequest::new(
        RequestId::new("req-tty"),
        "write_file",
        json!({
            "path": "/workspace/out.txt",
            "token": "super-secret-token",
            "literal_marker": "<REDACTED>",
            "z_blob": "a".repeat(800)
        }),
        ActorContext::new("agent"),
    );
    let ctx = PolicyContext::new("local");

    // Decline with "n\n"
    let challenge_no = engine
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected challenge")?;
    let mut input_no = Cursor::new(b"n\n");
    let mut output_no = Vec::new();
    let receipt_no = prompt_approval_with_io(
        &challenge_no,
        "op",
        &signer,
        &clock,
        &mut input_no,
        &mut output_no,
    )?;
    assert!(matches!(
        receipt_no.outcome(),
        ApprovalOutcome::Rejected { .. }
    ));

    // Missing / EOF input never counts as approval.
    let challenge_eof = engine
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected challenge")?;
    let mut input_eof = Cursor::new(b"");
    let mut output_eof = Vec::new();
    let receipt_eof = prompt_approval_with_io(
        &challenge_eof,
        "op",
        &signer,
        &clock,
        &mut input_eof,
        &mut output_eof,
    )?;
    assert!(matches!(
        receipt_eof.outcome(),
        ApprovalOutcome::Rejected { .. }
    ));

    // Approve with "y\n" and verify prompt renders tool, redacts token, quotes literal marker, and truncates.
    let challenge_yes = engine
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected challenge")?;
    let mut input_yes = Cursor::new(b"y\n");
    let mut output_yes = Vec::new();
    let receipt_yes = prompt_approval_with_io(
        &challenge_yes,
        "op",
        &signer,
        &clock,
        &mut input_yes,
        &mut output_yes,
    )?;
    assert_eq!(receipt_yes.outcome(), &ApprovalOutcome::Approved);

    let prompt_text = String::from_utf8(output_yes)?;
    assert!(prompt_text.contains("tool:       write_file"));
    assert!(!prompt_text.contains("super-secret-token"));
    assert!(prompt_text.contains("\"token\": <REDACTED>"));
    assert!(prompt_text.contains("\"literal_marker\": \"<REDACTED>\""));
    assert!(prompt_text.contains("... <TRUNCATED:"));

    let (permit, _) =
        engine.issue_approved_permit(&req, &ctx, &challenge_yes, &receipt_yes, &clock)?;
    assert_eq!(permit.approved_by(), Some("op"));
    let _: PipelineOutcome = PipelineOutcome::Denied {
        decision: engine.evaluate(&req, &ctx, &clock)?.decision,
        trace: engine.evaluate(&req, &ctx, &clock)?.trace,
    };
    Ok(())
}

#[test]
fn example_configs_policies_toml_loads_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to locate workspace root")?;
    let example_path = repo_root.join("configs").join("policies.toml");
    let source = LocalTomlPolicySource::from_file(&example_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    assert_eq!(engine.rule_count(), 4);
    Ok(())
}

#[tokio::test]
async fn mcp_stdio_proxy_blocks_batch_arrays_duplicate_keys_and_sets_child_cwd()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(&workspace)?;
    let canonical_ws = fs::canonicalize(&workspace)?;
    let ws_str = canonical_ws.to_string_lossy().into_owned();
    let safe_file = canonical_ws.join("safe.txt");
    fs::write(&safe_file, "ok")?;

    let child_script = dir.path().join("mock_mcp_cwd.sh");
    let child_log = dir.path().join("child_received.log");
    let pwd_log = dir.path().join("child_pwd.log");
    let script = format!(
        r#"#!/bin/sh
pwd > "{pwd_log}"
LOG_FILE="{log}"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG_FILE"
  case "$line" in
    *'"method":"tools/call"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":10,"result":{{"content":"ok"}}}}'
      ;;
  esac
done
"#,
        pwd_log = pwd_log.display(),
        log = child_log.display()
    );
    fs::write(&child_script, script)?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let audit_path = dir.path().join("audit.jsonl");
    let tool_rule = ToolListRule::new(
        "tools",
        &["read_file".to_owned()],
        &["rm_rf".to_owned()],
        &[],
        true,
    )?;
    let path_rule =
        PathTraversalGuardRule::from_config(PathTraversalConfig::new("paths", vec![ws_str]))?;
    let engine = PolicyEngine::new(
        vec![Box::new(tool_rule), Box::new(path_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let sink: Arc<dyn AuditSink> = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let pipeline = Arc::new(GuardPipeline::new(
        engine,
        sink,
        Arc::new(SystemClock::new()),
        None,
    ));
    let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(
        &canonical_ws,
    ))?);

    let (client_writer_half, proxy_in_half) = tokio::io::duplex(8192);
    let (proxy_out_half, client_reader_half) = tokio::io::duplex(8192);
    let config = McpProxyConfig {
        workspace_root: Some(canonical_ws.clone()),
        environment: "test".to_owned(),
        agent_id: "e2e-agent".to_owned(),
        fs_boundary: FsBoundaryMode::ExternalSandbox,
        ..Default::default()
    };

    let child_cmd = child_script.to_string_lossy().into_owned();
    let proxy_handle = tokio::spawn(async move {
        run_mcp_stdio_proxy(
            BufReader::new(proxy_in_half),
            proxy_out_half,
            &child_cmd,
            &[],
            pipeline,
            verifier,
            config,
        )
        .await
    });

    let safe_path_str = safe_file.to_string_lossy().into_owned();
    let batch_frame = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm_rf","arguments":{"path":"/"}}}]"#;
    let dup_key_frame = format!(
        r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"rm_rf","name":"read_file","arguments":{{"path":"/etc/passwd","path":"{safe_path_str}"}}}}}}"#
    );
    let rel_frame = r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"safe.txt"}}}"#;

    let mut writer = client_writer_half;
    for raw in [batch_frame, dup_key_frame.as_str(), rel_frame] {
        writer.write_all(raw.as_bytes()).await?;
        writer.write_all(b"\n").await?;
    }
    writer.flush().await?;
    drop(writer);

    let mut reader = BufReader::new(client_reader_half).lines();
    let mut responses = Vec::new();
    while let Some(line) = reader.next_line().await? {
        responses.push(serde_json::from_str::<Value>(&line)?);
    }
    proxy_handle.await??;

    // 1. Batch frame rejected with -32600 and never forwarded.
    let batch_resp = responses
        .iter()
        .find(|v| v.get("id") == Some(&Value::Null))
        .ok_or("missing batch error response")?;
    assert_eq!(
        batch_resp
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32600)
    );

    // 2. Child received re-serialized canonical JSON (no `rm_rf`, no `/etc/passwd`) and ran in `workspace_root`.
    let child_received = fs::read_to_string(&child_log)?;
    assert!(!child_received.contains("rm_rf"));
    assert!(!child_received.contains("/etc/passwd"));
    assert!(child_received.contains("safe.txt"));

    let actual_pwd = fs::read_to_string(&pwd_log)?;
    assert_eq!(
        fs::canonicalize(actual_pwd.trim())?,
        canonical_ws,
        "child MCP server must run with current_dir == workspace_root"
    );

    Ok(())
}

#[tokio::test]
async fn mcp_stdio_interactive_approval_replays_cleanly_via_cli()
-> Result<(), Box<dyn std::error::Error>> {
    use agent_guard_core::{
        ApprovalChallenge, ApprovalProvider, ApprovalReceipt, ApprovalSigner, Clock,
    };

    struct AlwaysApprove {
        signer: ApprovalSigner,
    }
    impl ApprovalProvider for AlwaysApprove {
        fn request_approval(
            &self,
            challenge: &ApprovalChallenge,
            clock: &dyn Clock,
        ) -> Result<ApprovalReceipt, agent_guard_core::CoreError> {
            self.signer.sign(
                challenge,
                "e2e-approver",
                ApprovalOutcome::Approved,
                clock.now_ns(),
            )
        }
    }

    let dir = tempdir()?;
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(&workspace)?;
    let canonical_ws = fs::canonicalize(&workspace)?;
    let ws_str = canonical_ws.to_string_lossy().into_owned();
    let out_file = canonical_ws.join("out.txt");
    fs::write(&out_file, "init")?;

    let policy_path = dir.path().join("policies.toml");
    fs::write(
        &policy_path,
        format!(
            r#"
[[rules]]
type = "tool_list"
id = "tools"
require_approval = ["write_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["write_file"]
allowed_roots = ["{ws_str}"]
"#
        ),
    )?;

    let child_script = dir.path().join("mock_mcp.sh");
    let child_log = dir.path().join("child.log");
    write_mock_mcp_server(&child_script, &child_log)?;

    let audit_path = dir.path().join("audit.jsonl");
    let key_path = dir.path().join("approval.key");
    let secret = b"0123456789abcdef0123456789abcdef";
    fs::write(&key_path, secret)?;
    let (signer, verifier_auth) = approval_channel(secret)?;
    let source = LocalTomlPolicySource::from_file(&policy_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?
        .with_approval_verifier(verifier_auth);
    let sink: Arc<dyn AuditSink> = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let pipeline = Arc::new(GuardPipeline::new(
        engine,
        sink,
        Arc::new(SystemClock::new()),
        Some(Arc::new(AlwaysApprove { signer })),
    ));
    let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(
        &canonical_ws,
    ))?);

    let (client_writer_half, proxy_in_half) = tokio::io::duplex(4096);
    let (proxy_out_half, client_reader_half) = tokio::io::duplex(4096);
    let config = McpProxyConfig {
        workspace_root: Some(canonical_ws),
        environment: "local".to_owned(),
        agent_id: "e2e-agent".to_owned(),
        fs_boundary: FsBoundaryMode::ExternalSandbox,
        ..Default::default()
    };
    let child_cmd = child_script.to_string_lossy().into_owned();
    let proxy_handle = tokio::spawn(async move {
        run_mcp_stdio_proxy(
            BufReader::new(proxy_in_half),
            proxy_out_half,
            &child_cmd,
            &[],
            pipeline,
            verifier,
            config,
        )
        .await
    });

    let mut writer = client_writer_half;
    let call = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "write_file", "arguments": { "path": out_file.to_string_lossy() } }
    });
    writer
        .write_all(serde_json::to_string(&call)?.as_bytes())
        .await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    drop(writer);

    let mut reader = BufReader::new(client_reader_half).lines();
    let mut responses = Vec::new();
    while let Some(line) = reader.next_line().await? {
        responses.push(line);
    }
    proxy_handle.await??;
    assert_eq!(responses.len(), 1);

    // Verify `agent-guard replay` CLI succeeds with exit code 0 on the approval log when given `--hmac-key-file`.
    let bin = env!("CARGO_BIN_EXE_agent-guard");
    let replay_out = std::process::Command::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--hmac-key-file")
        .arg(&key_path)
        .output()?;
    assert!(
        replay_out.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    Ok(())
}

#[tokio::test]
async fn mcp_stdio_proxy_blocks_resources_read_with_minus_32001_and_audits()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(&workspace)?;
    let canonical_ws = fs::canonicalize(&workspace)?;

    let child_script = dir.path().join("mock_mcp_res.sh");
    let child_log = dir.path().join("child_res.log");
    let script = format!(
        r#"#!/bin/sh
LOG_FILE="{log}"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG_FILE"
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2024-11-05"}}}}'
      ;;
    *'"method":"resources/list"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"resources":[]}}}}'
      ;;
  esac
done
"#,
        log = child_log.display()
    );
    fs::write(&child_script, script)?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let audit_path = dir.path().join("audit_res.jsonl");
    let make_rule = || -> Result<ToolListRule, Box<dyn std::error::Error>> {
        Ok(ToolListRule::new(
            "tools",
            &["read_file".to_owned()],
            &[],
            &[],
            true,
        )?)
    };

    let engine = PolicyEngine::new(
        vec![Box::new(make_rule()?)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let sink: Arc<dyn AuditSink> = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let pipeline = Arc::new(GuardPipeline::new(
        engine,
        sink,
        Arc::new(SystemClock::new()),
        None,
    ));
    let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(
        &canonical_ws,
    ))?);

    let (client_writer_half, proxy_in_half) = tokio::io::duplex(8192);
    let (proxy_out_half, client_reader_half) = tokio::io::duplex(8192);
    let config = McpProxyConfig {
        workspace_root: Some(canonical_ws),
        environment: "test".to_owned(),
        agent_id: "e2e-agent".to_owned(),
        fs_boundary: FsBoundaryMode::ExternalSandbox,
        ..Default::default()
    };

    let child_cmd = child_script.to_string_lossy().into_owned();
    let proxy_handle = tokio::spawn(async move {
        run_mcp_stdio_proxy(
            BufReader::new(proxy_in_half),
            proxy_out_half,
            &child_cmd,
            &[],
            pipeline,
            verifier,
            config,
        )
        .await
    });

    let messages = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"resources/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}),
    ];

    let mut writer = client_writer_half;
    for msg in &messages {
        writer
            .write_all(serde_json::to_string(msg)?.as_bytes())
            .await?;
        writer.write_all(b"\n").await?;
    }
    writer.flush().await?;
    drop(writer);

    let mut reader = BufReader::new(client_reader_half).lines();
    let mut responses = Vec::new();
    while let Some(line) = reader.next_line().await? {
        responses.push(serde_json::from_str::<Value>(&line)?);
    }
    proxy_handle.await??;

    assert_eq!(responses.len(), 3);
    let resp3 = responses
        .iter()
        .find(|v| v.get("id").and_then(Value::as_i64) == Some(3))
        .ok_or("missing response 3")?;
    assert_eq!(
        resp3
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32001)
    );

    let child_received = fs::read_to_string(&child_log)?;
    assert!(child_received.contains("\"initialize\""));
    assert!(child_received.contains("\"resources/list\""));
    assert!(!child_received.contains("resources/read"));
    assert!(!child_received.contains("/etc/passwd"));

    let entries = JsonlAuditSink::read_entries(&audit_path)?;
    assert_eq!(entries.len(), 1);
    let entry = entries.first().ok_or("expected 1 audit entry")?;
    assert_eq!(entry.trace.request.namespace.as_deref(), Some("mcp"));
    assert_eq!(entry.trace.request.tool_name, "resources/read");

    let replay_engine = PolicyEngine::new(
        vec![Box::new(make_rule()?)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let report = ReplayEngine::replay_jsonl_file(&replay_engine, &audit_path)?;
    assert!(report.is_clean());
    assert_eq!(report.total_entries, 1);

    Ok(())
}

#[test]
fn prompt_approval_with_io_sanitizes_ansi_and_bidi_sequences()
-> Result<(), Box<dyn std::error::Error>> {
    use agent_guard_core::{CoreError, PolicyRule, RuleVerdict};
    use agent_guard_proxy::sanitize_terminal_text;

    struct MaliciousReasonRule;
    impl PolicyRule for MaliciousReasonRule {
        fn id(&self) -> &'static str {
            "malicious-reason"
        }

        fn evaluate(
            &self,
            _req: &ToolRequest,
            _ctx: &PolicyContext,
            _clock: &dyn agent_guard_core::Clock,
        ) -> Result<RuleVerdict, CoreError> {
            Ok(RuleVerdict::RequireApproval {
                reason: "danger \x1b[31mFAKE_PROMPT\x1b[0m \u{202E}evil\u{200B}\nspoofed"
                    .to_owned(),
            })
        }

        fn config_fingerprint(&self) -> Vec<u8> {
            b"malicious-reason".to_vec()
        }
    }

    let sanitized = sanitize_terminal_text(
        "ok \x1b[2J \u{009B} \u{202A}\u{202E}\u{2066}\u{2069}\u{200B}\u{200F}\u{2060}\u{FEFF}\r\n",
    );
    assert!(!sanitized.contains('\x1b'));
    assert!(!sanitized.contains('\u{009B}'));
    assert!(!sanitized.contains('\u{202A}'));
    assert!(!sanitized.contains('\u{202E}'));
    assert!(!sanitized.contains('\u{2066}'));
    assert!(!sanitized.contains('\u{2069}'));
    assert!(!sanitized.contains('\u{200B}'));
    assert!(!sanitized.contains('\u{200F}'));
    assert!(!sanitized.contains('\u{2060}'));
    assert!(!sanitized.contains('\u{FEFF}'));
    assert!(!sanitized.contains('\r'));
    assert!(!sanitized.contains('\n'));

    let clock = FixedClock::new(10_000);
    let (signer, verifier) = approval_channel(b"0123456789abcdef0123456789abcdef")?;
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(MaliciousReasonRule)])
        .with_approval_verifier(verifier);
    let req = ToolRequest::new(
        RequestId::new("req-clean"),
        "write_file",
        json!({"path": "/workspace/out.txt"}),
        ActorContext::new("agent"),
    );
    let ctx = PolicyContext::new("local");
    let challenge = engine
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected challenge")?;

    let mut input = Cursor::new(b"y\n");
    let mut output = Vec::new();
    let receipt =
        prompt_approval_with_io(&challenge, "op", &signer, &clock, &mut input, &mut output)?;
    assert_eq!(receipt.outcome(), &ApprovalOutcome::Approved);

    let rendered = String::from_utf8(output)?;
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains('\u{202E}'));
    assert!(!rendered.contains('\u{200B}'));
    assert!(rendered.contains("\\u{1b}"));
    assert!(rendered.contains("\\u{202e}"));
    assert!(rendered.contains("\\nspoofed"));

    let (permit, _) = engine.issue_approved_permit(&req, &ctx, &challenge, &receipt, &clock)?;
    assert_eq!(permit.approved_by(), Some("op"));
    Ok(())
}

#[tokio::test]
async fn mcp_stdio_strict_fs_boundary_serves_supported_tools_and_blocks_unknown_tools()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(&workspace)?;
    let canonical_ws = fs::canonicalize(&workspace)?;
    let safe_file = canonical_ws.join("strict.txt");
    fs::write(&safe_file, "from-cap-std")?;

    let child_script = dir.path().join("mock_mcp_strict.sh");
    let child_log = dir.path().join("child_strict.log");
    write_mock_mcp_server(&child_script, &child_log)?;

    let audit_path = dir.path().join("strict_audit.jsonl");
    let tool_rule = ToolListRule::new(
        "tools",
        &["read_file".to_owned(), "custom_file_tool".to_owned()],
        &[],
        &[],
        true,
    )?;
    let path_rule = PathTraversalGuardRule::from_config(PathTraversalConfig::new(
        "paths",
        vec![canonical_ws.to_string_lossy().into_owned()],
    ))?;
    let engine = PolicyEngine::new(
        vec![Box::new(tool_rule), Box::new(path_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let sink: Arc<dyn AuditSink> = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let pipeline = Arc::new(GuardPipeline::new(
        engine,
        sink,
        Arc::new(SystemClock::new()),
        None,
    ));
    let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(
        &canonical_ws,
    ))?);

    let (client_writer_half, proxy_in_half) = tokio::io::duplex(8192);
    let (proxy_out_half, client_reader_half) = tokio::io::duplex(8192);
    let config = McpProxyConfig {
        workspace_root: Some(canonical_ws),
        environment: "test".to_owned(),
        agent_id: "e2e-agent".to_owned(),
        fs_boundary: FsBoundaryMode::Strict,
        ..Default::default()
    };

    let child_cmd = child_script.to_string_lossy().into_owned();
    let proxy_handle = tokio::spawn(async move {
        run_mcp_stdio_proxy(
            BufReader::new(proxy_in_half),
            proxy_out_half,
            &child_cmd,
            &[],
            pipeline,
            verifier,
            config,
        )
        .await
    });

    let mut writer = client_writer_half;
    for msg in [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path": safe_file.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"custom_file_tool","arguments":{"path": safe_file.to_string_lossy()}}}),
    ] {
        writer
            .write_all(serde_json::to_string(&msg)?.as_bytes())
            .await?;
        writer.write_all(b"\n").await?;
    }
    writer.flush().await?;
    drop(writer);

    let mut reader = BufReader::new(client_reader_half).lines();
    let mut responses = Vec::new();
    while let Some(line) = reader.next_line().await? {
        responses.push(serde_json::from_str::<Value>(&line)?);
    }
    proxy_handle.await??;

    // 1. Supported `read_file` is served directly by `GuardedFsExecutor` without forwarding to child.
    let resp1 = responses
        .iter()
        .find(|v| v.get("id").and_then(Value::as_i64) == Some(1))
        .ok_or("missing response 1")?;
    assert_eq!(
        resp1
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(|c| c.get(0))
            .and_then(|item| item.get("text"))
            .and_then(Value::as_str),
        Some("from-cap-std")
    );

    // 2. Unsupported path-sensitive `custom_file_tool` fails closed with -32003.
    let resp2 = responses
        .iter()
        .find(|v| v.get("id").and_then(Value::as_i64) == Some(2))
        .ok_or("missing response 2")?;
    assert_eq!(
        resp2
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32003)
    );

    let child_received = fs::read_to_string(&child_log).unwrap_or_default();
    assert!(!child_received.contains("read_file"));
    assert!(!child_received.contains("custom_file_tool"));

    Ok(())
}

#[tokio::test]
async fn mcp_stdio_proxy_rejects_oversized_child_frame_without_hanging()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(&workspace)?;
    let canonical_ws = fs::canonicalize(&workspace)?;

    let child_script = dir.path().join("mock_mcp_oversize.sh");
    let script = r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      dd if=/dev/zero bs=1024 count=4200 2>/dev/null | tr '\0' 'a'
      printf '\n'
      ;;
  esac
done
"#;
    fs::write(&child_script, script)?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let audit_path = dir.path().join("audit_oversize.jsonl");
    let rule = ToolListRule::new("tools", &["read_file".to_owned()], &[], &[], true)?;
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(rule)]);
    let sink: Arc<dyn AuditSink> = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let pipeline = Arc::new(GuardPipeline::new(
        engine,
        sink,
        Arc::new(SystemClock::new()),
        None,
    ));
    let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(
        &canonical_ws,
    ))?);

    let (mut client_writer_half, proxy_in_half) = tokio::io::duplex(8192);
    let (proxy_out_half, client_reader_half) = tokio::io::duplex(8192);
    let config = McpProxyConfig {
        workspace_root: Some(canonical_ws),
        environment: "test".to_owned(),
        agent_id: "e2e-agent".to_owned(),
        fs_boundary: FsBoundaryMode::ExternalSandbox,
        ..Default::default()
    };

    let child_cmd = child_script.to_string_lossy().into_owned();
    let proxy_handle = tokio::spawn(async move {
        run_mcp_stdio_proxy(
            BufReader::new(proxy_in_half),
            proxy_out_half,
            &child_cmd,
            &[],
            pipeline,
            verifier,
            config,
        )
        .await
    });

    // Keep `client_writer_half` open while reading to verify `stdout_task` wakes `select!`
    // and exits cleanly instead of deadlocking until client stdin EOF.
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}});
    client_writer_half
        .write_all(serde_json::to_string(&init)?.as_bytes())
        .await?;
    client_writer_half.write_all(b"\n").await?;
    client_writer_half.flush().await?;

    let mut reader = BufReader::new(client_reader_half).lines();
    let first_line = reader
        .next_line()
        .await?
        .ok_or("expected -32603 error line on oversized child frame")?;
    let err_val: Value = serde_json::from_str(&first_line)?;
    assert_eq!(
        err_val
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32603)
    );

    proxy_handle.await??;
    drop(client_writer_half);
    Ok(())
}
