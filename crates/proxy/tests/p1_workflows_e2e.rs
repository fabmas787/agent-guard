use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::Duration;

use agent_guard_audit::{AuditSink, JsonlAuditSink};
use agent_guard_core::{
    ActorContext, EvaluationStrategy, FixedClock, PolicyContext, PolicyEngine, RequestId,
    ToolRequest,
};
use agent_guard_policies::{
    LocalTomlPolicySource, PathTraversalConfig, PathTraversalGuardRule, ToolListRule,
};
use agent_guard_proxy::{
    FsBoundaryMode, GuardPipeline, McpProxyConfig, RuntimePathVerifier, SystemClock,
    run_mcp_stdio_proxy,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command as TokioCommand;

struct SocketCleanup(Vec<PathBuf>);

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

fn parse_ndjson_lines(raw: &str) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        out.push(serde_json::from_str(line)?);
    }
    Ok(out)
}

fn find_resp_by_id(responses: &[Value], id: i64) -> Option<&Value> {
    responses
        .iter()
        .find(|v| v.get("id").and_then(Value::as_i64) == Some(id))
}

#[tokio::test]
async fn p0_1_reserved_paths_and_redacted_audit_export() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    let safe_file = ws.join("safe.txt");
    let secret_env = ws.join("secret.env");
    let policy_path = ws.join("policies.toml");
    let audit_path = dir.path().join("audit-outside.jsonl");

    fs::write(&safe_file, "hello safe")?;
    fs::write(&secret_env, "API_KEY=SUPER_ENV_VAL")?;
    let policy_toml = format!(
        r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_text_file", "list_directory", "search_files", "directory_tree", "copy_file", "move_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["*"]
allowed_roots = ["{}"]
reserved_paths = ["{}"]
protect_control_files = true
"#,
        ws.display(),
        secret_env.display()
    );
    fs::write(&policy_path, &policy_toml)?;

    let source = LocalTomlPolicySource::from_file(&policy_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let sink = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let clock = Arc::new(SystemClock::new());
    let pipeline = Arc::new(GuardPipeline::new(engine, sink, clock, None));

    let (patterns, fields) = source.runtime_path_scope();
    let specs = source.runtime_path_specs();
    let verifier = Arc::new(
        RuntimePathVerifier::new(std::slice::from_ref(&ws))?
            .with_tool_patterns(&patterns)?
            .with_path_fields(fields)
            .with_rule_specs(&specs)?
            .with_reserved_paths(&[policy_path.clone(), secret_env.clone()], true)?,
    );

    let child_script = dir.path().join("noop_child.sh");
    fs::write(
        &child_script,
        "#!/bin/sh\nwhile IFS= read -r _; do :; done\n",
    )?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_text_file","arguments":{"path": policy_path.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_text_file","arguments":{"path": secret_env.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_directory","arguments":{"path": ws.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_files","arguments":{"path": ws.to_string_lossy(),"pattern":"*"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"directory_tree","arguments":{"path": ws.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"copy_file","arguments":{"source": secret_env.to_string_lossy(), "destination": ws.join("copied.txt").to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"move_file","arguments":{"source": safe_file.to_string_lossy(), "destination": secret_env.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"read_text_file","arguments":{"path": secret_env.to_string_lossy(), "password": "SUPER_SYNTH_SECRET_999"}}}),
    ];
    let mut input = String::new();
    for r in &requests {
        input.push_str(&serde_json::to_string(r)?);
        input.push('\n');
    }

    let (client_out_tx, mut client_out_rx) = tokio::io::duplex(64 * 1024);
    run_mcp_stdio_proxy(
        BufReader::new(Cursor::new(input.into_bytes())),
        client_out_tx,
        child_script.to_str().ok_or("invalid script path")?,
        &[],
        pipeline,
        verifier,
        McpProxyConfig {
            workspace_root: Some(ws.clone()),
            environment: "local".to_owned(),
            agent_id: "p01-agent".to_owned(),
            fs_boundary: FsBoundaryMode::Strict,
            ..Default::default()
        },
    )
    .await?;

    let mut out_str = String::new();
    client_out_rx.read_to_string(&mut out_str).await?;
    assert!(!out_str.contains("SUPER_SYNTH_SECRET_999"));
    let resps = parse_ndjson_lines(&out_str)?;

    // 1, 2, 6, 7, 8 must all be errors; copied.txt must not exist, secret.env unchanged.
    for id in [1, 2, 6, 7, 8] {
        let r = find_resp_by_id(&resps, id).ok_or("missing error response")?;
        assert!(r.get("error").is_some(), "expected error for id {id}: {r}");
    }
    assert!(!ws.join("copied.txt").exists());
    assert_eq!(fs::read_to_string(&secret_env)?, "API_KEY=SUPER_ENV_VAL");

    // 3, 4, 5 must succeed and omit policies.toml and secret.env.
    for id in [3, 4, 5] {
        let r = find_resp_by_id(&resps, id).ok_or("missing list/search/tree response")?;
        let text = r.to_string();
        assert!(
            r.get("result").is_some(),
            "expected result for id {id}: {text}"
        );
        assert!(
            !text.contains("policies.toml"),
            "control file leaked in id {id}: {text}"
        );
        assert!(
            !text.contains("secret.env"),
            "reserved file leaked in id {id}: {text}"
        );
    }

    let bin = env!("CARGO_BIN_EXE_agent-guard");
    let export_out = StdCommand::new(bin)
        .args(["audit", "export", "--audit"])
        .arg(&audit_path)
        .arg("--json")
        .output()?;
    assert!(
        export_out.status.success(),
        "audit export failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let export_str = String::from_utf8(export_out.stdout)?;
    assert!(!export_str.contains("SUPER_SYNTH_SECRET_999"));

    let replay_out = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--json")
        .output()?;
    assert!(
        replay_out.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replay_json: Value = serde_json::from_slice(&replay_out.stdout)?;
    assert_eq!(
        replay_json
            .get("drifts")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    Ok(())
}

#[tokio::test]
async fn p0_2_strict_fs_local_execution_roots_clamping_and_tools_list_filter()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path().join("ws")).unwrap_or_else(|_| dir.path().join("ws"));
    fs::create_dir_all(&ws)?;
    let ws = fs::canonicalize(&ws)?;
    let outside = dir.path().join("outside.txt");
    fs::write(&outside, "secret outside")?;
    let safe = ws.join("hello.txt");
    fs::write(&safe, "line1\nline2")?;
    let link_escape = ws.join("escape");
    symlink(&outside, &link_escape)?;

    let child_log = dir.path().join("child_received.log");
    let child_script = dir.path().join("mock_p02.sh");
    let script = format!(
        r#"#!/bin/sh
LOG_FILE="{log}"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG_FILE"
  case "$line" in
    *'"method":"tools/list"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":10,"result":{{"nextCursor":"cursor-next","tools":[{{"name":"read_text_file","inputSchema":{{"type":"object"}}}},{{"name":"rm_rf","inputSchema":{{"type":"object"}}}}]}}}}'
      printf '%s\n' '{{"jsonrpc":"2.0","id":99,"method":"roots/list"}}'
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

    let audit_path = dir.path().join("audit.jsonl");
    let tool_rule = ToolListRule::new(
        "tools",
        &[
            "read_text_file".to_owned(),
            "read_multiple_files".to_owned(),
            "list_directory".to_owned(),
            "list_directory_with_sizes".to_owned(),
            "directory_tree".to_owned(),
            "search_files".to_owned(),
            "get_file_info".to_owned(),
            "list_allowed_directories".to_owned(),
            "read_media_file".to_owned(),
        ],
        &["rm_rf".to_owned()],
        &["write_file".to_owned()],
        true,
    )?;
    let path_rule = PathTraversalGuardRule::from_config(PathTraversalConfig::new(
        "paths",
        vec![ws.to_string_lossy().into_owned()],
    ))?;
    let engine = PolicyEngine::new(
        vec![Box::new(tool_rule), Box::new(path_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let sink = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let clock = Arc::new(SystemClock::new());
    let pipeline = Arc::new(GuardPipeline::new(engine, sink, clock, None));
    let verifier = Arc::new(
        RuntimePathVerifier::new(std::slice::from_ref(&ws))?
            .with_tool_patterns(&["*".to_owned()])?,
    );

    let (client_in_tx, client_in_rx) = tokio::io::duplex(64 * 1024);
    let (client_out_tx, client_out_rx) = tokio::io::duplex(64 * 1024);

    let filter: agent_guard_proxy::mcp_stdio::ToolsListFilterFn =
        Arc::new(|name: &str| name != "rm_rf");
    let config = McpProxyConfig {
        workspace_root: Some(ws.clone()),
        environment: "test".to_owned(),
        agent_id: "p02-agent".to_owned(),
        fs_boundary: FsBoundaryMode::Strict,
        filter_tools_list: true,
        tools_list_filter: Some(filter),
        ..Default::default()
    };

    let proxy_handle = tokio::spawn(async move {
        run_mcp_stdio_proxy(
            BufReader::new(client_in_rx),
            client_out_tx,
            child_script.to_str().unwrap_or_default(),
            &[],
            pipeline,
            verifier,
            config,
        )
        .await
    });

    let mut writer = client_in_tx;
    let mut reader = BufReader::new(client_out_rx);

    // Send tools/list -> expect filtered response + server roots/list request.
    let list_req = serde_json::to_string(&json!({"jsonrpc":"2.0","id":10,"method":"tools/list"}))?;
    writer.write_all(list_req.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;

    let mut line1 = String::new();
    let mut line2 = String::new();
    reader.read_line(&mut line1).await?;
    reader.read_line(&mut line2).await?;
    let mut got_tools_list = false;
    let mut got_roots_req = false;
    for l in [&line1, &line2] {
        let v: Value = serde_json::from_str(l.trim())?;
        if v.get("id").and_then(Value::as_i64) == Some(10) {
            got_tools_list = true;
            assert_eq!(
                v.get("result")
                    .and_then(|r| r.get("nextCursor"))
                    .and_then(Value::as_str),
                Some("cursor-next")
            );
            let tools = v
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(Value::as_array)
                .ok_or("missing tools array")?;
            assert_eq!(tools.len(), 1);
            assert_eq!(
                tools
                    .first()
                    .and_then(|t| t.get("name"))
                    .and_then(Value::as_str),
                Some("read_text_file")
            );
            assert!(tools.first().and_then(|t| t.get("inputSchema")).is_some());
        } else if v.get("method").and_then(Value::as_str) == Some("roots/list") {
            got_roots_req = true;
        }
    }
    assert!(got_tools_list && got_roots_req);

    // Client responds to roots/list with wider roots -> proxy must clamp to `ws`.
    let roots_resp = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "result": { "roots": [{ "uri": "file:///", "name": "root" }, { "uri": "file:///etc", "name": "etc" }] }
    }))?;
    writer.write_all(roots_resp.as_bytes()).await?;
    writer.write_all(b"\n").await?;

    // Local Strict FS calls + denials.
    let calls = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_text_file","arguments":{"path": safe.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_directory","arguments":{"path": ws.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_files","arguments":{"path": ws.to_string_lossy(),"pattern":"*.txt"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_file_info","arguments":{"path": safe.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_allowed_directories","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"directory_tree","arguments":{"path": ws.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_directory_with_sizes","arguments":{"path": ws.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"read_media_file","arguments":{"path": safe.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"read_multiple_files","arguments":{"paths":[safe.to_string_lossy(), outside.to_string_lossy()]}}}),
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"read_text_file","arguments":{"path": outside.to_string_lossy()}}}),
        json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"write_file","arguments":{"path": ws.join("new.txt").to_string_lossy(), "content":"nope"}}}),
        json!({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"read_text_file","arguments":{"path": link_escape.to_string_lossy()}}}),
    ];
    for c in &calls {
        writer
            .write_all(serde_json::to_string(c)?.as_bytes())
            .await?;
        writer.write_all(b"\n").await?;
    }
    writer.flush().await?;
    drop(writer);

    let mut rest = String::new();
    reader.read_to_string(&mut rest).await?;
    proxy_handle.await??;

    let resps = parse_ndjson_lines(&rest)?;
    for id in [1, 2, 3, 4, 5, 6, 7, 8] {
        let r = find_resp_by_id(&resps, id).ok_or("missing local FS success")?;
        assert!(
            r.get("result").is_some(),
            "expected result for id {id}: {r}"
        );
    }
    for (id, expected_code) in [(11, -32001), (12, -32001), (13, -32002), (14, -32003)] {
        let r = find_resp_by_id(&resps, id).ok_or("missing error response")?;
        assert_eq!(
            r.get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_i64),
            Some(expected_code),
            "unexpected error code for id {id}: {r}"
        );
    }
    assert!(!ws.join("new.txt").exists());

    let child_received = fs::read_to_string(&child_log)?;
    assert!(
        !child_received.contains("tools/call"),
        "strict FS leaked to child: {child_received}"
    );
    assert!(child_received.contains(&ws.to_string_lossy().into_owned()));
    assert!(!child_received.contains("file:///etc"));

    Ok(())
}

#[tokio::test]
#[ignore = "requires npx and network"]
async fn p0_2_pinned_mcp_server_filesystem_integration() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    let sample_path = ws.join("sample.txt");
    fs::write(&sample_path, "hello from pinned server")?;

    let audit_path = dir.path().join("audit.jsonl");
    let tool_rule = ToolListRule::new("tools", &["read_text_file".to_owned()], &[], &[], true)?;
    let path_rule = PathTraversalGuardRule::from_config(PathTraversalConfig::new(
        "paths",
        vec![ws.to_string_lossy().into_owned()],
    ))?;
    let engine = PolicyEngine::new(
        vec![Box::new(tool_rule), Box::new(path_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let sink = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let clock = Arc::new(SystemClock::new());
    let pipeline = Arc::new(GuardPipeline::new(engine, sink, clock, None));
    let verifier = Arc::new(
        RuntimePathVerifier::new(std::slice::from_ref(&ws))?
            .with_tool_patterns(&["*".to_owned()])?,
    );

    let frames = [
        json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "server/discover",
            "params": {
                "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "agent-guard-test", "version": "0.2.1" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read_text_file",
                "arguments": { "path": sample_path.to_string_lossy() }
            }
        }),
    ];
    let mut input = String::new();
    for f in &frames {
        input.push_str(&serde_json::to_string(f)?);
        input.push('\n');
    }
    let (client_out_tx, mut client_out_rx) = tokio::io::duplex(64 * 1024);
    let args = vec![
        "-y".to_owned(),
        "@modelcontextprotocol/server-filesystem@2.5.0".to_owned(),
        ws.to_string_lossy().into_owned(),
    ];
    run_mcp_stdio_proxy(
        BufReader::new(Cursor::new(input.into_bytes())),
        client_out_tx,
        "npx",
        &args,
        pipeline,
        verifier,
        McpProxyConfig {
            workspace_root: Some(ws),
            fs_boundary: FsBoundaryMode::Strict,
            filter_tools_list: true,
            ..Default::default()
        },
    )
    .await?;
    let mut out_str = String::new();
    client_out_rx.read_to_string(&mut out_str).await?;
    let resps = parse_ndjson_lines(&out_str)?;

    let discover_resp = find_resp_by_id(&resps, 0).ok_or("missing server/discover response")?;
    assert_ne!(
        discover_resp
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32001),
        "server/discover must not be policy-denied"
    );

    let init_resp = find_resp_by_id(&resps, 1).ok_or("missing initialize response")?;
    assert!(init_resp.get("result").is_some());

    let list_resp = find_resp_by_id(&resps, 2).ok_or("missing tools/list response")?;
    let tools = list_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .ok_or("missing tools array")?;
    assert!(
        tools
            .iter()
            .any(|t| t.get("name").and_then(Value::as_str) == Some("read_text_file"))
    );

    let call_resp = find_resp_by_id(&resps, 3).ok_or("missing read_text_file response")?;
    let content_text = call_resp
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str);
    assert_eq!(content_text, Some("hello from pinned server"));
    let structured_text = call_resp
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .and_then(|s| s.get("content"))
        .and_then(Value::as_str);
    assert_eq!(structured_text, Some("hello from pinned server"));
    Ok(())
}

#[test]
fn p1_1_cli_doctor_and_explain() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws)?;
    let policy_path = ws.join("policies.toml");
    fs::write(
        &policy_path,
        r#"
[[rules]]
type = "tool_list"
id = "tl"
allowlist = ["list_dir", "read_text_file"]
denylist = ["delete_file"]
require_approval = ["write_file"]
"#,
    )?;

    let bin = env!("CARGO_BIN_EXE_agent-guard");

    // 1. Doctor detects legacy `list_dir` and exposed control file inside ws.
    let doc_out = StdCommand::new(bin)
        .args(["doctor", "--policy"])
        .arg(&policy_path)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--json")
        .output()?;
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout)?;
    let findings = doc_json
        .get("findings")
        .and_then(Value::as_array)
        .ok_or("missing doctor findings")?;
    assert!(
        findings
            .iter()
            .any(|f| { f.get("code").and_then(Value::as_str) == Some("legacy_tool_name") })
    );
    assert!(
        findings
            .iter()
            .any(|f| { f.get("code").and_then(Value::as_str) == Some("exposed_control_file") })
    );

    // 2. Explain on 3 synthetic requests: Allow, Deny, RequireApproval with zero side effects.
    let audit_absent = ws.join("should_not_exist.jsonl");
    for (req_json, expected_decision) in [
        (
            r#"{"name":"read_text_file","arguments":{"path":"a.txt"}}"#,
            "allow",
        ),
        (
            r#"{"name":"delete_file","arguments":{"path":"a.txt"}}"#,
            "deny",
        ),
        (
            r#"{"name":"write_file","arguments":{"path":"a.txt","content":"hi"}}"#,
            "require_approval",
        ),
    ] {
        let exp_out = StdCommand::new(bin)
            .args(["explain", "--policy"])
            .arg(&policy_path)
            .arg("--request")
            .arg(req_json)
            .arg("--json")
            .output()?;
        assert!(
            exp_out.status.success(),
            "explain failed: {}",
            String::from_utf8_lossy(&exp_out.stderr)
        );
        let exp_json: Value = serde_json::from_slice(&exp_out.stdout)?;
        assert_eq!(
            exp_json.get("decision").and_then(Value::as_str),
            Some(expected_decision)
        );
    }
    assert!(!audit_absent.exists());
    assert!(!ws.join("a.txt").exists());

    Ok(())
}

#[tokio::test]
async fn p1_2_headless_socket_approval_concurrency_and_preconditions()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    let read_target = ws.join("readable.txt");
    fs::write(&read_target, "concurrent read ok")?;
    let write_target = ws.join("approved_write.txt");
    let deny_target = ws.join("denied_write.txt");
    let timeout_target = ws.join("timeout_write.txt");
    let race_target = ws.join("raced_write.txt");
    fs::write(&race_target, "initial")?;

    let policy_path = dir.path().join("policies.toml");
    fs::write(
        &policy_path,
        format!(
            r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_text_file"]
require_approval = ["write_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["*"]
allowed_roots = ["{}"]
"#,
            ws.display()
        ),
    )?;
    let audit_path = dir.path().join("audit.jsonl");

    let pid = std::process::id();
    let sock_path = PathBuf::from(format!("/tmp/ag-{pid}-p12.sock"));
    let tok_path = PathBuf::from(format!("/tmp/ag-{pid}-p12.tok"));
    let _cleanup = SocketCleanup(vec![sock_path.clone(), tok_path.clone()]);

    let child_script = dir.path().join("noop_p12.sh");
    fs::write(
        &child_script,
        "#!/bin/sh\nwhile IFS= read -r _; do :; done\n",
    )?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let bin = env!("CARGO_BIN_EXE_agent-guard");
    let mut child = TokioCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_path)
        .arg("--approval-token-file")
        .arg(&tok_path)
        .arg("--approval-timeout-secs")
        .arg("2")
        .arg("--")
        .arg(&child_script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    // Wait for socket and token file to be ready.
    for _ in 0..50 {
        if sock_path.exists() && tok_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(sock_path.exists() && tok_path.exists());

    let mut stdin = child.stdin.take().ok_or("missing child stdin")?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let mut reader = BufReader::new(stdout);

    // 1. Send write_file with a secret -> pauses, leaving file untouched.
    let req_write = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": write_target.to_string_lossy(),
                "content": "hello token=sk-approvalsecret999"
            }
        }
    });
    stdin
        .write_all(serde_json::to_string(&req_write)?.as_bytes())
        .await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await?;

    // Wait for pending approval to appear via `approvals list`.
    let mut pending_id = None;
    for _ in 0..40 {
        let out = StdCommand::new(bin)
            .args(["approvals", "list", "--socket"])
            .arg(&sock_path)
            .arg("--token-file")
            .arg(&tok_path)
            .arg("--json")
            .output()?;
        if out.status.success() {
            let list: Vec<Value> = serde_json::from_slice(&out.stdout)?;
            let rendered = String::from_utf8_lossy(&out.stdout);
            assert!(!rendered.contains("sk-approvalsecret999"));
            if let Some(id) = list
                .first()
                .and_then(|v| v.get("request_id"))
                .and_then(Value::as_str)
            {
                pending_id = Some(id.to_owned());
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let req_id_1 = pending_id.ok_or("expected pending approval 1")?;
    assert!(!write_target.exists());

    // 2. Concurrent read_text_file completes while write_file waits.
    let req_read = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "read_text_file", "arguments": { "path": read_target.to_string_lossy() } }
    });
    stdin
        .write_all(serde_json::to_string(&req_read)?.as_bytes())
        .await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await?;

    let mut read_line = String::new();
    tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut read_line)).await??;
    let read_resp: Value = serde_json::from_str(read_line.trim())?;
    assert_eq!(read_resp.get("id").and_then(Value::as_i64), Some(2));
    assert!(read_resp.get("result").is_some());

    // 3. Approve write_file -> executes once; double-approve fails.
    let approve_out = StdCommand::new(bin)
        .args(["approvals", "approve", "--socket"])
        .arg(&sock_path)
        .arg("--token-file")
        .arg(&tok_path)
        .arg("--request-id")
        .arg(&req_id_1)
        .output()?;
    assert!(approve_out.status.success());

    let mut write_line = String::new();
    tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut write_line)).await??;
    let write_resp: Value = serde_json::from_str(write_line.trim())?;
    assert_eq!(write_resp.get("id").and_then(Value::as_i64), Some(1));
    assert!(write_resp.get("result").is_some());
    assert!(write_target.exists());

    let double_approve = StdCommand::new(bin)
        .args(["approvals", "approve", "--socket"])
        .arg(&sock_path)
        .arg("--token-file")
        .arg(&tok_path)
        .arg("--request-id")
        .arg(&req_id_1)
        .output()?;
    assert!(!double_approve.status.success());

    // 4. Deny flow.
    let req_deny = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "write_file", "arguments": { "path": deny_target.to_string_lossy(), "content": "x" } }
    });
    stdin
        .write_all(serde_json::to_string(&req_deny)?.as_bytes())
        .await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await?;

    let mut deny_id = None;
    for _ in 0..40 {
        let out = StdCommand::new(bin)
            .args(["approvals", "list", "--socket"])
            .arg(&sock_path)
            .arg("--token-file")
            .arg(&tok_path)
            .arg("--json")
            .output()?;
        let list: Vec<Value> = serde_json::from_slice(&out.stdout)?;
        if let Some(id) = list
            .first()
            .and_then(|v| v.get("request_id"))
            .and_then(Value::as_str)
        {
            deny_id = Some(id.to_owned());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let req_id_3 = deny_id.ok_or("expected pending approval 3")?;
    let deny_out = StdCommand::new(bin)
        .args(["approvals", "deny", "--socket"])
        .arg(&sock_path)
        .arg("--token-file")
        .arg(&tok_path)
        .arg("--request-id")
        .arg(&req_id_3)
        .output()?;
    assert!(deny_out.status.success());

    let mut deny_line = String::new();
    tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut deny_line)).await??;
    let deny_resp: Value = serde_json::from_str(deny_line.trim())?;
    assert_eq!(
        deny_resp
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32002)
    );
    assert!(!deny_target.exists());

    // 5. Timeout flow (approval-timeout-secs = 2).
    let req_timeout = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "write_file", "arguments": { "path": timeout_target.to_string_lossy(), "content": "x" } }
    });
    stdin
        .write_all(serde_json::to_string(&req_timeout)?.as_bytes())
        .await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await?;

    let mut to_line = String::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut to_line)).await??;
    let to_resp: Value = serde_json::from_str(to_line.trim())?;
    assert_eq!(
        to_resp
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32002)
    );
    assert!(!timeout_target.exists());

    // 6. Concurrent file modification before approval execution -> -32003 and file stays at modified state.
    let req_race = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": { "name": "write_file", "arguments": { "path": race_target.to_string_lossy(), "content": "overwritten" } }
    });
    stdin
        .write_all(serde_json::to_string(&req_race)?.as_bytes())
        .await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await?;

    let mut race_id = None;
    for _ in 0..40 {
        let out = StdCommand::new(bin)
            .args(["approvals", "list", "--socket"])
            .arg(&sock_path)
            .arg("--token-file")
            .arg(&tok_path)
            .arg("--json")
            .output()?;
        let list: Vec<Value> = serde_json::from_slice(&out.stdout)?;
        if let Some(id) = list
            .first()
            .and_then(|v| v.get("request_id"))
            .and_then(Value::as_str)
        {
            race_id = Some(id.to_owned());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let req_id_5 = race_id.ok_or("expected pending approval 5")?;
    fs::write(&race_target, "concurrently-modified")?;

    let approve_race = StdCommand::new(bin)
        .args(["approvals", "approve", "--socket"])
        .arg(&sock_path)
        .arg("--token-file")
        .arg(&tok_path)
        .arg("--request-id")
        .arg(&req_id_5)
        .output()?;
    assert!(approve_race.status.success());

    let mut race_line = String::new();
    tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut race_line)).await??;
    let race_resp: Value = serde_json::from_str(race_line.trim())?;
    assert_eq!(
        race_resp
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32003)
    );
    assert_eq!(fs::read_to_string(&race_target)?, "concurrently-modified");

    drop(stdin);
    let _ = child.wait().await;
    Ok(())
}

#[tokio::test]
async fn p1_3_correlation_out_of_order_timeout_crash_summary_and_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let policy_path = dir.path().join("policies.toml");
    fs::write(
        &policy_path,
        r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["fast_a", "fast_b", "mcp_err", "hang_tool", "crash_tool"]
require_approval = ["needs_app"]
"#,
    )?;
    let audit_path = dir.path().join("audit.jsonl");

    // Mock server: out-of-order (102 before 101), MCP isError: true (103), hang (104), crash (105).
    let child_script = dir.path().join("mock_p13.sh");
    fs::write(
        &child_script,
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"fast_a"'*)
      (sleep 0.15; printf '%s\n' '{"jsonrpc":"2.0","id":101,"result":{"content":[{"type":"text","text":"a"}]}}') &
      ;;
    *'"fast_b"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":102,"result":{"content":[{"type":"text","text":"b"}]}}'
      ;;
    *'"mcp_err"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":103,"result":{"isError":true,"content":[{"type":"text","text":"boom"}]}}'
      ;;
    *'"hang_tool"'*)
      sleep 5 >/dev/null 2>&1 &
      ;;
    *'"crash_tool"'*)
      exit 1
      ;;
  esac
done
"#,
    )?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let source = LocalTomlPolicySource::from_file(&policy_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let sink = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let clock = Arc::new(SystemClock::new());
    let pipeline = Arc::new(GuardPipeline::new(engine, sink, clock, None));
    let verifier = Arc::new(RuntimePathVerifier::new(&[])?);

    let (client_in_tx, client_in_rx) = tokio::io::duplex(64 * 1024);
    let (client_out_tx, client_out_rx) = tokio::io::duplex(64 * 1024);

    let proxy_handle = tokio::spawn(async move {
        run_mcp_stdio_proxy(
            BufReader::new(client_in_rx),
            client_out_tx,
            child_script.to_str().unwrap_or_default(),
            &[],
            pipeline,
            verifier,
            McpProxyConfig {
                fs_boundary: FsBoundaryMode::ExternalSandbox,
                upstream_timeout_secs: 1,
                ..Default::default()
            },
        )
        .await
    });

    let mut writer = client_in_tx;
    let mut reader = BufReader::new(client_out_rx);

    // Send 101 (fast_a), 102 (fast_b), 103 (mcp_err), 106 (needs_app -> denied), 104 (hang_tool -> timeout).
    for req in [
        json!({"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"fast_a","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"fast_b","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":103,"method":"tools/call","params":{"name":"mcp_err","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":106,"method":"tools/call","params":{"name":"needs_app","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":104,"method":"tools/call","params":{"name":"hang_tool","arguments":{}}}),
    ] {
        writer
            .write_all(serde_json::to_string(&req)?.as_bytes())
            .await?;
        writer.write_all(b"\n").await?;
    }
    writer.flush().await?;

    // Wait for 104 timeout (-32004) before sending crash_tool (105).
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let crash_req = json!({"jsonrpc":"2.0","id":105,"method":"tools/call","params":{"name":"crash_tool","arguments":{}}});
    writer
        .write_all(serde_json::to_string(&crash_req)?.as_bytes())
        .await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;

    // Keep client_in open while child crashes so stdout EOF is observed first -> ChildLost.
    let mut raw_out = String::new();
    let mut line_buf = String::new();
    let mut saw_crash_err = false;
    for _ in 0..10 {
        line_buf.clear();
        let n =
            tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line_buf)).await??;
        if n == 0 {
            break;
        }
        raw_out.push_str(&line_buf);
        if let Ok(v) = serde_json::from_str::<Value>(line_buf.trim())
            && v.get("id").and_then(Value::as_i64) == Some(105)
        {
            saw_crash_err = true;
            break;
        }
    }
    assert!(saw_crash_err, "expected -32005 response for crash_tool");
    drop(writer);

    let mut rest = String::new();
    reader.read_to_string(&mut rest).await?;
    raw_out.push_str(&rest);
    proxy_handle.await??;

    let resps = parse_ndjson_lines(&raw_out)?;
    assert_eq!(
        find_resp_by_id(&resps, 104)
            .and_then(|v| v.get("error"))
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32004)
    );
    assert_eq!(
        find_resp_by_id(&resps, 105)
            .and_then(|v| v.get("error"))
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32005)
    );

    let bin = env!("CARGO_BIN_EXE_agent-guard");
    let summary_out = StdCommand::new(bin)
        .args(["audit", "summary", "--audit"])
        .arg(&audit_path)
        .arg("--json")
        .output()?;
    assert!(summary_out.status.success());
    let summary: Value = serde_json::from_slice(&summary_out.stdout)?;
    assert_eq!(
        summary.get("total_operations").and_then(Value::as_u64),
        Some(6)
    );
    assert_eq!(
        summary.get("authorization_events").and_then(Value::as_u64),
        Some(7)
    );
    assert_eq!(
        summary.get("outcome_events").and_then(Value::as_u64),
        Some(6)
    );
    let by_outcome = summary
        .get("by_outcome")
        .and_then(Value::as_object)
        .ok_or("missing by_outcome")?;
    assert_eq!(by_outcome.get("succeeded").and_then(Value::as_u64), Some(2));
    assert_eq!(
        by_outcome.get("mcp_tool_error").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(by_outcome.get("blocked").and_then(Value::as_u64), Some(1));
    assert_eq!(by_outcome.get("timeout").and_then(Value::as_u64), Some(1));
    assert_eq!(
        by_outcome.get("child_lost").and_then(Value::as_u64),
        Some(1)
    );

    // Legacy v1 log check: trace-only log reports legacy_operations_without_outcome = 1.
    let legacy_path = dir.path().join("legacy_v1.jsonl");
    let legacy_sink = JsonlAuditSink::open(&legacy_path, false)?;
    let legacy_engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let legacy_eval = legacy_engine.evaluate(
        &ToolRequest::new(
            RequestId::new("leg-1"),
            "fast_a",
            json!({}),
            ActorContext::new("a"),
        ),
        &PolicyContext::new("local"),
        &FixedClock::new(10),
    )?;
    legacy_sink.append(&legacy_eval.trace)?;
    legacy_sink.flush()?;
    let legacy_sum_out = StdCommand::new(bin)
        .args(["audit", "summary", "--audit"])
        .arg(&legacy_path)
        .arg("--json")
        .output()?;
    let legacy_sum: Value = serde_json::from_slice(&legacy_sum_out.stdout)?;
    assert_eq!(
        legacy_sum
            .get("legacy_operations_without_outcome")
            .and_then(Value::as_u64),
        Some(1)
    );

    // Replay clean, then tamper trace record, then tamper outcome record.
    let replay_ok = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--json")
        .output()?;
    assert!(replay_ok.status.success());

    let orig_audit = fs::read_to_string(&audit_path)?;
    let tampered_trace = orig_audit.replacen("fast_a", "fast_X", 1);
    let tampered_trace_path = dir.path().join("tampered_trace.jsonl");
    fs::write(&tampered_trace_path, tampered_trace)?;
    let replay_bad_trace = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&tampered_trace_path)
        .output()?;
    assert!(!replay_bad_trace.status.success());

    let tampered_outcome =
        orig_audit.replacen("\"outcome\":\"succeeded\"", "\"outcome\":\"blocked\"", 1);
    let tampered_outcome_path = dir.path().join("tampered_outcome.jsonl");
    fs::write(&tampered_outcome_path, tampered_outcome)?;
    let replay_bad_outcome = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&tampered_outcome_path)
        .output()?;
    assert!(!replay_bad_outcome.status.success());

    Ok(())
}

#[test]
fn fix1_audit_export_refuses_protected_targets_and_requires_overwrite()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let policy_path = dir.path().join("policies.toml");
    fs::write(
        &policy_path,
        r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_text_file"]
"#,
    )?;
    let source = LocalTomlPolicySource::from_file(&policy_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let clock = FixedClock::new(100);
    let req = ToolRequest::new(
        RequestId::new("exp-1"),
        "read_text_file",
        json!({"path": "a.txt", "password": "SYNTH_EXPORT_SECRET"}),
        ActorContext::new("agent"),
    );
    let eval = engine.evaluate(&req, &PolicyContext::new("local"), &clock)?;

    let audit_path = dir.path().join("audit.jsonl");
    let sink = JsonlAuditSink::open(&audit_path, false)?;
    sink.append(&eval.trace)?;
    sink.flush()?;
    let orig_bytes = fs::read(&audit_path)?;

    let bin = env!("CARGO_BIN_EXE_agent-guard");

    // 1. Same path refused (even with --overwrite).
    for extra in [&[][..], &["--overwrite"][..]] {
        let out = StdCommand::new(bin)
            .args(["audit", "export", "--audit"])
            .arg(&audit_path)
            .arg("--out")
            .arg(&audit_path)
            .args(extra)
            .output()?;
        assert!(!out.status.success());
    }

    // 2. Symlink alias refused.
    let sym_path = dir.path().join("audit_link.jsonl");
    symlink(&audit_path, &sym_path)?;
    let sym_out = StdCommand::new(bin)
        .args(["audit", "export", "--audit"])
        .arg(&audit_path)
        .arg("--out")
        .arg(&sym_path)
        .arg("--overwrite")
        .output()?;
    assert!(!sym_out.status.success());

    // 3. Hardlink alias refused.
    let hard_path = dir.path().join("audit_hard.jsonl");
    fs::hard_link(&audit_path, &hard_path)?;
    let hard_out = StdCommand::new(bin)
        .args(["audit", "export", "--audit"])
        .arg(&audit_path)
        .arg("--out")
        .arg(&hard_path)
        .arg("--overwrite")
        .output()?;
    assert!(!hard_out.status.success());

    // 4. macOS case-variant refused.
    if cfg!(target_os = "macos") {
        let case_path = dir.path().join("AUDIT.JSONL");
        let case_out = StdCommand::new(bin)
            .args(["audit", "export", "--audit"])
            .arg(&audit_path)
            .arg("--out")
            .arg(&case_path)
            .arg("--overwrite")
            .output()?;
        assert!(!case_out.status.success());
    }

    // 5. Existing unrelated file refused without --overwrite, succeeds WITH --overwrite.
    let unrelated = dir.path().join("existing.json");
    fs::write(&unrelated, "do-not-clobber")?;
    let no_ov = StdCommand::new(bin)
        .args(["audit", "export", "--audit"])
        .arg(&audit_path)
        .arg("--out")
        .arg(&unrelated)
        .arg("--json")
        .output()?;
    assert!(!no_ov.status.success());
    assert_eq!(fs::read_to_string(&unrelated)?, "do-not-clobber");

    let with_ov = StdCommand::new(bin)
        .args(["audit", "export", "--audit"])
        .arg(&audit_path)
        .arg("--out")
        .arg(&unrelated)
        .arg("--json")
        .arg("--overwrite")
        .output()?;
    assert!(with_ov.status.success());
    let exported = fs::read_to_string(&unrelated)?;
    assert!(!exported.contains("SYNTH_EXPORT_SECRET"));

    // Original audit bytes untouched and replay passes cleanly.
    assert_eq!(fs::read(&audit_path)?, orig_bytes);
    let replay_ok = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--json")
        .output()?;
    assert!(replay_ok.status.success());

    #[cfg(feature = "sqlite")]
    {
        let db_path = dir.path().join("audit.db");
        let sq_sink = agent_guard_audit::SqliteAuditSink::open(&db_path, false)?;
        sq_sink.append(&eval.trace)?;
        sq_sink.flush()?;

        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        let wal_out = StdCommand::new(bin)
            .args(["audit", "export", "--audit"])
            .arg(&db_path)
            .arg("--sqlite")
            .arg("--out")
            .arg(&wal_path)
            .arg("--overwrite")
            .output()?;
        assert!(!wal_out.status.success());

        let sq_export = dir.path().join("sq_export.json");
        let sq_ok = StdCommand::new(bin)
            .args(["audit", "export", "--audit"])
            .arg(&db_path)
            .arg("--sqlite")
            .arg("--out")
            .arg(&sq_export)
            .arg("--json")
            .output()?;
        assert!(
            sq_ok.status.success(),
            "sqlite audit export failed: {}",
            String::from_utf8_lossy(&sq_ok.stderr)
        );
        assert!(!fs::read_to_string(&sq_export)?.contains("SYNTH_EXPORT_SECRET"));
    }

    Ok(())
}

#[tokio::test]
async fn fix2_concurrent_proxy_socket_isolation_and_active_refusal()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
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
tool_patterns = ["*"]
allowed_roots = ["{}"]
"#,
            ws.display()
        ),
    )?;
    let child_script = dir.path().join("noop_fix2.sh");
    fs::write(
        &child_script,
        "#!/bin/sh\nwhile IFS= read -r _; do :; done\n",
    )?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let pid = std::process::id();
    let sock_a = PathBuf::from(format!("/tmp/ag-{pid}-f2a.sock"));
    let tok_a = PathBuf::from(format!("/tmp/ag-{pid}-f2a.tok"));
    let sock_b = PathBuf::from(format!("/tmp/ag-{pid}-f2b.sock"));
    let tok_b = PathBuf::from(format!("/tmp/ag-{pid}-f2b.tok"));
    let _cleanup = SocketCleanup(vec![
        sock_a.clone(),
        tok_a.clone(),
        sock_b.clone(),
        tok_b.clone(),
    ]);

    let bin = env!("CARGO_BIN_EXE_agent-guard");
    let audit_a = dir.path().join("audit_a.jsonl");
    let audit_b = dir.path().join("audit_b.jsonl");

    let mut proxy_a = TokioCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_a)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_a)
        .arg("--approval-token-file")
        .arg(&tok_a)
        .arg("--")
        .arg(&child_script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    for _ in 0..50 {
        if sock_a.exists() && tok_a.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(sock_a.exists() && tok_a.exists());

    // Second proxy on SAME --approval-socket must exit non-zero without disrupting proxy_a.
    let collide_out = StdCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(dir.path().join("audit_collide.jsonl"))
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_a)
        .arg("--approval-token-file")
        .arg(&tok_a)
        .arg("--")
        .arg(&child_script)
        .output()?;
    assert!(!collide_out.status.success());
    assert!(sock_a.exists() && tok_a.exists());

    // Second proxy on DISTINCT socket operates concurrently.
    let mut proxy_b = TokioCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_b)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_b)
        .arg("--approval-token-file")
        .arg(&tok_b)
        .arg("--")
        .arg(&child_script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    for _ in 0..50 {
        if sock_b.exists() && tok_b.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(sock_b.exists() && tok_b.exists());

    let mut stdin_a = proxy_a.stdin.take().ok_or("missing stdin_a")?;
    let mut reader_a = BufReader::new(proxy_a.stdout.take().ok_or("missing stdout_a")?);
    let mut stdin_b = proxy_b.stdin.take().ok_or("missing stdin_b")?;
    let mut reader_b = BufReader::new(proxy_b.stdout.take().ok_or("missing stdout_b")?);

    let target_a = ws.join("out_a.txt");
    let target_b = ws.join("out_b.txt");
    for (stdin, id, target) in [(&mut stdin_a, 1, &target_a), (&mut stdin_b, 2, &target_b)] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": "write_file", "arguments": { "path": target.to_string_lossy(), "content": "ok" } }
        });
        stdin
            .write_all(serde_json::to_string(&req)?.as_bytes())
            .await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
    }

    for (sock, tok) in [(&sock_a, &tok_a), (&sock_b, &tok_b)] {
        let mut req_id = None;
        for _ in 0..40 {
            let list_out = StdCommand::new(bin)
                .args(["approvals", "list", "--socket"])
                .arg(sock)
                .arg("--token-file")
                .arg(tok)
                .arg("--json")
                .output()?;
            let list: Vec<Value> = serde_json::from_slice(&list_out.stdout)?;
            if let Some(id) = list
                .first()
                .and_then(|v| v.get("request_id"))
                .and_then(Value::as_str)
            {
                req_id = Some(id.to_owned());
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let id_str = req_id.ok_or("expected pending approval")?;
        let app_out = StdCommand::new(bin)
            .args(["approvals", "approve", "--socket"])
            .arg(sock)
            .arg("--token-file")
            .arg(tok)
            .arg("--request-id")
            .arg(&id_str)
            .output()?;
        assert!(app_out.status.success());
    }

    let mut line_a = String::new();
    let mut line_b = String::new();
    tokio::time::timeout(Duration::from_secs(3), reader_a.read_line(&mut line_a)).await??;
    tokio::time::timeout(Duration::from_secs(3), reader_b.read_line(&mut line_b)).await??;
    assert!(target_a.exists() && target_b.exists());

    drop(stdin_a);
    drop(stdin_b);
    let _ = proxy_a.wait().await?;
    let _ = proxy_b.wait().await?;
    Ok(())
}

#[tokio::test]
async fn fix2_distinct_sockets_shared_token_and_foreign_token_file_protected()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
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
tool_patterns = ["*"]
allowed_roots = ["{}"]
"#,
            ws.display()
        ),
    )?;
    let child_script = dir.path().join("noop_fix2_tok.sh");
    fs::write(
        &child_script,
        "#!/bin/sh\nwhile IFS= read -r _; do :; done\n",
    )?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let bin = env!("CARGO_BIN_EXE_agent-guard");
    let pid = std::process::id();
    let sock_a = PathBuf::from(format!("/tmp/ag-{pid}-tok-a.sock"));
    let sock_b = PathBuf::from(format!("/tmp/ag-{pid}-tok-b.sock"));
    let shared_tok = dir.path().join("shared.token");
    let sock_c = PathBuf::from(format!("/tmp/ag-{pid}-tok-c.sock"));
    let foreign_tok = dir.path().join("foreign.txt");
    let stale_sock = PathBuf::from(format!("/tmp/ag-{pid}-tok-stale.sock"));
    let sha_tok = dir.path().join("backup.sha256");
    let _cleanup = SocketCleanup(vec![
        sock_a.clone(),
        sock_b.clone(),
        sock_c.clone(),
        stale_sock.clone(),
    ]);

    let audit_a = dir.path().join("audit_a.jsonl");
    let audit_b = dir.path().join("audit_b.jsonl");
    let audit_c = dir.path().join("audit_c.jsonl");
    let audit_d = dir.path().join("audit_d.jsonl");

    // 1. Start Proxy A with (sock_a, shared_tok).
    let mut proxy_a = TokioCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_a)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_a)
        .arg("--approval-token-file")
        .arg(&shared_tok)
        .arg("--")
        .arg(&child_script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    for _ in 0..50 {
        if sock_a.exists() && shared_tok.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(sock_a.exists() && shared_tok.exists());
    let orig_tok_bytes = fs::read(&shared_tok)?;

    // 2. Start Proxy B with a distinct socket `sock_b` but the SAME `shared_tok` -> must fail
    //    without touching `shared_tok` or leaving `sock_b` behind.
    let proxy_b_out = StdCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_b)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_b)
        .arg("--approval-token-file")
        .arg(&shared_tok)
        .arg("--")
        .arg(&child_script)
        .output()?;
    assert!(!proxy_b_out.status.success());
    assert!(!sock_b.exists());
    assert_eq!(fs::read(&shared_tok)?, orig_tok_bytes);

    // 3. Proxy A's approval channel still works end-to-end.
    let mut stdin_a = proxy_a.stdin.take().ok_or("missing stdin_a")?;
    let mut reader_a = BufReader::new(proxy_a.stdout.take().ok_or("missing stdout_a")?);
    let target_a = ws.join("ok_a.txt");
    let req_a = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "write_file", "arguments": { "path": target_a.to_string_lossy(), "content": "a" } }
    });
    stdin_a
        .write_all(serde_json::to_string(&req_a)?.as_bytes())
        .await?;
    stdin_a.write_all(b"\n").await?;
    stdin_a.flush().await?;

    let mut req_id = None;
    for _ in 0..50 {
        let list_out = StdCommand::new(bin)
            .args(["approvals", "list", "--socket"])
            .arg(&sock_a)
            .arg("--token-file")
            .arg(&shared_tok)
            .arg("--json")
            .output()?;
        let list: Vec<Value> = serde_json::from_slice(&list_out.stdout)?;
        if let Some(id) = list
            .first()
            .and_then(|v| v.get("request_id"))
            .and_then(Value::as_str)
        {
            req_id = Some(id.to_owned());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let id_str = req_id.ok_or("expected pending approval on proxy_a")?;
    let app_out = StdCommand::new(bin)
        .args(["approvals", "approve", "--socket"])
        .arg(&sock_a)
        .arg("--token-file")
        .arg(&shared_tok)
        .arg("--request-id")
        .arg(&id_str)
        .output()?;
    assert!(app_out.status.success());

    let mut line_a = String::new();
    tokio::time::timeout(Duration::from_secs(3), reader_a.read_line(&mut line_a)).await??;
    assert!(target_a.exists());

    drop(stdin_a);
    let _ = proxy_a.wait().await?;

    // 4. Pre-existing foreign regular file as `--approval-token-file` -> must fail without
    //    modifying content, permissions (0o644), or existence, and without leaving `sock_c`.
    fs::write(&foreign_tok, b"keep-me-intact\n")?;
    fs::set_permissions(&foreign_tok, fs::Permissions::from_mode(0o644))?;
    let proxy_c_out = StdCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_c)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_c)
        .arg("--approval-token-file")
        .arg(&foreign_tok)
        .arg("--")
        .arg(&child_script)
        .output()?;
    assert!(!proxy_c_out.status.success());
    assert!(!sock_c.exists());
    assert_eq!(fs::read(&foreign_tok)?, b"keep-me-intact\n");
    assert_eq!(
        fs::metadata(&foreign_tok)?.permissions().mode() & 0o777,
        0o644
    );

    // 5. Stale dead socket + pre-existing 0o600 64-lowercase-hex SHA-256 checksum file as
    //    `--approval-token-file` -> must exit non-zero and preserve exact bytes, 0o600 mode, and
    //    existence without activating the stale socket.
    {
        let _dead_listener = std::os::unix::net::UnixListener::bind(&stale_sock)?;
    }
    let sha_bytes = b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    fs::write(&sha_tok, sha_bytes)?;
    fs::set_permissions(&sha_tok, fs::Permissions::from_mode(0o600))?;
    let proxy_d_out = StdCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_d)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&stale_sock)
        .arg("--approval-token-file")
        .arg(&sha_tok)
        .arg("--")
        .arg(&child_script)
        .output()?;
    assert!(!proxy_d_out.status.success());
    let connect_err = std::os::unix::net::UnixStream::connect(&stale_sock)
        .err()
        .ok_or("expected stale socket to remain inactive")?;
    assert_eq!(connect_err.kind(), std::io::ErrorKind::ConnectionRefused);
    assert!(sha_tok.exists());
    assert_eq!(fs::read(&sha_tok)?, sha_bytes);
    assert_eq!(fs::metadata(&sha_tok)?.permissions().mode() & 0o777, 0o600);

    Ok(())
}

#[tokio::test]
async fn fix3_strict_fs_mcp_parity_over_stdio() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    fs::write(ws.join("root.txt"), "line1\nline2")?;
    fs::create_dir_all(ws.join("sub"))?;
    fs::write(ws.join("sub").join("nested.txt"), "nested")?;

    let audit_path = dir.path().join("audit.jsonl");
    let tool_rule = ToolListRule::new(
        "tools",
        &[
            "read_text_file".to_owned(),
            "directory_tree".to_owned(),
            "search_files".to_owned(),
        ],
        &[],
        &[],
        true,
    )?;
    let path_rule = PathTraversalGuardRule::from_config(PathTraversalConfig::new(
        "paths",
        vec![ws.to_string_lossy().into_owned()],
    ))?;
    let engine = PolicyEngine::new(
        vec![Box::new(tool_rule), Box::new(path_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let sink = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let clock = Arc::new(SystemClock::new());
    let pipeline = Arc::new(GuardPipeline::new(engine, sink, clock, None));
    let verifier = Arc::new(
        RuntimePathVerifier::new(std::slice::from_ref(&ws))?
            .with_tool_patterns(&["*".to_owned()])?,
    );

    let child_script = dir.path().join("noop_fix3.sh");
    fs::write(
        &child_script,
        "#!/bin/sh\nwhile IFS= read -r _; do :; done\n",
    )?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let frames = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"directory_tree","arguments":{"path": ws.to_string_lossy(), "depth": 1}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_text_file","arguments":{"path": ws.join("root.txt").to_string_lossy(), "head": 0}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_files","arguments":{"path": ws.to_string_lossy(), "pattern": "*.txt"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_files","arguments":{"path": ws.to_string_lossy(), "pattern": "**/*.txt"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"search_files","arguments":{"path": ws.to_string_lossy(), "pattern": "*.TXT"}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"search_files","arguments":{"path": ws.to_string_lossy(), "pattern": "root"}}}),
    ];
    let mut input = String::new();
    for f in &frames {
        input.push_str(&serde_json::to_string(f)?);
        input.push('\n');
    }
    let (client_out_tx, mut client_out_rx) = tokio::io::duplex(64 * 1024);
    run_mcp_stdio_proxy(
        BufReader::new(Cursor::new(input.into_bytes())),
        client_out_tx,
        child_script.to_str().ok_or("invalid script path")?,
        &[],
        pipeline,
        verifier,
        McpProxyConfig {
            workspace_root: Some(ws),
            fs_boundary: FsBoundaryMode::Strict,
            ..Default::default()
        },
    )
    .await?;
    let mut out_str = String::new();
    client_out_rx.read_to_string(&mut out_str).await?;
    let resps = parse_ndjson_lines(&out_str)?;

    // 1. directory_tree depth=1: structuredContent present, no nested.txt.
    let tree_resp = find_resp_by_id(&resps, 1).ok_or("missing tree response")?;
    let tree_sc = tree_resp
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .and_then(|s| s.get("content"))
        .and_then(Value::as_str)
        .ok_or("missing tree structuredContent")?;
    assert!(!tree_sc.contains("nested.txt"));

    // 2. read_text_file head=0 -> empty string in both content and structuredContent.
    let head_resp = find_resp_by_id(&resps, 2).ok_or("missing head=0 response")?;
    assert_eq!(
        head_resp
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .and_then(|s| s.get("content"))
            .and_then(Value::as_str),
        Some("")
    );

    // 3. search_files *.txt (root only) vs **/*.txt (recursive).
    let s_root = find_resp_by_id(&resps, 3)
        .and_then(|r| r.get("result"))
        .and_then(|r| r.get("structuredContent"))
        .and_then(|s| s.get("content"))
        .and_then(Value::as_str)
        .ok_or("missing root search")?;
    assert!(s_root.contains("root.txt") && !s_root.contains("nested.txt"));

    let s_rec = find_resp_by_id(&resps, 4)
        .and_then(|r| r.get("result"))
        .and_then(|r| r.get("structuredContent"))
        .and_then(|s| s.get("content"))
        .and_then(Value::as_str)
        .ok_or("missing recursive search")?;
    assert!(s_rec.contains("root.txt") && s_rec.contains("nested.txt"));

    // 4. Case-sensitive exact glob parity: `*.TXT` and bare `root` return 0 matches.
    let s_upper = find_resp_by_id(&resps, 5)
        .and_then(|r| r.get("result"))
        .and_then(|r| r.get("structuredContent"))
        .and_then(|s| s.get("content"))
        .and_then(Value::as_str)
        .ok_or("missing *.TXT search")?;
    assert_eq!(s_upper, "");

    let s_bare = find_resp_by_id(&resps, 6)
        .and_then(|r| r.get("result"))
        .and_then(|r| r.get("structuredContent"))
        .and_then(|s| s.get("content"))
        .and_then(Value::as_str)
        .ok_or("missing bare search")?;
    assert_eq!(s_bare, "");

    Ok(())
}

#[test]
fn fix4_cli_doctor_tools_explain_workspace_root_and_approvals_request_id()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    let policy_path = dir.path().join("policies.toml");
    fs::write(
        &policy_path,
        format!(
            r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_text_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["*"]
allowed_roots = ["{}"]
"#,
            ws.display()
        ),
    )?;

    let bin = env!("CARGO_BIN_EXE_agent-guard");

    // 1. explain --workspace-root on relative `note.txt` -> allow.
    let exp_out = StdCommand::new(bin)
        .args(["explain", "--policy"])
        .arg(&policy_path)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--request")
        .arg(r#"{"name":"read_text_file","arguments":{"path":"note.txt"}}"#)
        .arg("--json")
        .output()?;
    assert!(exp_out.status.success());
    let exp_json: Value = serde_json::from_slice(&exp_out.stdout)?;
    assert_eq!(
        exp_json.get("decision").and_then(Value::as_str),
        Some("allow")
    );

    // 2. doctor --tools examples/fixtures/tools_list_filesystem.json --policy examples/fixtures/legacy_policy_mismatch.toml
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let tools_fixture = repo_root.join("examples/fixtures/tools_list_filesystem.json");
    let legacy_fixture = repo_root.join("examples/fixtures/legacy_policy_mismatch.toml");
    let doc_out = StdCommand::new(bin)
        .args(["doctor", "--policy"])
        .arg(&legacy_fixture)
        .arg("--tools")
        .arg(&tools_fixture)
        .arg("--json")
        .output()?;
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout)?;
    let findings = doc_json
        .get("findings")
        .and_then(Value::as_array)
        .ok_or("missing doctor findings")?;
    assert!(findings.iter().any(|f| {
        f.get("code").and_then(Value::as_str) == Some("legacy_tool_name")
            && f.get("message")
                .and_then(Value::as_str)
                .is_some_and(|m| m.contains("list_dir"))
    }));

    // 3. doctor --json groups overlapping policy+catalog unprotected_path_tool findings once per tool.
    let overlap_policy = dir.path().join("overlap_policy.toml");
    fs::write(
        &overlap_policy,
        r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = [
  "read_text_file",
  "read_multiple_files",
  "list_directory",
  "list_directory_with_sizes",
  "directory_tree",
  "search_files",
  "get_file_info",
  "read_media_file",
]
require_approval = ["write_file"]
"#,
    )?;
    let overlap_out = StdCommand::new(bin)
        .args(["doctor", "--policy"])
        .arg(&overlap_policy)
        .arg("--tools")
        .arg(&tools_fixture)
        .arg("--json")
        .output()?;
    let overlap_json: Value = serde_json::from_slice(&overlap_out.stdout)?;
    let overlap_findings = overlap_json
        .get("findings")
        .and_then(Value::as_array)
        .ok_or("missing overlap findings")?;
    let unprotected: Vec<&Value> = overlap_findings
        .iter()
        .filter(|f| f.get("code").and_then(Value::as_str) == Some("unprotected_path_tool"))
        .collect();
    assert_eq!(unprotected.len(), 9);
    for f in unprotected {
        assert_eq!(f.get("sources"), Some(&json!(["catalog", "policy"])));
    }

    Ok(())
}

#[tokio::test]
async fn fix5_ephemeral_vs_persistent_hmac_key_replay() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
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
tool_patterns = ["*"]
allowed_roots = ["{}"]
"#,
            ws.display()
        ),
    )?;
    let child_script = dir.path().join("noop_fix5.sh");
    fs::write(
        &child_script,
        "#!/bin/sh\nwhile IFS= read -r _; do :; done\n",
    )?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let bin = env!("CARGO_BIN_EXE_agent-guard");
    let pid = std::process::id();

    // Case A: Ephemeral HMAC key -> stderr warning + replay detects drift.
    let sock_eph = PathBuf::from(format!("/tmp/ag-{pid}-f5e.sock"));
    let tok_eph = PathBuf::from(format!("/tmp/ag-{pid}-f5e.tok"));
    let audit_eph = dir.path().join("audit_eph.jsonl");
    let target_eph = ws.join("eph.txt");
    let _cleanup_eph = SocketCleanup(vec![sock_eph.clone(), tok_eph.clone()]);

    let mut child_eph = TokioCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_eph)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_eph)
        .arg("--approval-token-file")
        .arg(&tok_eph)
        .arg("--")
        .arg(&child_script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    for _ in 0..50 {
        if sock_eph.exists() && tok_eph.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut stdin_eph = child_eph.stdin.take().ok_or("missing stdin_eph")?;
    let mut reader_eph = BufReader::new(child_eph.stdout.take().ok_or("missing stdout_eph")?);
    let mut stderr_eph = child_eph.stderr.take().ok_or("missing stderr_eph")?;

    let req_eph = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "write_file", "arguments": { "path": target_eph.to_string_lossy(), "content": "eph" } }
    });
    stdin_eph
        .write_all(serde_json::to_string(&req_eph)?.as_bytes())
        .await?;
    stdin_eph.write_all(b"\n").await?;
    stdin_eph.flush().await?;

    let mut id_eph = None;
    for _ in 0..40 {
        let out = StdCommand::new(bin)
            .args(["approvals", "list", "--socket"])
            .arg(&sock_eph)
            .arg("--token-file")
            .arg(&tok_eph)
            .arg("--json")
            .output()?;
        let list: Vec<Value> = serde_json::from_slice(&out.stdout)?;
        if let Some(id) = list
            .first()
            .and_then(|v| v.get("request_id"))
            .and_then(Value::as_str)
        {
            id_eph = Some(id.to_owned());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let req_id_eph = id_eph.ok_or("expected pending ephemeral approval")?;
    assert!(
        StdCommand::new(bin)
            .args(["approvals", "approve", "--socket"])
            .arg(&sock_eph)
            .arg("--token-file")
            .arg(&tok_eph)
            .arg("--request-id")
            .arg(&req_id_eph)
            .output()?
            .status
            .success()
    );
    let mut resp_line_eph = String::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        reader_eph.read_line(&mut resp_line_eph),
    )
    .await??;
    assert!(target_eph.exists());
    drop(stdin_eph);
    let _ = child_eph.wait().await?;

    let mut err_str_eph = String::new();
    stderr_eph.read_to_string(&mut err_str_eph).await?;
    assert!(err_str_eph.contains("ephemeral approval HMAC key"));

    let replay_eph = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_eph)
        .output()?;
    assert!(!replay_eph.status.success());

    // Case B: Persistent --hmac-key-file -> no ephemeral warning, replay --hmac-key-file passes with drifts=0.
    let key_path = dir.path().join("approval.key");
    fs::write(&key_path, b"0123456789abcdef0123456789abcdef")?;
    let sock_pers = PathBuf::from(format!("/tmp/ag-{pid}-f5p.sock"));
    let tok_pers = PathBuf::from(format!("/tmp/ag-{pid}-f5p.tok"));
    let audit_pers = dir.path().join("audit_pers.jsonl");
    let target_pers = ws.join("pers.txt");
    let _cleanup_pers = SocketCleanup(vec![sock_pers.clone(), tok_pers.clone()]);

    let mut child_pers = TokioCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_pers)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--hmac-key-file")
        .arg(&key_path)
        .arg("--approval-socket")
        .arg(&sock_pers)
        .arg("--approval-token-file")
        .arg(&tok_pers)
        .arg("--")
        .arg(&child_script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    for _ in 0..50 {
        if sock_pers.exists() && tok_pers.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut stdin_pers = child_pers.stdin.take().ok_or("missing stdin_pers")?;
    let mut reader_pers = BufReader::new(child_pers.stdout.take().ok_or("missing stdout_pers")?);
    let mut stderr_pers = child_pers.stderr.take().ok_or("missing stderr_pers")?;

    let req_pers = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "write_file", "arguments": { "path": target_pers.to_string_lossy(), "content": "pers" } }
    });
    stdin_pers
        .write_all(serde_json::to_string(&req_pers)?.as_bytes())
        .await?;
    stdin_pers.write_all(b"\n").await?;
    stdin_pers.flush().await?;

    let mut id_pers = None;
    for _ in 0..40 {
        let out = StdCommand::new(bin)
            .args(["approvals", "list", "--socket"])
            .arg(&sock_pers)
            .arg("--token-file")
            .arg(&tok_pers)
            .arg("--json")
            .output()?;
        let list: Vec<Value> = serde_json::from_slice(&out.stdout)?;
        if let Some(id) = list
            .first()
            .and_then(|v| v.get("request_id"))
            .and_then(Value::as_str)
        {
            id_pers = Some(id.to_owned());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let req_id_pers = id_pers.ok_or("expected pending persistent approval")?;
    assert!(
        StdCommand::new(bin)
            .args(["approvals", "approve", "--socket"])
            .arg(&sock_pers)
            .arg("--token-file")
            .arg(&tok_pers)
            .arg("--request-id")
            .arg(&req_id_pers)
            .output()?
            .status
            .success()
    );
    let mut resp_line_pers = String::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        reader_pers.read_line(&mut resp_line_pers),
    )
    .await??;
    assert!(target_pers.exists());
    drop(stdin_pers);
    let _ = child_pers.wait().await?;

    let mut err_str_pers = String::new();
    stderr_pers.read_to_string(&mut err_str_pers).await?;
    assert!(!err_str_pers.contains("ephemeral approval HMAC key"));

    let replay_pers = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_pers)
        .arg("--hmac-key-file")
        .arg(&key_path)
        .arg("--json")
        .output()?;
    assert!(
        replay_pers.status.success(),
        "persistent replay failed: {}",
        String::from_utf8_lossy(&replay_pers.stderr)
    );
    let replay_pers_json: Value = serde_json::from_slice(&replay_pers.stdout)?;
    assert_eq!(
        replay_pers_json
            .get("drifts")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    Ok(())
}

#[cfg(unix)]
fn send_signal(pid: u32, flag: &str) -> Result<(), Box<dyn std::error::Error>> {
    let status = StdCommand::new("/bin/kill")
        .arg(flag)
        .arg(pid.to_string())
        .status()?;
    assert!(status.success(), "/bin/kill {flag} {pid} failed");
    Ok(())
}

#[cfg(unix)]
async fn wait_for_socket_and_token(
    sock_path: &std::path::Path,
    tok_path: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    for _ in 0..60 {
        if sock_path.exists() && tok_path.exists() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err("timed out waiting for approval socket and token file".into())
}

#[cfg(unix)]
#[tokio::test]
async fn proxy_sigterm_cleans_up_socket_and_token_even_with_slow_child()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    let policy_path = dir.path().join("policies.toml");
    let audit_path = dir.path().join("audit.jsonl");
    fs::write(
        &policy_path,
        format!(
            r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_text_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["*"]
allowed_roots = ["{}"]
"#,
            ws.display()
        ),
    )?;

    let child_script = dir.path().join("slow_child.sh");
    fs::write(&child_script, "#!/bin/sh\nsleep 30\n")?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let pid = std::process::id();
    let sock_path = PathBuf::from(format!("/tmp/ag-{pid}-term.sock"));
    let tok_path = PathBuf::from(format!("/tmp/ag-{pid}-term.tok"));
    let _cleanup = SocketCleanup(vec![sock_path.clone(), tok_path.clone()]);
    let bin = env!("CARGO_BIN_EXE_agent-guard");

    let mut child1 = TokioCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_path)
        .arg("--approval-token-file")
        .arg(&tok_path)
        .arg("--")
        .arg(&child_script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    wait_for_socket_and_token(&sock_path, &tok_path).await?;
    // Keep stdin open across SIGTERM to match real MCP clients (e.g. VS Code).
    let _stdin1 = child1.stdin.take().ok_or("missing child1 stdin")?;
    let child1_pid = child1.id().ok_or("missing child1 pid")?;
    send_signal(child1_pid, "-TERM")?;

    let status1 = tokio::time::timeout(Duration::from_secs(3), child1.wait()).await??;
    drop(_stdin1);
    assert!(status1.success(), "child1 exited with {status1}");
    assert!(!sock_path.exists(), "socket file remained after SIGTERM");
    assert!(!tok_path.exists(), "token file remained after SIGTERM");

    let mut child2 = TokioCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_path)
        .arg("--approval-token-file")
        .arg(&tok_path)
        .arg("--")
        .arg(&child_script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    wait_for_socket_and_token(&sock_path, &tok_path).await?;
    let _stdin2 = child2.stdin.take().ok_or("missing child2 stdin")?;
    let child2_pid = child2.id().ok_or("missing child2 pid")?;
    send_signal(child2_pid, "-TERM")?;

    let status2 = tokio::time::timeout(Duration::from_secs(3), child2.wait()).await??;
    drop(_stdin2);
    assert!(status2.success(), "child2 exited with {status2}");
    assert!(
        !sock_path.exists(),
        "socket file remained after 2nd SIGTERM"
    );
    assert!(!tok_path.exists(), "token file remained after 2nd SIGTERM");

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn proxy_sigint_unblocks_pending_approval_fail_closed_and_cleans_artifacts()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    let policy_path = dir.path().join("policies.toml");
    let audit_path = dir.path().join("audit.jsonl");
    let key_path = dir.path().join("hmac.key");
    let write_target = ws.join("must_not_exist.txt");
    fs::write(&key_path, b"0123456789abcdef0123456789abcdef")?;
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
tool_patterns = ["*"]
allowed_roots = ["{}"]
"#,
            ws.display()
        ),
    )?;

    let child_script = dir.path().join("noop_sigint.sh");
    fs::write(
        &child_script,
        "#!/bin/sh\nwhile IFS= read -r _; do :; done\n",
    )?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let pid = std::process::id();
    let sock_path = PathBuf::from(format!("/tmp/ag-{pid}-int.sock"));
    let tok_path = PathBuf::from(format!("/tmp/ag-{pid}-int.tok"));
    let _cleanup = SocketCleanup(vec![sock_path.clone(), tok_path.clone()]);
    let bin = env!("CARGO_BIN_EXE_agent-guard");

    let mut child = TokioCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--hmac-key-file")
        .arg(&key_path)
        .arg("--approval-socket")
        .arg(&sock_path)
        .arg("--approval-token-file")
        .arg(&tok_path)
        .arg("--approval-timeout-secs")
        .arg("120")
        .arg("--")
        .arg(&child_script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    wait_for_socket_and_token(&sock_path, &tok_path).await?;
    let mut stdin = child.stdin.take().ok_or("missing child stdin")?;
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": write_target.to_string_lossy(),
                "content": "should not be written"
            }
        }
    });
    stdin
        .write_all(serde_json::to_string(&req)?.as_bytes())
        .await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await?;

    let mut saw_pending = false;
    for _ in 0..40 {
        let out = StdCommand::new(bin)
            .args(["approvals", "list", "--socket"])
            .arg(&sock_path)
            .arg("--token-file")
            .arg(&tok_path)
            .arg("--json")
            .output()?;
        if out.status.success() {
            let list: Vec<Value> = serde_json::from_slice(&out.stdout)?;
            if !list.is_empty() {
                saw_pending = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_pending, "expected pending approval before SIGINT");
    assert!(!write_target.exists());

    let child_pid = child.id().ok_or("missing child pid")?;
    send_signal(child_pid, "-INT")?;

    let status = tokio::time::timeout(Duration::from_secs(3), child.wait()).await??;
    drop(stdin);
    assert!(status.success(), "child exited with {status}");
    assert!(!sock_path.exists(), "socket file remained after SIGINT");
    assert!(!tok_path.exists(), "token file remained after SIGINT");
    assert!(!write_target.exists(), "write_file ran despite SIGINT");

    let summary_out = StdCommand::new(bin)
        .args(["audit", "summary", "--audit"])
        .arg(&audit_path)
        .output()?;
    assert!(
        summary_out.status.success(),
        "audit summary failed: {}",
        String::from_utf8_lossy(&summary_out.stderr)
    );
    let summary_text = String::from_utf8_lossy(&summary_out.stdout);
    assert!(
        summary_text.contains("legacy_without_outcome=0"),
        "unexpected audit summary: {summary_text}"
    );

    let replay_out = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--hmac-key-file")
        .arg(&key_path)
        .arg("--json")
        .output()?;
    assert!(
        replay_out.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replay_json: Value = serde_json::from_slice(&replay_out.stdout)?;
    assert_eq!(
        replay_json
            .get("drifts")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    Ok(())
}

#[cfg(all(unix, feature = "http"))]
#[tokio::test]
async fn proxy_http_sigterm_cleans_up_socket_and_token() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    let policy_path = dir.path().join("policies.toml");
    let audit_path = dir.path().join("audit.jsonl");
    fs::write(
        &policy_path,
        format!(
            r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_text_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["*"]
allowed_roots = ["{}"]
"#,
            ws.display()
        ),
    )?;

    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    drop(listener);

    let pid = std::process::id();
    let sock_path = PathBuf::from(format!("/tmp/ag-{pid}-hterm.sock"));
    let tok_path = PathBuf::from(format!("/tmp/ag-{pid}-hterm.tok"));
    let _cleanup = SocketCleanup(vec![sock_path.clone(), tok_path.clone()]);
    let bin = env!("CARGO_BIN_EXE_agent-guard");

    let mut child = TokioCommand::new(bin)
        .args(["proxy-http", "--listen"])
        .arg(addr.to_string())
        .args(["--upstream", "http://127.0.0.1:1", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--approval-socket")
        .arg(&sock_path)
        .arg("--approval-token-file")
        .arg(&tok_path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    wait_for_socket_and_token(&sock_path, &tok_path).await?;
    let child_pid = child.id().ok_or("missing http child pid")?;
    send_signal(child_pid, "-TERM")?;

    let status = tokio::time::timeout(Duration::from_secs(3), child.wait()).await??;
    assert!(status.success(), "http child exited with {status}");
    assert!(
        !sock_path.exists(),
        "socket file remained after HTTP SIGTERM"
    );
    assert!(!tok_path.exists(), "token file remained after HTTP SIGTERM");

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn proxy_rate_budget_persists_across_restarts_and_replays_cleanly_jsonl()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    let sample = ws.join("sample.txt");
    fs::write(&sample, "quota test")?;
    let policy_path = ws.join("policies.toml");
    let looser_policy_path = ws.join("policies_looser.toml");
    let audit_path = ws.join("audit.jsonl");
    let key_path = ws.join("hmac.key");
    let cp_path = ws.join("audit.checkpoint");
    fs::write(&key_path, b"0123456789abcdef0123456789abcdef")?;

    let write_policy = |limit: u64| {
        format!(
            r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_text_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["*"]
allowed_roots = ["{}"]

[[rules]]
type = "rate_budget"
id = "quota"
window_ns = 60000000000
max_calls_per_window = {limit}
default_cost_per_call = 1
scope = "per_actor"
"#,
            ws.display()
        )
    };
    fs::write(&policy_path, write_policy(1))?;
    fs::write(&looser_policy_path, write_policy(5))?;

    let child_script = ws.join("noop_quota.sh");
    fs::write(
        &child_script,
        "#!/bin/sh\nwhile IFS= read -r _; do :; done\n",
    )?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let bin = env!("CARGO_BIN_EXE_agent-guard");
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "read_text_file", "arguments": { "path": sample.to_string_lossy() } }
    });
    let payload = format!("{}\n", serde_json::to_string(&req)?);

    let run_once = || -> Result<Vec<Value>, Box<dyn std::error::Error>> {
        let mut child = StdCommand::new(bin)
            .args(["proxy", "--policy"])
            .arg(&policy_path)
            .arg("--audit")
            .arg(&audit_path)
            .arg("--hmac-key-file")
            .arg(&key_path)
            .arg("--checkpoint")
            .arg(&cp_path)
            .arg("--agent-id")
            .arg("alice")
            .arg("--workspace-root")
            .arg(&ws)
            .arg("--allowed-root")
            .arg(&ws)
            .arg("--")
            .arg(&child_script)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin.write_all(payload.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        assert!(
            out.status.success(),
            "proxy failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        parse_ndjson_lines(&String::from_utf8_lossy(&out.stdout))
    };

    let res1 = run_once()?;
    assert!(
        find_resp_by_id(&res1, 1)
            .and_then(|v| v.get("result"))
            .is_some(),
        "expected 1st read allowed: {res1:?}"
    );

    let res2 = run_once()?;
    let r2 = find_resp_by_id(&res2, 1).ok_or("missing 2nd response")?;
    assert_eq!(
        r2.get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32001),
        "expected 2nd read denied by persisted quota: {r2}"
    );
    assert!(
        r2.to_string().contains("rate limit exceeded"),
        "expected rate limit message: {r2}"
    );

    let replay_ok = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--hmac-key-file")
        .arg(&key_path)
        .arg("--checkpoint")
        .arg(&cp_path)
        .arg("--json")
        .output()?;
    assert!(
        replay_ok.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&replay_ok.stderr)
    );
    let rep_json: Value = serde_json::from_slice(&replay_ok.stdout)?;
    assert_eq!(
        rep_json.get("total_entries").and_then(Value::as_u64),
        Some(2)
    );
    assert_eq!(rep_json.get("matched").and_then(Value::as_u64), Some(2));
    assert_eq!(
        rep_json
            .get("drifts")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    let replay_drift = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&looser_policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--hmac-key-file")
        .arg(&key_path)
        .arg("--checkpoint")
        .arg(&cp_path)
        .arg("--json")
        .output()?;
    assert!(!replay_drift.status.success());
    let drift_json: Value = serde_json::from_slice(&replay_drift.stdout)?;
    assert_eq!(
        drift_json
            .get("drifts")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );

    Ok(())
}

#[cfg(all(unix, feature = "sqlite"))]
#[tokio::test]
async fn proxy_rate_budget_persists_across_restarts_and_replays_cleanly_sqlite()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    let sample = ws.join("sample.txt");
    fs::write(&sample, "quota sqlite test")?;
    let policy_path = ws.join("policies.toml");
    let looser_policy_path = ws.join("policies_looser.toml");
    let audit_path = ws.join("audit.db");
    let key_path = ws.join("hmac.key");
    let cp_path = ws.join("audit.checkpoint");
    fs::write(&key_path, b"0123456789abcdef0123456789abcdef")?;

    let write_policy = |limit: u64| {
        format!(
            r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_text_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["*"]
allowed_roots = ["{}"]

[[rules]]
type = "rate_budget"
id = "quota"
window_ns = 60000000000
max_calls_per_window = {limit}
default_cost_per_call = 1
scope = "per_actor"
"#,
            ws.display()
        )
    };
    fs::write(&policy_path, write_policy(1))?;
    fs::write(&looser_policy_path, write_policy(5))?;

    let child_script = ws.join("noop_quota_sq.sh");
    fs::write(
        &child_script,
        "#!/bin/sh\nwhile IFS= read -r _; do :; done\n",
    )?;
    let mut perms = fs::metadata(&child_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child_script, perms)?;

    let bin = env!("CARGO_BIN_EXE_agent-guard");
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "read_text_file", "arguments": { "path": sample.to_string_lossy() } }
    });
    let payload = format!("{}\n", serde_json::to_string(&req)?);

    let run_once = || -> Result<Vec<Value>, Box<dyn std::error::Error>> {
        let mut child = StdCommand::new(bin)
            .args(["proxy", "--sqlite", "--policy"])
            .arg(&policy_path)
            .arg("--audit")
            .arg(&audit_path)
            .arg("--hmac-key-file")
            .arg(&key_path)
            .arg("--checkpoint")
            .arg(&cp_path)
            .arg("--agent-id")
            .arg("alice")
            .arg("--workspace-root")
            .arg(&ws)
            .arg("--allowed-root")
            .arg(&ws)
            .arg("--")
            .arg(&child_script)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin.write_all(payload.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        assert!(
            out.status.success(),
            "sqlite proxy failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        parse_ndjson_lines(&String::from_utf8_lossy(&out.stdout))
    };

    let res1 = run_once()?;
    assert!(
        find_resp_by_id(&res1, 1)
            .and_then(|v| v.get("result"))
            .is_some()
    );

    let res2 = run_once()?;
    let r2 = find_resp_by_id(&res2, 1).ok_or("missing 2nd sqlite response")?;
    assert_eq!(
        r2.get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32001)
    );

    let replay_ok = StdCommand::new(bin)
        .args(["replay", "--sqlite", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--hmac-key-file")
        .arg(&key_path)
        .arg("--checkpoint")
        .arg(&cp_path)
        .arg("--json")
        .output()?;
    assert!(
        replay_ok.status.success(),
        "sqlite replay failed: {}",
        String::from_utf8_lossy(&replay_ok.stderr)
    );
    let rep_json: Value = serde_json::from_slice(&replay_ok.stdout)?;
    assert_eq!(
        rep_json.get("total_entries").and_then(Value::as_u64),
        Some(2)
    );
    assert_eq!(rep_json.get("matched").and_then(Value::as_u64), Some(2));
    assert_eq!(
        rep_json
            .get("drifts")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    let replay_drift = StdCommand::new(bin)
        .args(["replay", "--sqlite", "--policy"])
        .arg(&looser_policy_path)
        .arg("--audit")
        .arg(&audit_path)
        .arg("--hmac-key-file")
        .arg(&key_path)
        .arg("--checkpoint")
        .arg(&cp_path)
        .arg("--json")
        .output()?;
    assert!(!replay_drift.status.success());
    let drift_json: Value = serde_json::from_slice(&replay_drift.stdout)?;
    assert_eq!(
        drift_json
            .get("drifts")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_stdio_supports_2026_07_28_server_discover_and_fallback_while_denying_unknown()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = fs::canonicalize(dir.path())?;
    let sample = ws.join("hello.txt");
    fs::write(&sample, "hello discover")?;
    let policy_path = ws.join("policies.toml");
    fs::write(
        &policy_path,
        format!(
            r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_text_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["*"]
allowed_roots = ["{}"]
"#,
            ws.display()
        ),
    )?;

    let modern_child = ws.join("modern_mcp.sh");
    fs::write(
        &modern_child,
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"server/discover"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"mock-modern","version":"1.0.0"}}}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"read_text_file"},{"name":"delete_directory"}]}}'
      ;;
  esac
done
"#,
    )?;
    let mut perms = fs::metadata(&modern_child)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&modern_child, perms)?;

    let legacy_child = ws.join("legacy_mcp.sh");
    fs::write(
        &legacy_child,
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"server/discover"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}'
      ;;
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"mock-legacy","version":"1.0.0"}}}'
      ;;
  esac
done
"#,
    )?;
    let mut perms2 = fs::metadata(&legacy_child)?.permissions();
    perms2.set_mode(0o755);
    fs::set_permissions(&legacy_child, perms2)?;

    let bin = env!("CARGO_BIN_EXE_agent-guard");

    // Case A: Modern 2026-07-28 pinned negotiation + filtered tools/list + local read + unknown denied.
    let audit_modern = ws.join("audit_modern.jsonl");
    let modern_frames = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" } }
        }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read_text_file",
                "arguments": { "path": sample.to_string_lossy() },
                "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
            }
        }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "server/unknown", "params": {} }),
    ];
    let mut modern_in = String::new();
    for f in &modern_frames {
        modern_in.push_str(&serde_json::to_string(f)?);
        modern_in.push('\n');
    }
    let mut child_m = StdCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_modern)
        .arg("--filter-tools-list")
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--allowed-root")
        .arg(&ws)
        .arg("--")
        .arg(&modern_child)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child_m.stdin.take() {
        use std::io::Write;
        stdin.write_all(modern_in.as_bytes())?;
    }
    let out_m = child_m.wait_with_output()?;
    assert!(out_m.status.success());
    let resps_m = parse_ndjson_lines(&String::from_utf8_lossy(&out_m.stdout))?;
    let r_disc = find_resp_by_id(&resps_m, 1).ok_or("missing discover resp")?;
    assert!(r_disc.get("result").is_some(), "discover failed: {r_disc}");
    let r_list = find_resp_by_id(&resps_m, 2).ok_or("missing list resp")?;
    let tools = r_list
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .ok_or("missing tools")?;
    assert_eq!(tools.len(), 1);
    assert_eq!(
        tools
            .first()
            .and_then(|t| t.get("name"))
            .and_then(Value::as_str),
        Some("read_text_file")
    );
    let r_read = find_resp_by_id(&resps_m, 3).ok_or("missing read resp")?;
    assert!(r_read.to_string().contains("hello discover"));
    assert_eq!(
        r_read.pointer("/result/resultType").and_then(Value::as_str),
        Some("complete")
    );
    let r_unk = find_resp_by_id(&resps_m, 4).ok_or("missing unknown resp")?;
    assert_eq!(
        r_unk
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32001)
    );
    assert!(r_unk.to_string().contains("default_deny_no_matching_rule"));

    let replay_m = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_modern)
        .output()?;
    assert!(replay_m.status.success());

    // Case B: Auto fallback when legacy child answers -32601 to server/discover.
    let audit_legacy = ws.join("audit_legacy.jsonl");
    let legacy_frames = [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {} }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1.0.0" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "read_text_file", "arguments": { "path": sample.to_string_lossy() } }
        }),
    ];
    let mut legacy_in = String::new();
    for f in &legacy_frames {
        legacy_in.push_str(&serde_json::to_string(f)?);
        legacy_in.push('\n');
    }
    let mut child_l = StdCommand::new(bin)
        .args(["proxy", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_legacy)
        .arg("--workspace-root")
        .arg(&ws)
        .arg("--allowed-root")
        .arg(&ws)
        .arg("--")
        .arg(&legacy_child)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child_l.stdin.take() {
        use std::io::Write;
        stdin.write_all(legacy_in.as_bytes())?;
    }
    let out_l = child_l.wait_with_output()?;
    assert!(out_l.status.success());
    let resps_l = parse_ndjson_lines(&String::from_utf8_lossy(&out_l.stdout))?;
    let r_disc_l = find_resp_by_id(&resps_l, 1).ok_or("missing legacy discover resp")?;
    assert_eq!(
        r_disc_l
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32601),
        "expected server -32601 passthrough, got: {r_disc_l}"
    );
    let r_init_l = find_resp_by_id(&resps_l, 2).ok_or("missing legacy init resp")?;
    assert!(r_init_l.get("result").is_some());
    let r_read_l = find_resp_by_id(&resps_l, 3).ok_or("missing legacy read resp")?;
    assert!(r_read_l.to_string().contains("hello discover"));
    assert_eq!(
        r_read_l
            .pointer("/result/resultType")
            .and_then(Value::as_str),
        None
    );

    let replay_l = StdCommand::new(bin)
        .args(["replay", "--policy"])
        .arg(&policy_path)
        .arg("--audit")
        .arg(&audit_legacy)
        .output()?;
    assert!(replay_l.status.success());

    Ok(())
}
