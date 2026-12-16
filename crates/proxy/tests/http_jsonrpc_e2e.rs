#![cfg(feature = "http")]

use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;

use agent_guard_audit::{AuditSink, JsonlAuditSink, ReplayEngine};
use agent_guard_core::{EvaluationStrategy, PolicyEngine};
use agent_guard_policies::LocalTomlPolicySource;
use agent_guard_proxy::{
    GuardPipeline, HttpProxyConfig, RuntimePathVerifier, SystemClock, TerminalApprovalProvider,
    run_http_jsonrpc_proxy,
};
use axum::Router;
use axum::extract::State;
use axum::routing::post;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Clone)]
struct UpstreamState {
    received: Arc<Mutex<Vec<Value>>>,
}

async fn mock_upstream_handler(
    State(state): State<UpstreamState>,
    axum::Json(payload): axum::Json<Value>,
) -> axum::Json<Value> {
    let id = payload.get("id").cloned().unwrap_or(Value::Null);
    {
        let mut guard = state.received.lock().await;
        guard.push(payload.clone());
    }
    axum::Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "ok": true,
            "echo_method": payload.get("method").cloned().unwrap_or(Value::Null)
        }
    }))
}

#[tokio::test]
async fn http_jsonrpc_proxy_gates_tool_calls_and_replays_cleanly() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&ws)?;
    fs::create_dir_all(&outside)?;
    fs::write(ws.join("hello.txt"), "hello world")?;
    fs::write(outside.join("secret.txt"), "top secret")?;
    symlink(outside.join("secret.txt"), ws.join("escape_link.txt"))?;

    let policy_path = dir.path().join("policies.toml");
    let audit_path = dir.path().join("http_audit.jsonl");

    let policy_toml = format!(
        r#"
[[rules]]
type = "tool_list"
id = "http-tools"
allowlist = ["read_file", "run_command"]
denylist = ["rm_rf"]
require_approval = ["write_file"]
case_insensitive = true

[[rules]]
type = "arg_matcher"
id = "http-args"
tool_patterns = ["run_command"]
inspect_shell_fields = ["cmd"]
denied_commands = ["rm"]
block_shell_metacharacters = true

[[rules]]
type = "path_traversal"
id = "http-paths"
tool_patterns = ["read_file", "write_file"]
allowed_roots = ["{}"]
"#,
        ws.display()
    );
    fs::write(&policy_path, policy_toml)?;

    let source = LocalTomlPolicySource::from_file(&policy_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let sink: Arc<dyn AuditSink> = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let clock = Arc::new(SystemClock::new());
    let approval = Arc::new(TerminalApprovalProvider::non_interactive());
    let (path_tools, path_fields) = source.runtime_path_scope();
    let verifier = Arc::new(
        RuntimePathVerifier::new(std::slice::from_ref(&ws))?
            .with_tool_patterns(&path_tools)?
            .with_path_fields(path_fields),
    );
    let pipeline = Arc::new(GuardPipeline::new(engine, sink, clock, Some(approval)));

    // 1. Start mock upstream server.
    let received = Arc::new(Mutex::new(Vec::new()));
    let upstream_app = Router::new()
        .route("/rpc", post(mock_upstream_handler))
        .with_state(UpstreamState {
            received: Arc::clone(&received),
        });
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_app).await;
    });

    // 2. Start agent-guard HTTP proxy with bounded body limit (2048 bytes for test #9).
    let mut cfg = HttpProxyConfig::new(format!("http://{upstream_addr}/rpc"));
    cfg.workspace_root = Some(ws.clone());
    cfg.environment = "test".to_owned();
    cfg.agent_id = "http-agent".to_owned();
    cfg.max_body_bytes = 2048;

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let proxy_handle = tokio::spawn(async move {
        let _ = run_http_jsonrpc_proxy(proxy_listener, pipeline, verifier, cfg).await;
    });

    let client = reqwest::Client::new();
    let base_url = format!("http://{proxy_addr}");

    // 1. GET /health -> 200 OK
    let health = client.get(format!("{base_url}/health")).send().await?;
    assert_eq!(health.status(), reqwest::StatusCode::OK);

    // 2. Non-tools/call (`tools/list`) -> 200 OK, passes through
    let list_resp = client
        .post(&base_url)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }))
        .send()
        .await?;
    assert_eq!(list_resp.status(), reqwest::StatusCode::OK);
    let list_json: Value = list_resp.json().await?;
    assert_eq!(
        list_json.get("result").and_then(|r| r.get("ok")),
        Some(&json!(true))
    );

    // 3. Allowed `tools/call` (`read_file` inside workspace) -> 200 OK
    let allow_resp = client
        .post(&base_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": ws.join("hello.txt").to_string_lossy() }
            }
        }))
        .send()
        .await?;
    assert_eq!(allow_resp.status(), reqwest::StatusCode::OK);

    // 4. Denied `tools/call` (`rm_rf` + blocked shell arg) -> 403 Forbidden (-32001)
    let deny_resp = client
        .post(&base_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "rm_rf", "arguments": {} }
        }))
        .send()
        .await?;
    assert_eq!(deny_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let deny_json: Value = deny_resp.json().await?;
    assert_eq!(
        deny_json.get("error").and_then(|e| e.get("code")),
        Some(&json!(-32001))
    );

    let deny_cmd_resp = client
        .post(&base_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "run_command", "arguments": { "cmd": "rm -rf /" } }
        }))
        .send()
        .await?;
    assert_eq!(deny_cmd_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let deny_cmd_json: Value = deny_cmd_resp.json().await?;
    assert_eq!(
        deny_cmd_json.get("error").and_then(|e| e.get("code")),
        Some(&json!(-32001))
    );

    // 5. RequireApproval (`write_file` non-interactive) -> 403 Forbidden (-32002)
    let approval_resp = client
        .post(&base_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": { "path": ws.join("out.txt").to_string_lossy() }
            }
        }))
        .send()
        .await?;
    assert_eq!(approval_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let approval_json: Value = approval_resp.json().await?;
    assert_eq!(
        approval_json.get("error").and_then(|e| e.get("code")),
        Some(&json!(-32002))
    );

    // 6. Symlink escape outside allowed_roots -> 403 Forbidden (-32003)
    let symlink_resp = client
        .post(&base_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": ws.join("escape_link.txt").to_string_lossy() }
            }
        }))
        .send()
        .await?;
    assert_eq!(symlink_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let symlink_json: Value = symlink_resp.json().await?;
    assert_eq!(
        symlink_json.get("error").and_then(|e| e.get("code")),
        Some(&json!(-32003))
    );

    // 7. Batch array JSON-RPC -> 400 Bad Request (-32600)
    let batch_resp = client
        .post(&base_url)
        .json(&json!([
            { "jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {} }
        ]))
        .send()
        .await?;
    assert_eq!(batch_resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let batch_json: Value = batch_resp.json().await?;
    assert_eq!(
        batch_json.get("error").and_then(|e| e.get("code")),
        Some(&json!(-32600))
    );

    // 8. Duplicate JSON key smuggling (`tools/list` followed by `tools/call`) -> 403 (-32001)
    let dup_raw = r#"{"jsonrpc":"2.0","id":8,"method":"tools/list","method":"tools/call","params":{"name":"rm_rf","arguments":{}}}"#;
    let dup_resp = client
        .post(&base_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(dup_raw)
        .send()
        .await?;
    assert_eq!(dup_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let dup_json: Value = dup_resp.json().await?;
    assert_eq!(
        dup_json.get("error").and_then(|e| e.get("code")),
        Some(&json!(-32001))
    );

    // 9. Oversized request body (> 2048 bytes) -> 413 Payload Too Large
    let big_payload = "x".repeat(4096);
    let big_resp = client
        .post(&base_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(big_payload)
        .send()
        .await?;
    assert_eq!(big_resp.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

    // Upstream must have received ONLY `tools/list` (id=1) and allowed `read_file` (id=2).
    {
        let guard = received.lock().await;
        assert_eq!(guard.len(), 2, "unexpected upstream calls: {guard:?}");
    }

    // 10. Replay the HTTP audit log cleanly with zero drifts.
    let replay_engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let report = ReplayEngine::replay_jsonl_file(&replay_engine, &audit_path)?;
    assert!(report.is_clean(), "expected clean replay: {report:?}");
    assert_eq!(report.total_entries, 6);
    assert_eq!(report.matched, 6);

    proxy_handle.abort();
    upstream_handle.abort();
    Ok(())
}
