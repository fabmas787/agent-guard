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

    // 10. Replay the HTTP audit log cleanly with zero drifts (6 initial + 2 closure Deny traces).
    let replay_engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let report = ReplayEngine::replay_jsonl_file(&replay_engine, &audit_path)?;
    assert!(report.is_clean(), "expected clean replay: {report:?}");
    assert_eq!(report.total_entries, 8);
    assert_eq!(report.matched, 8);

    proxy_handle.abort();
    upstream_handle.abort();
    Ok(())
}

#[tokio::test]
async fn http_jsonrpc_proxy_blocks_non_safe_mcp_methods_with_403() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    fs::create_dir_all(&ws)?;

    let policy_path = dir.path().join("policies.toml");
    let audit_path = dir.path().join("http_mcp_audit.jsonl");
    fs::write(
        &policy_path,
        r#"
[[rules]]
type = "tool_list"
id = "http-tools"
allowlist = ["read_file"]
"#,
    )?;

    let source = LocalTomlPolicySource::from_file(&policy_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let sink: Arc<dyn AuditSink> = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(&ws))?);
    let pipeline = Arc::new(GuardPipeline::new(
        engine,
        sink,
        Arc::new(SystemClock::new()),
        None,
    ));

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

    let cfg = HttpProxyConfig::new(format!("http://{upstream_addr}/rpc"));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let proxy_handle = tokio::spawn(async move {
        let _ = run_http_jsonrpc_proxy(proxy_listener, pipeline, verifier, cfg).await;
    });

    let client = reqwest::Client::new();
    let base_url = format!("http://{proxy_addr}");

    // `resources/read` and `admin/deleteAll` are not in SAFE_CONTROL_METHODS -> 403 (-32001).
    for (id, method, params) in [
        (1, "resources/read", json!({ "uri": "file:///etc/passwd" })),
        (2, "admin/deleteAll", json!({})),
    ] {
        let resp = client
            .post(&base_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params
            }))
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
        let body: Value = resp.json().await?;
        assert_eq!(
            body.get("error").and_then(|e| e.get("code")),
            Some(&json!(-32001))
        );
    }

    // Object without `method` and without `result`/`error` -> 400 (-32600).
    let malformed = client
        .post(&base_url)
        .json(&json!({ "jsonrpc": "2.0", "id": 3 }))
        .send()
        .await?;
    assert_eq!(malformed.status(), reqwest::StatusCode::BAD_REQUEST);
    let malformed_body: Value = malformed.json().await?;
    assert_eq!(
        malformed_body.get("error").and_then(|e| e.get("code")),
        Some(&json!(-32600))
    );

    // Safe control method `resources/list` -> 200 OK.
    let safe_resp = client
        .post(&base_url)
        .json(&json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {} }))
        .send()
        .await?;
    assert_eq!(safe_resp.status(), reqwest::StatusCode::OK);

    {
        let guard = received.lock().await;
        assert_eq!(guard.len(), 1);
    }

    let replay_engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let report = ReplayEngine::replay_jsonl_file(&replay_engine, &audit_path)?;
    assert!(report.is_clean());
    assert_eq!(report.total_entries, 2);
    assert_eq!(report.matched, 2);

    proxy_handle.abort();
    upstream_handle.abort();
    Ok(())
}

#[tokio::test]
async fn http_jsonrpc_proxy_concurrent_rate_budget_has_no_clock_regression_or_replay_drift()
-> anyhow::Result<()> {
    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    fs::create_dir_all(&ws)?;
    let file_path = ws.join("item.txt");
    fs::write(&file_path, "data")?;

    let policy_path = dir.path().join("policies.toml");
    let audit_path = dir.path().join("concurrent_budget_audit.jsonl");
    fs::write(
        &policy_path,
        format!(
            r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["read_file"]
allowed_roots = ["{}"]

[[rules]]
type = "rate_budget"
id = "budget"
window_ns = 60000000000
max_calls_per_window = 12
scope = "per_actor"
"#,
            ws.display()
        ),
    )?;

    let source = LocalTomlPolicySource::from_file(&policy_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let sink: Arc<dyn AuditSink> = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(&ws))?);
    let pipeline = Arc::new(GuardPipeline::new(
        engine,
        sink,
        Arc::new(SystemClock::new()),
        None,
    ));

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

    let mut cfg = HttpProxyConfig::new(format!("http://{upstream_addr}/rpc"));
    cfg.workspace_root = Some(ws);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let proxy_handle = tokio::spawn(async move {
        let _ = run_http_jsonrpc_proxy(proxy_listener, pipeline, verifier, cfg).await;
    });

    let client = reqwest::Client::new();
    let base_url = format!("http://{proxy_addr}");
    let target_file = file_path.to_string_lossy().into_owned();

    let mut handles = Vec::with_capacity(16);
    for i in 0..16u64 {
        let c = client.clone();
        let url = base_url.clone();
        let path = target_file.clone();
        handles.push(tokio::spawn(async move {
            let resp = c
                .post(&url)
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": { "path": path }
                    }
                }))
                .send()
                .await?;
            let status = resp.status();
            let text = resp.text().await?;
            Ok::<_, reqwest::Error>((status, text))
        }));
    }

    let mut ok_count = 0usize;
    let mut forbidden_count = 0usize;
    for handle in handles {
        let (status, text) = handle.await??;
        assert!(
            !text.contains("clock regression"),
            "unexpected clock regression denial: {text}"
        );
        if status == reqwest::StatusCode::OK {
            ok_count = ok_count.saturating_add(1);
        } else if status == reqwest::StatusCode::FORBIDDEN {
            forbidden_count = forbidden_count.saturating_add(1);
        } else {
            anyhow::bail!("unexpected status {status}: {text}");
        }
    }

    assert_eq!(ok_count, 12);
    assert_eq!(forbidden_count, 4);

    let replay_engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let report = ReplayEngine::replay_jsonl_file(&replay_engine, &audit_path)?;
    assert!(report.is_clean(), "expected clean replay: {report:?}");
    assert_eq!(report.total_entries, 16);
    assert_eq!(report.matched, 16);

    proxy_handle.abort();
    upstream_handle.abort();
    Ok(())
}

#[tokio::test]
async fn http_jsonrpc_proxy_does_not_follow_307_and_rejects_oversized_upstream_responses()
-> anyhow::Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    fs::create_dir_all(&ws)?;

    let policy_path = dir.path().join("policies.toml");
    let audit_path = dir.path().join("http_upstream_guard.jsonl");
    fs::write(
        &policy_path,
        r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_file"]
"#,
    )?;

    let source = LocalTomlPolicySource::from_file(&policy_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let sink: Arc<dyn AuditSink> = Arc::new(JsonlAuditSink::open(&audit_path, false)?);
    let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(&ws))?);
    let pipeline = Arc::new(GuardPipeline::new(
        engine,
        sink,
        Arc::new(SystemClock::new()),
        None,
    ));

    // Invalid upstream_url scheme is rejected upfront by build_http_proxy_router.
    assert!(
        agent_guard_proxy::build_http_proxy_router(
            Arc::clone(&pipeline),
            Arc::clone(&verifier),
            HttpProxyConfig::new("ftp://127.0.0.1:9999/rpc"),
        )
        .is_err()
    );

    // 1. Upstream returning 307 Temporary Redirect must NOT be followed.
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_target = Arc::clone(&redirect_hits);
    let redirect_app = Router::new()
        .route(
            "/rpc",
            post(|| async {
                let mut resp = StatusCode::TEMPORARY_REDIRECT.into_response();
                resp.headers_mut().insert(
                    header::LOCATION,
                    HeaderValue::from_static("/secret-redirect"),
                );
                resp
            }),
        )
        .route(
            "/secret-redirect",
            get(move || {
                let hits = Arc::clone(&hits_for_target);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            })
            .post({
                let hits = Arc::clone(&redirect_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        StatusCode::OK
                    }
                }
            }),
        );

    let redir_listener = TcpListener::bind("127.0.0.1:0").await?;
    let redir_addr = redir_listener.local_addr()?;
    let redir_handle = tokio::spawn(async move {
        let _ = axum::serve(redir_listener, redirect_app).await;
    });

    let proxy1_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy1_addr = proxy1_listener.local_addr()?;
    let p1 = Arc::clone(&pipeline);
    let v1 = Arc::clone(&verifier);
    let proxy1_handle = tokio::spawn(async move {
        let _ = run_http_jsonrpc_proxy(
            proxy1_listener,
            p1,
            v1,
            HttpProxyConfig::new(format!("http://{redir_addr}/rpc")),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let redir_resp = client
        .post(format!("http://{proxy1_addr}"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }))
        .send()
        .await?;
    assert_eq!(redir_resp.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(redirect_hits.load(Ordering::SeqCst), 0);

    // 2. Upstream response with Content-Length > max_body_bytes returns 502 Bad Gateway.
    let big_app = Router::new().route(
        "/rpc",
        post(|| async {
            axum::Json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "blob": "x".repeat(2048) }
            }))
        }),
    );
    let big_listener = TcpListener::bind("127.0.0.1:0").await?;
    let big_addr = big_listener.local_addr()?;
    let big_handle = tokio::spawn(async move {
        let _ = axum::serve(big_listener, big_app).await;
    });

    let mut cfg2 = HttpProxyConfig::new(format!("http://{big_addr}/rpc"));
    cfg2.max_body_bytes = 512;
    let proxy2_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy2_addr = proxy2_listener.local_addr()?;
    let p2 = Arc::clone(&pipeline);
    let v2 = Arc::clone(&verifier);
    let proxy2_handle = tokio::spawn(async move {
        let _ = run_http_jsonrpc_proxy(proxy2_listener, p2, v2, cfg2).await;
    });

    let big_resp = client
        .post(format!("http://{proxy2_addr}"))
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }))
        .send()
        .await?;
    assert_eq!(big_resp.status(), reqwest::StatusCode::BAD_GATEWAY);
    let big_json: Value = big_resp.json().await?;
    assert_eq!(
        big_json.get("error").and_then(|e| e.get("code")),
        Some(&json!(-32603))
    );

    // 3. Chunked upstream response without Content-Length exceeding max_body_bytes also returns 502.
    let chunk_listener = TcpListener::bind("127.0.0.1:0").await?;
    let chunk_addr = chunk_listener.local_addr()?;
    let chunk_handle = tokio::spawn(async move {
        if let Ok((mut sock, _)) = chunk_listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n12c\r\n",
                )
                .await;
            let _ = sock.write_all(&vec![b'a'; 300]).await;
            let _ = sock.write_all(b"\r\n12c\r\n").await;
            let _ = sock.write_all(&vec![b'b'; 300]).await;
            let _ = sock.write_all(b"\r\n0\r\n\r\n").await;
        }
    });

    let mut cfg3 = HttpProxyConfig::new(format!("http://{chunk_addr}/rpc"));
    cfg3.max_body_bytes = 512;
    let proxy3_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy3_addr = proxy3_listener.local_addr()?;
    let proxy3_handle = tokio::spawn(async move {
        let _ = run_http_jsonrpc_proxy(proxy3_listener, pipeline, verifier, cfg3).await;
    });

    let chunk_resp = client
        .post(format!("http://{proxy3_addr}"))
        .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {} }))
        .send()
        .await?;
    assert_eq!(chunk_resp.status(), reqwest::StatusCode::BAD_GATEWAY);

    proxy1_handle.abort();
    proxy2_handle.abort();
    proxy3_handle.abort();
    redir_handle.abort();
    big_handle.abort();
    chunk_handle.abort();
    Ok(())
}
