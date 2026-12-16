use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agent_guard_core::{ActorContext, PolicyContext, RequestId, ToolRequest};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tracing::{debug, warn};

use crate::executor::{ToolCallGateExecutor, ValidatedToolCall};
use crate::path_verify::RuntimePathVerifier;
use crate::pipeline::{GuardPipeline, PipelineOutcome};

pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_UPSTREAM_TIMEOUT_SECS: u64 = 30;

/// Configuration for the HTTP JSON-RPC 2.0 proxy.
#[derive(Debug, Clone)]
pub struct HttpProxyConfig {
    pub upstream_url: String,
    pub workspace_root: Option<PathBuf>,
    pub environment: String,
    pub agent_id: String,
    pub max_body_bytes: usize,
    pub upstream_timeout_secs: u64,
}

impl HttpProxyConfig {
    #[must_use]
    pub fn new(upstream_url: impl Into<String>) -> Self {
        Self {
            upstream_url: upstream_url.into(),
            workspace_root: None,
            environment: "local".to_owned(),
            agent_id: "http-client".to_owned(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            upstream_timeout_secs: DEFAULT_UPSTREAM_TIMEOUT_SECS,
        }
    }
}

#[derive(Clone)]
struct HttpProxyState {
    pipeline: Arc<GuardPipeline>,
    verifier: Arc<RuntimePathVerifier>,
    config: Arc<HttpProxyConfig>,
    client: reqwest::Client,
    req_seq: Arc<AtomicU64>,
}

/// Builds the `axum::Router` for the HTTP JSON-RPC 2.0 `agent-guard` proxy.
pub fn build_http_proxy_router(
    pipeline: Arc<GuardPipeline>,
    verifier: Arc<RuntimePathVerifier>,
    config: HttpProxyConfig,
) -> anyhow::Result<Router> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(config.upstream_timeout_secs))
        .build()?;
    let max_body_bytes = config.max_body_bytes;

    let state = HttpProxyState {
        pipeline,
        verifier,
        config: Arc::new(config),
        client,
        req_seq: Arc::new(AtomicU64::new(0)),
    };

    Ok(Router::new()
        .route("/health", get(handle_health))
        .route("/", post(handle_jsonrpc))
        .route("/rpc", post(handle_jsonrpc))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .with_state(state))
}

/// Runs the HTTP JSON-RPC 2.0 proxy on the given `TcpListener`.
pub async fn run_http_jsonrpc_proxy(
    listener: TcpListener,
    pipeline: Arc<GuardPipeline>,
    verifier: Arc<RuntimePathVerifier>,
    config: HttpProxyConfig,
) -> anyhow::Result<()> {
    let router = build_http_proxy_router(pipeline, verifier, config)?;
    axum::serve(listener, router).await?;
    Ok(())
}

async fn handle_health() -> Response {
    json_response(StatusCode::OK, &json!({ "status": "ok" }))
}

async fn handle_jsonrpc(State(state): State<HttpProxyState>, body: Bytes) -> Response {
    let raw_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(err) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_error(
                    Value::Null,
                    -32700,
                    "Parse error: invalid UTF-8",
                    json!({ "detail": err.to_string() }),
                ),
            );
        }
    };

    let msg: Value = match serde_json::from_str(raw_str) {
        Ok(v) => v,
        Err(err) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_error(
                    Value::Null,
                    -32700,
                    "Parse error",
                    json!({ "detail": err.to_string() }),
                ),
            );
        }
    };

    if !msg.is_object() {
        return json_response(
            StatusCode::BAD_REQUEST,
            &jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: JSON-RPC frame must be a single object (batch arrays are not allowed)",
                json!({ "decision": "deny", "reason_code": "malformed_request" }),
            ),
        );
    }

    // Re-serialize the parsed `Value` so duplicate JSON keys cannot smuggle a different
    // payload past policy evaluation to the upstream server.
    let canonical_frame = match serde_json::to_string(&msg) {
        Ok(s) => s,
        Err(err) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &jsonrpc_error(
                    Value::Null,
                    -32603,
                    "Internal error",
                    json!({ "detail": err.to_string() }),
                ),
            );
        }
    };

    let rpc_id = msg.get("id").cloned().unwrap_or(Value::Null);
    let method = msg.get("method").and_then(Value::as_str);

    if method == Some("tools/call") {
        let params = msg.get("params");
        let Some(tool_name) = params.and_then(|p| p.get("name")).and_then(Value::as_str) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_error(
                    rpc_id,
                    -32602,
                    "Invalid params: missing `params.name`",
                    json!({ "decision": "deny", "reason_code": "malformed_request" }),
                ),
            );
        };

        let arguments = params
            .and_then(|p| p.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));

        let seq = state
            .req_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let req_id = RequestId::new(format_request_id(&rpc_id, seq));
        let actor = ActorContext::new(state.config.agent_id.clone());
        let req = ToolRequest::new(req_id, tool_name, arguments, actor);

        let mut ctx = PolicyContext::new(state.config.environment.clone());
        if let Some(ws) = &state.config.workspace_root {
            ctx = ctx.with_workspace_root(ws.to_string_lossy().into_owned());
        }

        let (tx, rx) = std::sync::mpsc::sync_channel::<ValidatedToolCall>(1);
        let executor = ToolCallGateExecutor::new(
            Arc::clone(&state.verifier),
            state.config.workspace_root.clone(),
            canonical_frame,
            tx,
        );

        let pipeline = Arc::clone(&state.pipeline);
        let outcome = match tokio::task::spawn_blocking(move || {
            pipeline.process(&req, &ctx, &executor)
        })
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => {
                warn!("guard pipeline error: {err}");
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &jsonrpc_error(
                        rpc_id,
                        -32603,
                        "Internal policy evaluation error",
                        json!({ "detail": err.to_string() }),
                    ),
                );
            }
            Err(err) => {
                warn!("guard pipeline task panicked: {err}");
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &jsonrpc_error(
                        rpc_id,
                        -32603,
                        "Internal policy evaluation failure",
                        json!({ "detail": err.to_string() }),
                    ),
                );
            }
        };

        match outcome {
            PipelineOutcome::Executed { decision, .. } => {
                let Ok(validated) = rx.try_recv() else {
                    return json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &jsonrpc_error(
                            rpc_id,
                            -32603,
                            "Internal invariant failure: missing ValidatedToolCall",
                            json!({ "decision": "deny" }),
                        ),
                    );
                };
                debug!(tool = tool_name, ?decision.kind, "forwarding validated HTTP tool call");
                forward_validated_tool_call(&state, rpc_id, validated).await
            }
            PipelineOutcome::Denied { decision, trace } => json_response(
                StatusCode::FORBIDDEN,
                &jsonrpc_error(
                    rpc_id,
                    -32001,
                    "Tool call denied by agent-guard policy",
                    json!({
                        "decision": "deny",
                        "reason_code": decision.reason_code,
                        "reason": decision.reason,
                        "rule_id": decision.deciding_rule_id,
                        "canonical_digest": trace.canonical_digest,
                    }),
                ),
            ),
            PipelineOutcome::ApprovalRequired {
                decision,
                trace,
                reason,
            } => json_response(
                StatusCode::FORBIDDEN,
                &jsonrpc_error(
                    rpc_id,
                    -32002,
                    "Tool call requires explicit approval",
                    json!({
                        "decision": "require_approval",
                        "reason": reason,
                        "rule_id": decision.deciding_rule_id,
                        "canonical_digest": trace.canonical_digest,
                    }),
                ),
            ),
            PipelineOutcome::RuntimeBlocked {
                decision,
                trace,
                reason,
            } => json_response(
                StatusCode::FORBIDDEN,
                &jsonrpc_error(
                    rpc_id,
                    -32003,
                    "Tool call blocked by runtime verification",
                    json!({
                        "decision": "runtime_blocked",
                        "reason": reason,
                        "rule_id": decision.deciding_rule_id,
                        "canonical_digest": trace.canonical_digest,
                    }),
                ),
            ),
        }
    } else {
        forward_raw_frame(&state, rpc_id, canonical_frame).await
    }
}

async fn forward_validated_tool_call(
    state: &HttpProxyState,
    rpc_id: Value,
    validated: ValidatedToolCall,
) -> Response {
    forward_raw_frame(state, rpc_id, validated.raw_frame().to_owned()).await
}

async fn forward_raw_frame(state: &HttpProxyState, rpc_id: Value, frame: String) -> Response {
    let resp = match state
        .client
        .post(&state.config.upstream_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(frame)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return json_response(
                StatusCode::BAD_GATEWAY,
                &jsonrpc_error(
                    rpc_id,
                    -32603,
                    "Upstream JSON-RPC server error",
                    json!({ "detail": err.to_string() }),
                ),
            );
        }
    };

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let body_bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            return json_response(
                StatusCode::BAD_GATEWAY,
                &jsonrpc_error(
                    rpc_id,
                    -32603,
                    "Failed reading upstream response",
                    json!({ "detail": err.to_string() }),
                ),
            );
        }
    };

    if body_bytes.len() > state.config.max_body_bytes {
        return json_response(
            StatusCode::BAD_GATEWAY,
            &jsonrpc_error(
                rpc_id,
                -32603,
                "Upstream response exceeded maximum allowed size",
                json!({ "max_body_bytes": state.config.max_body_bytes }),
            ),
        );
    }

    let mut out = (status, body_bytes).into_response();
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    out
}

fn format_request_id(rpc_id: &Value, seq: u64) -> String {
    match rpc_id {
        Value::String(s) => format!("http-{s}-{seq}"),
        Value::Number(n) => format!("http-{n}-{seq}"),
        _ => format!("http-seq-{seq}"),
    }
}

fn jsonrpc_error(id: Value, code: i64, message: &str, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
            "data": data,
        }
    })
}

fn json_response(status: StatusCode, value: &Value) -> Response {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| {
        b"{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":\"serialization error\"}}"
            .to_vec()
    });
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}
