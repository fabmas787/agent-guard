use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agent_guard_core::{ActorContext, PolicyContext, RequestId, ToolRequest};
use anyhow::bail;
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
use crate::jsonrpc::{
    ClassifiedRpc, classify_jsonrpc_message, format_request_id, jsonrpc_error,
    outcome_to_jsonrpc_error,
};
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
    let rest = config
        .upstream_url
        .strip_prefix("http://")
        .or_else(|| config.upstream_url.strip_prefix("https://"))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "invalid upstream_url `{}`: scheme must be http:// or https://",
                config.upstream_url
            )
        })?;
    if rest.trim().is_empty() {
        bail!(
            "invalid upstream_url `{}`: missing host",
            config.upstream_url
        );
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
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

    let classified = match classify_jsonrpc_message(raw_str) {
        Ok(c) => c,
        Err(err_resp) => return json_response(StatusCode::BAD_REQUEST, &err_resp),
    };

    match classified {
        ClassifiedRpc::ControlPassthrough {
            rpc_id,
            canonical_frame,
        } => forward_raw_frame(&state, rpc_id, canonical_frame).await,
        ClassifiedRpc::GuardedTool {
            rpc_id,
            namespace,
            tool_name,
            arguments,
            frame,
        } => {
            let seq = state
                .req_seq
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            let req_id = RequestId::new(format_request_id("http", &rpc_id, seq));
            let actor = ActorContext::new(state.config.agent_id.clone());
            let mut req = ToolRequest::new(req_id, tool_name.clone(), arguments, actor);
            if let Some(ns) = namespace {
                req = req.with_namespace(ns);
            }

            let mut ctx = PolicyContext::new(state.config.environment.clone());
            if let Some(ws) = &state.config.workspace_root {
                ctx = ctx.with_workspace_root(ws.to_string_lossy().into_owned());
            }

            let executor = ToolCallGateExecutor::new(
                Arc::clone(&state.verifier),
                state.config.workspace_root.clone(),
                ctx.clone(),
                frame,
            );

            let pipeline = Arc::clone(&state.pipeline);
            let outcome =
                match tokio::task::spawn_blocking(move || pipeline.process(&req, &ctx, &executor))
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
                PipelineOutcome::Executed {
                    decision,
                    output: validated,
                    ..
                } => {
                    debug!(tool = %tool_name, ?decision.kind, "forwarding validated HTTP tool call");
                    forward_validated_tool_call(&state, rpc_id, validated).await
                }
                other => {
                    let err_resp =
                        outcome_to_jsonrpc_error(rpc_id.clone(), &other).unwrap_or_else(|| {
                            jsonrpc_error(
                                rpc_id,
                                -32603,
                                "Internal policy outcome error",
                                json!({ "decision": "deny" }),
                            )
                        });
                    json_response(StatusCode::FORBIDDEN, &err_resp)
                }
            }
        }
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
    let mut resp = match state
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
    let max_body_bytes = state.config.max_body_bytes;

    if resp
        .content_length()
        .is_some_and(|len| usize::try_from(len).ok().is_none_or(|n| n > max_body_bytes))
    {
        return oversized_upstream_response(rpc_id, max_body_bytes);
    }

    let mut body_bytes = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let Some(next_len) = body_bytes.len().checked_add(chunk.len()) else {
                    return oversized_upstream_response(rpc_id, max_body_bytes);
                };
                if next_len > max_body_bytes {
                    return oversized_upstream_response(rpc_id, max_body_bytes);
                }
                body_bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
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
        }
    }

    let mut out = (status, body_bytes).into_response();
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    out
}

fn oversized_upstream_response(rpc_id: Value, max_body_bytes: usize) -> Response {
    json_response(
        StatusCode::BAD_GATEWAY,
        &jsonrpc_error(
            rpc_id,
            -32603,
            "Upstream response exceeded maximum allowed size",
            json!({ "max_body_bytes": max_body_bytes }),
        ),
    )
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
