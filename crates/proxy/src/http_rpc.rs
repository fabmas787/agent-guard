use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agent_guard_audit::redact_secret_text;
use agent_guard_core::{
    ActorContext, ExecutionOutcomeKind, ExecutionOutcomeRecord, ExecutionRoute, PolicyContext,
    RequestId, ToolRequest, constant_time_eq,
};
use anyhow::bail;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tracing::{debug, warn};

use crate::approval_channel::ApprovalPreconditionStore;
use crate::executor::{ToolCallGateExecutor, ValidatedToolCall};
use crate::fs_executor::{
    FsBoundaryMode, FsLimits, PreconditionCheckFn, execute_strict_fs_pipeline,
    should_handle_strict_fs,
};
use crate::jsonrpc::{
    ClassifiedRpc, ServerFrame, classify_jsonrpc_message, classify_server_frame, format_request_id,
    jsonrpc_error, outcome_to_jsonrpc_error, rpc_id_key,
};
use crate::path_verify::RuntimePathVerifier;
use crate::pipeline::{GuardPipeline, PipelineOutcome};

pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_UPSTREAM_TIMEOUT_SECS: u64 = 30;

/// Configuration for the HTTP JSON-RPC 2.0 proxy.
#[derive(Clone)]
pub struct HttpProxyConfig {
    pub upstream_url: String,
    pub workspace_root: Option<PathBuf>,
    pub environment: String,
    pub agent_id: String,
    pub max_body_bytes: usize,
    pub upstream_timeout_secs: u64,
    pub fs_boundary: FsBoundaryMode,
    pub allow_non_loopback: bool,
    pub auth_bearer_token: Option<String>,
    pub session_id: Option<String>,
    pub fs_limits: FsLimits,
    pub precondition_store: Option<Arc<ApprovalPreconditionStore>>,
}

impl fmt::Debug for HttpProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpProxyConfig")
            .field("upstream_url", &self.upstream_url)
            .field("workspace_root", &self.workspace_root)
            .field("environment", &self.environment)
            .field("agent_id", &self.agent_id)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("upstream_timeout_secs", &self.upstream_timeout_secs)
            .field("fs_boundary", &self.fs_boundary)
            .field("allow_non_loopback", &self.allow_non_loopback)
            .field(
                "auth_bearer_token",
                &self.auth_bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("session_id", &self.session_id)
            .field("fs_limits", &self.fs_limits)
            .field(
                "precondition_store",
                &self.precondition_store.as_ref().map(|_| "Some(...)"),
            )
            .finish()
    }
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
            fs_boundary: FsBoundaryMode::Strict,
            allow_non_loopback: false,
            auth_bearer_token: None,
            session_id: None,
            fs_limits: FsLimits::default(),
            precondition_store: None,
        }
    }
}

/// Validates that non-loopback HTTP bindings have explicit operator opt-in and a non-empty bearer token.
pub fn validate_http_listener_security(
    addr: SocketAddr,
    config: &HttpProxyConfig,
) -> anyhow::Result<()> {
    if !addr.ip().is_loopback() {
        if !config.allow_non_loopback {
            bail!(
                "refusing to bind HTTP proxy on non-loopback address `{addr}` without explicit --allow-non-loopback"
            );
        }
        let has_token = config
            .auth_bearer_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty());
        if !has_token {
            bail!(
                "refusing to bind HTTP proxy on non-loopback address `{addr}` without bearer authentication token"
            );
        }
    }
    Ok(())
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

    let rpc_routes = Router::new()
        .route("/", post(handle_jsonrpc))
        .route("/rpc", post(handle_jsonrpc))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer_auth,
        ));

    Ok(Router::new()
        .route("/health", get(handle_health))
        .merge(rpc_routes)
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .with_state(state))
}

async fn require_bearer_auth(
    State(state): State<HttpProxyState>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(expected_token) = &state.config.auth_bearer_token {
        let authorized = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .is_some_and(|provided| {
                constant_time_eq(provided.as_bytes(), expected_token.as_bytes())
            });
        if !authorized {
            let mut resp = json_response(
                StatusCode::UNAUTHORIZED,
                &jsonrpc_error(
                    Value::Null,
                    -32000,
                    "Unauthorized: missing or invalid bearer token",
                    json!({ "auth": "required" }),
                ),
            );
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return resp;
        }
    }
    next.run(req).await
}

/// Runs the HTTP JSON-RPC 2.0 proxy on the given `TcpListener`.
pub async fn run_http_jsonrpc_proxy(
    listener: TcpListener,
    pipeline: Arc<GuardPipeline>,
    verifier: Arc<RuntimePathVerifier>,
    config: HttpProxyConfig,
) -> anyhow::Result<()> {
    run_http_jsonrpc_proxy_with_shutdown(
        listener,
        pipeline,
        verifier,
        config,
        std::future::pending(),
    )
    .await
}

/// Runs the HTTP JSON-RPC 2.0 proxy until `shutdown` completes.
pub async fn run_http_jsonrpc_proxy_with_shutdown<F>(
    listener: TcpListener,
    pipeline: Arc<GuardPipeline>,
    verifier: Arc<RuntimePathVerifier>,
    config: HttpProxyConfig,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let local_addr = listener.local_addr()?;
    validate_http_listener_security(local_addr, &config)?;
    let router = build_http_proxy_router(pipeline, verifier, config)?;
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await?;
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
        } => forward_raw_frame(&state, rpc_id, canonical_frame).await.0,
        ClassifiedRpc::GuardedTool {
            rpc_id,
            namespace,
            tool_name,
            arguments,
            frame,
        } => {
            let modern_result = frame
                .get("params")
                .and_then(|params| params.get("_meta"))
                .and_then(|meta| meta.get("io.modelcontextprotocol/protocolVersion"))
                .and_then(Value::as_str)
                == Some("2026-07-28");
            let seq = state
                .req_seq
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            let req_id = RequestId::new(format_request_id("http", &rpc_id, seq));
            let id_key = rpc_id_key(&rpc_id);
            let session_id = state
                .config
                .session_id
                .clone()
                .unwrap_or_else(|| format!("http-session-{}", std::process::id()));
            let actor = ActorContext::new(state.config.agent_id.clone())
                .with_session_id(session_id.clone());
            let mut req = ToolRequest::new(req_id.clone(), tool_name.clone(), arguments, actor);
            if let Some(ns) = namespace {
                req = req.with_namespace(ns);
            }

            let mut ctx = PolicyContext::new(state.config.environment.clone());
            if let Some(ws) = &state.config.workspace_root {
                ctx = ctx.with_workspace_root(ws.to_string_lossy().into_owned());
            }

            if should_handle_strict_fs(state.config.fs_boundary, &state.verifier, &req) {
                let pipeline = Arc::clone(&state.pipeline);
                let verifier = Arc::clone(&state.verifier);
                let ws_root = state.config.workspace_root.clone();
                let fs_limits = state.config.fs_limits;
                let precondition_check: Option<PreconditionCheckFn> =
                    state.config.precondition_store.clone().map(|store| {
                        let check: PreconditionCheckFn =
                            Arc::new(move |r: &ToolRequest| store.verify_and_consume(r));
                        check
                    });

                let outcome = match tokio::task::spawn_blocking(move || {
                    execute_strict_fs_pipeline(
                        &pipeline,
                        &verifier,
                        &req,
                        &ctx,
                        ws_root,
                        fs_limits,
                        precondition_check,
                    )
                })
                .await
                {
                    Ok(Ok(outcome)) => outcome,
                    Ok(Err(err)) => {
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

                return match outcome {
                    PipelineOutcome::Executed {
                        trace, mut output, ..
                    } => {
                        if modern_result && let Some(result) = output.as_object_mut() {
                            result.insert("resultType".to_owned(), json!("complete"));
                        }
                        let is_mcp_err = output
                            .get("isError")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let outcome_kind = if is_mcp_err {
                            ExecutionOutcomeKind::McpToolError
                        } else {
                            ExecutionOutcomeKind::Succeeded
                        };
                        let mut record = ExecutionOutcomeRecord::new(
                            state.pipeline.now_ns(),
                            Some(session_id),
                            req_id,
                            Some(id_key),
                            tool_name,
                            namespace.map(str::to_owned),
                            trace.canonical_digest,
                            ExecutionRoute::LocalGuarded,
                            outcome_kind,
                        );
                        if is_mcp_err {
                            record = record.with_error(
                                None,
                                Some("MCP tool returned isError=true".to_owned()),
                            );
                        }
                        if let Err(err) = state.pipeline.record_outcome(&record) {
                            warn!("failed to record HTTP strict FS outcome: {err}");
                        }
                        json_response(
                            StatusCode::OK,
                            &json!({ "jsonrpc": "2.0", "id": rpc_id, "result": output }),
                        )
                    }
                    other => {
                        record_http_blocked_outcome(
                            &state.pipeline,
                            &session_id,
                            &req_id,
                            &id_key,
                            &tool_name,
                            namespace,
                            &other,
                        );
                        let err_resp = outcome_to_jsonrpc_error(rpc_id.clone(), &other)
                            .unwrap_or_else(|| {
                                jsonrpc_error(
                                    rpc_id,
                                    -32603,
                                    "Internal policy outcome error",
                                    json!({ "decision": "deny" }),
                                )
                            });
                        json_response(StatusCode::FORBIDDEN, &err_resp)
                    }
                };
            }

            let executor = ToolCallGateExecutor::new(
                Arc::clone(&state.verifier),
                state.config.workspace_root.clone(),
                ctx.clone(),
                rpc_id.clone(),
                req.id.clone(),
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
                    trace,
                    output: validated,
                } => {
                    debug!(tool = %tool_name, ?decision.kind, "forwarding validated HTTP tool call");
                    let (resp, upstream_outcome) =
                        forward_validated_tool_call(&state, rpc_id, validated).await;
                    let record = ExecutionOutcomeRecord::new(
                        state.pipeline.now_ns(),
                        Some(session_id),
                        req_id,
                        Some(id_key),
                        tool_name,
                        namespace.map(str::to_owned),
                        trace.canonical_digest,
                        ExecutionRoute::ForwardedUpstream,
                        upstream_outcome.kind,
                    )
                    .with_error(upstream_outcome.error_code, upstream_outcome.error_message);
                    if let Err(err) = state.pipeline.record_outcome(&record) {
                        warn!("failed to record HTTP upstream outcome: {err}");
                    }
                    resp
                }
                other => {
                    record_http_blocked_outcome(
                        &state.pipeline,
                        &session_id,
                        &req_id,
                        &id_key,
                        &tool_name,
                        namespace,
                        &other,
                    );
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

struct UpstreamOutcomeMeta {
    kind: ExecutionOutcomeKind,
    error_code: Option<i64>,
    error_message: Option<String>,
}

fn record_http_blocked_outcome<T>(
    pipeline: &GuardPipeline,
    session_id: &str,
    req_id: &RequestId,
    id_key: &str,
    tool_name: &str,
    namespace: Option<&str>,
    outcome: &PipelineOutcome<T>,
) {
    let trace_digest = outcome.trace().canonical_digest.clone();
    let (kind, code, msg) = match outcome {
        PipelineOutcome::Executed { .. } => return,
        PipelineOutcome::Denied { decision, .. } => (
            ExecutionOutcomeKind::Blocked,
            Some(-32001),
            Some(redact_short(&decision.reason)),
        ),
        PipelineOutcome::ApprovalRequired { reason, .. } => {
            let kind = if reason.contains("timed out") {
                ExecutionOutcomeKind::Timeout
            } else if reason.contains("cancelled") {
                ExecutionOutcomeKind::Cancelled
            } else {
                ExecutionOutcomeKind::Blocked
            };
            (kind, Some(-32002), Some(redact_short(reason)))
        }
        PipelineOutcome::RuntimeBlocked { reason, .. } => (
            ExecutionOutcomeKind::Blocked,
            Some(-32003),
            Some(redact_short(reason)),
        ),
    };
    let record = ExecutionOutcomeRecord::new(
        pipeline.now_ns(),
        Some(session_id.to_owned()),
        req_id.clone(),
        Some(id_key.to_owned()),
        tool_name,
        namespace.map(str::to_owned),
        trace_digest,
        ExecutionRoute::NotExecuted,
        kind,
    )
    .with_error(code, msg);
    if let Err(err) = pipeline.record_outcome(&record) {
        warn!("failed to record HTTP blocked outcome: {err}");
    }
}

fn redact_short(msg: &str) -> String {
    let scrubbed = redact_secret_text(msg);
    let mut out = String::new();
    for ch in scrubbed.chars().take(256) {
        out.push(ch);
    }
    out
}

async fn forward_validated_tool_call(
    state: &HttpProxyState,
    rpc_id: Value,
    validated: ValidatedToolCall,
) -> (Response, UpstreamOutcomeMeta) {
    forward_raw_frame(state, rpc_id, validated.raw_frame().to_owned()).await
}

async fn forward_raw_frame(
    state: &HttpProxyState,
    rpc_id: Value,
    frame: String,
) -> (Response, UpstreamOutcomeMeta) {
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
            let kind = if err.is_timeout() {
                ExecutionOutcomeKind::Timeout
            } else {
                ExecutionOutcomeKind::Unknown
            };
            let msg = redact_short(&err.to_string());
            return (
                json_response(
                    StatusCode::BAD_GATEWAY,
                    &jsonrpc_error(
                        rpc_id,
                        -32603,
                        "Upstream JSON-RPC server error",
                        json!({ "detail": err.to_string() }),
                    ),
                ),
                UpstreamOutcomeMeta {
                    kind,
                    error_code: Some(-32603),
                    error_message: Some(msg),
                },
            );
        }
    };

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let max_body_bytes = state.config.max_body_bytes;

    if resp
        .content_length()
        .is_some_and(|len| usize::try_from(len).ok().is_none_or(|n| n > max_body_bytes))
    {
        return (
            oversized_upstream_response(rpc_id, max_body_bytes),
            UpstreamOutcomeMeta {
                kind: ExecutionOutcomeKind::Unknown,
                error_code: Some(-32603),
                error_message: Some("upstream response exceeded max_body_bytes".to_owned()),
            },
        );
    }

    let mut body_bytes = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let Some(next_len) = body_bytes.len().checked_add(chunk.len()) else {
                    return (
                        oversized_upstream_response(rpc_id, max_body_bytes),
                        UpstreamOutcomeMeta {
                            kind: ExecutionOutcomeKind::Unknown,
                            error_code: Some(-32603),
                            error_message: Some(
                                "upstream response exceeded max_body_bytes".to_owned(),
                            ),
                        },
                    );
                };
                if next_len > max_body_bytes {
                    return (
                        oversized_upstream_response(rpc_id, max_body_bytes),
                        UpstreamOutcomeMeta {
                            kind: ExecutionOutcomeKind::Unknown,
                            error_code: Some(-32603),
                            error_message: Some(
                                "upstream response exceeded max_body_bytes".to_owned(),
                            ),
                        },
                    );
                }
                body_bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(err) => {
                let kind = if err.is_timeout() {
                    ExecutionOutcomeKind::Timeout
                } else {
                    ExecutionOutcomeKind::Unknown
                };
                let msg = redact_short(&err.to_string());
                return (
                    json_response(
                        StatusCode::BAD_GATEWAY,
                        &jsonrpc_error(
                            rpc_id,
                            -32603,
                            "Failed reading upstream response",
                            json!({ "detail": err.to_string() }),
                        ),
                    ),
                    UpstreamOutcomeMeta {
                        kind,
                        error_code: Some(-32603),
                        error_message: Some(msg),
                    },
                );
            }
        }
    }

    let meta = classify_http_upstream_outcome(status, &body_bytes);
    let mut out = (status, body_bytes).into_response();
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (out, meta)
}

fn classify_http_upstream_outcome(status: StatusCode, body_bytes: &[u8]) -> UpstreamOutcomeMeta {
    if let Ok(raw_str) = std::str::from_utf8(body_bytes)
        && let ServerFrame::Response {
            is_mcp_error,
            rpc_error_code,
            rpc_error_message,
            ..
        } = classify_server_frame(raw_str)
    {
        if let Some(code) = rpc_error_code {
            return UpstreamOutcomeMeta {
                kind: ExecutionOutcomeKind::JsonRpcError,
                error_code: Some(code),
                error_message: rpc_error_message.as_deref().map(redact_short),
            };
        }
        if is_mcp_error {
            return UpstreamOutcomeMeta {
                kind: ExecutionOutcomeKind::McpToolError,
                error_code: None,
                error_message: Some("MCP tool returned isError=true".to_owned()),
            };
        }
        if status.is_success() {
            return UpstreamOutcomeMeta {
                kind: ExecutionOutcomeKind::Succeeded,
                error_code: None,
                error_message: None,
            };
        }
    }

    UpstreamOutcomeMeta {
        kind: ExecutionOutcomeKind::Unknown,
        error_code: Some(i64::from(status.as_u16())),
        error_message: Some(format!("upstream HTTP status {}", status.as_u16())),
    }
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
