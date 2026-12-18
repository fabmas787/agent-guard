use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use agent_guard_audit::redact_secret_text;
use agent_guard_core::{
    ActorContext, ExecutionOutcomeKind, ExecutionOutcomeRecord, ExecutionRoute, PolicyContext,
    RequestId, ToolRequest,
};
use anyhow::Context;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::approval_channel::ApprovalPreconditionStore;
#[cfg(unix)]
use crate::approval_channel::LocalSocketApprovalBroker;
use crate::executor::{BeforeForwardHook, ForwardingExecutor, UpstreamMessage};
use crate::fs_executor::{
    FsBoundaryMode, FsLimits, PreconditionCheckFn, execute_strict_fs_pipeline,
    should_handle_strict_fs,
};
use crate::jsonrpc::{
    ClassifiedRpc, ServerFrame, child_lost_jsonrpc_error, clamp_roots_list_response,
    classify_jsonrpc_message, classify_server_frame, filter_tools_list_response, format_request_id,
    jsonrpc_error, outcome_to_jsonrpc_error, rpc_id_key, timeout_jsonrpc_error,
};
use crate::path_verify::RuntimePathVerifier;
use crate::pipeline::{GuardPipeline, PipelineOutcome};

const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const UPSTREAM_CHANNEL_CAPACITY: usize = 64;
const MAX_CONCURRENT_REQUESTS: usize = 64;
const DEFAULT_UPSTREAM_TIMEOUT_SECS: u64 = 120;
const DEFAULT_MAX_PENDING_REQUESTS: usize = 1024;
const MAX_ERROR_MESSAGE_CHARS: usize = 256;
const SIGNAL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const CHILD_EXIT_GRACE: Duration = Duration::from_millis(250);
const CHILD_WAIT_TIMEOUT: Duration = Duration::from_secs(1);

/// Filter predicate for `tools/list` responses.
pub type ToolsListFilterFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Configuration for the MCP STDIO proxy session.
#[derive(Clone)]
pub struct McpProxyConfig {
    pub workspace_root: Option<PathBuf>,
    pub environment: String,
    pub agent_id: String,
    pub fs_boundary: FsBoundaryMode,
    pub session_id: Option<String>,
    pub fs_limits: FsLimits,
    pub upstream_timeout_secs: u64,
    pub max_pending_requests: usize,
    pub filter_tools_list: bool,
    #[cfg(unix)]
    pub approval_broker: Option<Arc<LocalSocketApprovalBroker>>,
    pub precondition_store: Option<Arc<ApprovalPreconditionStore>>,
    pub tools_list_filter: Option<ToolsListFilterFn>,
}

impl Default for McpProxyConfig {
    fn default() -> Self {
        Self {
            workspace_root: None,
            environment: "local".to_owned(),
            agent_id: "mcp-client".to_owned(),
            fs_boundary: FsBoundaryMode::Strict,
            session_id: None,
            fs_limits: FsLimits::default(),
            upstream_timeout_secs: DEFAULT_UPSTREAM_TIMEOUT_SECS,
            max_pending_requests: DEFAULT_MAX_PENDING_REQUESTS,
            filter_tools_list: false,
            #[cfg(unix)]
            approval_broker: None,
            precondition_store: None,
            tools_list_filter: None,
        }
    }
}

impl fmt::Debug for McpProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("McpProxyConfig");
        s.field("workspace_root", &self.workspace_root)
            .field("environment", &self.environment)
            .field("agent_id", &self.agent_id)
            .field("fs_boundary", &self.fs_boundary)
            .field("session_id", &self.session_id)
            .field("fs_limits", &self.fs_limits)
            .field("upstream_timeout_secs", &self.upstream_timeout_secs)
            .field("max_pending_requests", &self.max_pending_requests)
            .field("filter_tools_list", &self.filter_tools_list)
            .field(
                "precondition_store",
                &self.precondition_store.as_ref().map(|_| "Some(...)"),
            )
            .field(
                "tools_list_filter",
                &self.tools_list_filter.as_ref().map(|_| "Some(...)"),
            );
        #[cfg(unix)]
        s.field(
            "approval_broker",
            &self.approval_broker.as_ref().map(|_| "Some(...)"),
        );
        s.finish()
    }
}

#[derive(Debug)]
struct PendingUpstreamEntry {
    rpc_id: Value,
    request_id: RequestId,
    tool_name: String,
    namespace: Option<String>,
    trace_canonical_digest: String,
    timeout_handle: tokio::task::JoinHandle<()>,
}

#[derive(Debug)]
struct BoundedIdSet {
    set: BTreeSet<String>,
    order: VecDeque<String>,
    max_entries: usize,
}

impl BoundedIdSet {
    fn new(max_entries: usize) -> Self {
        Self {
            set: BTreeSet::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    fn insert(&mut self, key: String) {
        if self.set.contains(&key) {
            return;
        }
        while self.set.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.set.insert(key);
    }

    fn remove(&mut self, key: &str) -> bool {
        if self.set.remove(key) {
            if let Some(pos) = self.order.iter().rposition(|k| k == key) {
                self.order.remove(pos);
            }
            true
        } else {
            false
        }
    }
}

enum BoundedLine {
    Line(String),
    TooLong,
    Eof,
}

enum ChildStdoutExit {
    TooLong,
    Eof,
    IoError,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> anyhow::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut too_long = false;

    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            if too_long {
                return Ok(BoundedLine::TooLong);
            }
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let line = String::from_utf8(buf)
                .map_err(|e| anyhow::anyhow!("invalid UTF-8 in JSON-RPC frame: {e}"))?;
            return Ok(BoundedLine::Line(line));
        }

        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let consume_len = pos.saturating_add(1);
            if too_long || buf.len().saturating_add(pos) > max_bytes {
                reader.consume(consume_len);
                return Ok(BoundedLine::TooLong);
            }
            if let Some(slice) = avail.get(..pos) {
                buf.extend_from_slice(slice);
            }
            reader.consume(consume_len);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let line = String::from_utf8(buf)
                .map_err(|e| anyhow::anyhow!("invalid UTF-8 in JSON-RPC frame: {e}"))?;
            return Ok(BoundedLine::Line(line));
        }

        let avail_len = avail.len();
        if !too_long {
            if buf.len().saturating_add(avail_len) > max_bytes {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(avail);
            }
        }
        reader.consume(avail_len);
    }
}

/// Runs the MCP STDIO JSON-RPC 2.0 proxy between `(client_in, client_out)` and a spawned
/// child MCP server (`child_cmd child_args`).
///
/// Safe control/discovery methods in `SAFE_CONTROL_METHODS` and valid JSON-RPC responses
/// pass through as canonicalized JSON; `tools/call` and all other MCP methods are gated
/// through `GuardPipeline` + `ForwardingExecutor` (`ExecutionPermit` + runtime path
/// verification) or `GuardedFsExecutor` in Strict FS mode.
pub async fn run_mcp_stdio_proxy<R, W>(
    client_in: R,
    client_out: W,
    child_cmd: &str,
    child_args: &[String],
    pipeline: Arc<GuardPipeline>,
    verifier: Arc<RuntimePathVerifier>,
    config: McpProxyConfig,
) -> anyhow::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    run_mcp_stdio_proxy_with_shutdown(
        client_in,
        client_out,
        child_cmd,
        child_args,
        pipeline,
        verifier,
        config,
        std::future::pending(),
    )
    .await
}

/// Runs the MCP STDIO proxy until client EOF, child termination, or `shutdown` completes.
#[allow(clippy::too_many_arguments)]
pub async fn run_mcp_stdio_proxy_with_shutdown<R, W, F>(
    mut client_in: R,
    client_out: W,
    child_cmd: &str,
    child_args: &[String],
    pipeline: Arc<GuardPipeline>,
    verifier: Arc<RuntimePathVerifier>,
    config: McpProxyConfig,
    shutdown: F,
) -> anyhow::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
    F: std::future::Future<Output = ()>,
{
    tokio::pin!(shutdown);
    let session_id = config
        .session_id
        .clone()
        .unwrap_or_else(|| format!("mcp-session-{}-{}", std::process::id(), pipeline.now_ns()));
    let max_pending = config.max_pending_requests.max(1);
    let upstream_timeout = Duration::from_secs(config.upstream_timeout_secs.max(1));

    let mut cmd = Command::new(child_cmd);
    cmd.args(child_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    for (key, _) in std::env::vars_os() {
        if let Some(k) = key.to_str()
            && k.starts_with("AGENT_GUARD_APPROVAL_")
        {
            cmd.env_remove(&key);
        }
    }
    if let Some(ws) = &config.workspace_root {
        cmd.current_dir(ws);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn MCP child server `{child_cmd}`"))?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("child stdin pipe unavailable"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("child stdout pipe unavailable"))?;

    let (tx, mut rx) = mpsc::channel::<UpstreamMessage>(UPSTREAM_CHANNEL_CAPACITY);
    let client_out = Arc::new(Mutex::new(client_out));

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let frame = msg.raw_frame();
            if let Err(err) = child_stdin.write_all(frame.as_bytes()).await {
                warn!("failed to write to child stdin: {err}");
                break;
            }
            if let Err(err) = child_stdin.write_all(b"\n").await {
                warn!("failed to write newline to child stdin: {err}");
                break;
            }
            if let Err(err) = child_stdin.flush().await {
                warn!("failed to flush child stdin: {err}");
                break;
            }
        }
        let _ = child_stdin.shutdown().await;
    });

    let active_requests: Arc<StdMutex<BTreeMap<String, RequestId>>> =
        Arc::new(StdMutex::new(BTreeMap::new()));
    let pending_upstream: Arc<StdMutex<BTreeMap<String, PendingUpstreamEntry>>> =
        Arc::new(StdMutex::new(BTreeMap::new()));
    let pending_tools_list_ids: Arc<StdMutex<BoundedIdSet>> =
        Arc::new(StdMutex::new(BoundedIdSet::new(max_pending)));
    let pending_server_roots_ids: Arc<StdMutex<BoundedIdSet>> =
        Arc::new(StdMutex::new(BoundedIdSet::new(max_pending)));

    let (stdout_exit_tx, mut stdout_exit_rx) = oneshot::channel::<ChildStdoutExit>();
    let out_for_child = Arc::clone(&client_out);
    let pending_for_stdout = Arc::clone(&pending_upstream);
    let tools_list_ids_for_stdout = Arc::clone(&pending_tools_list_ids);
    let roots_ids_for_stdout = Arc::clone(&pending_server_roots_ids);
    let pipeline_for_stdout = Arc::clone(&pipeline);
    let session_for_stdout = session_id.clone();
    let filter_tools_list = config.filter_tools_list;
    let tools_list_filter = config.tools_list_filter.clone();

    let mut stdout_task = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stdout);
        let exit_reason = loop {
            match read_bounded_line(&mut reader, MAX_FRAME_BYTES).await {
                Ok(BoundedLine::Line(line)) => {
                    let frame = classify_server_frame(&line);
                    match frame {
                        ServerFrame::Request { id, method, .. } => {
                            if method == "roots/list"
                                && let Ok(mut guard) = roots_ids_for_stdout.lock()
                            {
                                guard.insert(rpc_id_key(&id));
                            }
                            if let Err(err) = write_json_line(&out_for_child, &line).await {
                                warn!("failed to forward child stdout request: {err}");
                                break ChildStdoutExit::IoError;
                            }
                        }
                        ServerFrame::Notification { .. } | ServerFrame::Malformed => {
                            if let Err(err) = write_json_line(&out_for_child, &line).await {
                                warn!("failed to forward child stdout line: {err}");
                                break ChildStdoutExit::IoError;
                            }
                        }
                        ServerFrame::Response {
                            id,
                            is_mcp_error,
                            rpc_error_code,
                            rpc_error_message,
                            mut raw,
                        } => {
                            let id_key = rpc_id_key(&id);
                            let is_tools_list = tools_list_ids_for_stdout
                                .lock()
                                .map(|mut g| g.remove(&id_key))
                                .unwrap_or(false);

                            if is_tools_list
                                && filter_tools_list
                                && let Some(filter) = &tools_list_filter
                                && let Some(filtered) =
                                    filter_tools_list_response(&raw, |name| filter(name))
                            {
                                raw = filtered;
                                if let Err(err) = write_json_value(&out_for_child, &raw).await {
                                    warn!("failed to forward filtered tools/list response: {err}");
                                    break ChildStdoutExit::IoError;
                                }
                                continue;
                            }

                            let pending_entry = pending_for_stdout
                                .lock()
                                .ok()
                                .and_then(|mut g| g.remove(&id_key));
                            if let Some(entry) = pending_entry {
                                entry.timeout_handle.abort();
                                let (outcome_kind, error_code, error_message) =
                                    if let Some(code) = rpc_error_code {
                                        (
                                            ExecutionOutcomeKind::JsonRpcError,
                                            Some(code),
                                            rpc_error_message.as_deref().map(redact_short_message),
                                        )
                                    } else if is_mcp_error {
                                        (
                                            ExecutionOutcomeKind::McpToolError,
                                            None,
                                            Some(extract_mcp_error_summary(&raw)),
                                        )
                                    } else {
                                        (ExecutionOutcomeKind::Succeeded, None, None)
                                    };

                                let record = ExecutionOutcomeRecord::new(
                                    pipeline_for_stdout.now_ns(),
                                    Some(session_for_stdout.clone()),
                                    entry.request_id,
                                    Some(id_key),
                                    entry.tool_name,
                                    entry.namespace,
                                    entry.trace_canonical_digest,
                                    ExecutionRoute::ForwardedUpstream,
                                    outcome_kind,
                                )
                                .with_error(error_code, error_message);
                                if let Err(err) = pipeline_for_stdout.record_outcome(&record) {
                                    warn!("failed to record upstream outcome: {err}");
                                }
                            }

                            if let Err(err) = write_json_line(&out_for_child, &line).await {
                                warn!("failed to forward child stdout response: {err}");
                                break ChildStdoutExit::IoError;
                            }
                        }
                    }
                }
                Ok(BoundedLine::TooLong) => {
                    warn!("child stdout frame exceeded {MAX_FRAME_BYTES} bytes; closing stream");
                    break ChildStdoutExit::TooLong;
                }
                Ok(BoundedLine::Eof) => break ChildStdoutExit::Eof,
                Err(err) => {
                    warn!("error reading child stdout: {err}");
                    break ChildStdoutExit::IoError;
                }
            }
        };
        let _ = stdout_exit_tx.send(exit_reason);
    });

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    let mut join_set: JoinSet<()> = JoinSet::new();
    let mut req_seq: u64 = 0;
    let mut stdout_exited = false;
    let mut signal_shutdown = false;
    let mut kill_child = false;

    loop {
        while join_set.try_join_next().is_some() {}

        let line_opt = tokio::select! {
            () = &mut shutdown => {
                debug!("shutdown signal received; exiting MCP stdio proxy cleanly");
                signal_shutdown = true;
                kill_child = true;
                #[cfg(unix)]
                if let Some(broker) = &config.approval_broker {
                    broker.shutdown();
                }
                break;
            }
            exit_res = &mut stdout_exit_rx => {
                stdout_exited = true;
                if let Ok(ChildStdoutExit::TooLong) = exit_res {
                    let resp = oversized_child_error();
                    write_json_value(&client_out, &resp).await?;
                    kill_child = true;
                } else {
                    debug!("child stdout stream terminated; exiting proxy loop");
                }
                break;
            }
            read_res = read_bounded_line(&mut client_in, MAX_FRAME_BYTES) => {
                match read_res.context("failed reading client stdin")? {
                    BoundedLine::Line(l) => Some(l),
                    BoundedLine::TooLong => {
                        let resp = jsonrpc_error(
                            Value::Null,
                            -32600,
                            "Invalid Request: frame exceeds maximum allowed size",
                            json!({ "max_frame_bytes": MAX_FRAME_BYTES }),
                        );
                        write_json_value(&client_out, &resp).await?;
                        None
                    }
                    BoundedLine::Eof => break,
                }
            }
        };

        let Some(line) = line_opt else {
            continue;
        };

        if line.trim().is_empty() {
            continue;
        }

        let classified = match classify_jsonrpc_message(&line) {
            Ok(c) => c,
            Err(err_resp) => {
                write_json_value(&client_out, &err_resp).await?;
                continue;
            }
        };

        match classified {
            ClassifiedRpc::ControlPassthrough {
                rpc_id,
                mut canonical_frame,
            } => {
                if let Ok(val) = serde_json::from_str::<Value>(&canonical_frame) {
                    let method = val.get("method").and_then(Value::as_str);
                    match method {
                        Some("tools/list") if rpc_id != Value::Null => {
                            if let Ok(mut guard) = pending_tools_list_ids.lock() {
                                guard.insert(rpc_id_key(&rpc_id));
                            }
                        }
                        Some("notifications/cancelled") => {
                            if let Some(cancelled_id) =
                                val.get("params").and_then(|p| p.get("requestId"))
                            {
                                let cancel_key = rpc_id_key(cancelled_id);
                                #[cfg(unix)]
                                if let Some(broker) = &config.approval_broker {
                                    let req_id_opt = active_requests
                                        .lock()
                                        .ok()
                                        .and_then(|g| g.get(&cancel_key).cloned());
                                    if let Some(req_id) = req_id_opt {
                                        let _ = broker.cancel_by_request_id(&req_id);
                                    }
                                }
                                let pending_entry = pending_upstream
                                    .lock()
                                    .ok()
                                    .and_then(|mut g| g.remove(&cancel_key));
                                if let Some(entry) = pending_entry {
                                    entry.timeout_handle.abort();
                                    let record = ExecutionOutcomeRecord::new(
                                        pipeline.now_ns(),
                                        Some(session_id.clone()),
                                        entry.request_id,
                                        Some(cancel_key),
                                        entry.tool_name,
                                        entry.namespace,
                                        entry.trace_canonical_digest,
                                        ExecutionRoute::ForwardedUpstream,
                                        ExecutionOutcomeKind::Cancelled,
                                    )
                                    .with_error(
                                        None,
                                        Some("cancelled by client notification".to_owned()),
                                    );
                                    if let Err(err) = pipeline.record_outcome(&record) {
                                        warn!("failed to record cancelled outcome: {err}");
                                    }
                                }
                            }
                        }
                        None if val.get("result").is_some() => {
                            let id_key = rpc_id_key(&rpc_id);
                            let is_roots_resp = pending_server_roots_ids
                                .lock()
                                .map(|mut g| g.remove(&id_key))
                                .unwrap_or(false);
                            if is_roots_resp
                                && let Some(clamped) =
                                    clamp_roots_list_response(&val, verifier.allowed_roots())
                                && let Ok(encoded) = serde_json::to_string(&clamped)
                            {
                                canonical_frame = encoded;
                            }
                        }
                        _ => {}
                    }
                }

                tx.send(UpstreamMessage::ProtocolControl(canonical_frame))
                    .await
                    .map_err(|_| anyhow::anyhow!("upstream child stdin channel closed"))?;
            }
            ClassifiedRpc::GuardedTool {
                rpc_id,
                namespace,
                tool_name,
                arguments,
                frame,
            } => {
                // A modern request carries its version on the individual call.
                // Discovery alone is not enough: a client can fall back to initialize.
                let modern_result = frame
                    .get("params")
                    .and_then(|params| params.get("_meta"))
                    .and_then(|meta| meta.get("io.modelcontextprotocol/protocolVersion"))
                    .and_then(Value::as_str)
                    == Some("2026-07-28");
                req_seq = req_seq.saturating_add(1);
                let req_id = RequestId::new(format_request_id("mcp", &rpc_id, req_seq));
                let id_key = rpc_id_key(&rpc_id);

                if rpc_id != Value::Null {
                    let duplicate_or_full = {
                        let active_guard = active_requests
                            .lock()
                            .map_err(|_| anyhow::anyhow!("active requests lock poisoned"))?;
                        let pending_guard = pending_upstream
                            .lock()
                            .map_err(|_| anyhow::anyhow!("pending upstream lock poisoned"))?;
                        if active_guard.contains_key(&id_key) || pending_guard.contains_key(&id_key)
                        {
                            Some("Duplicate in-flight JSON-RPC request id")
                        } else if active_guard.len().saturating_add(pending_guard.len())
                            >= max_pending
                        {
                            Some("Too many in-flight JSON-RPC requests")
                        } else {
                            None
                        }
                    };
                    if let Some(msg) = duplicate_or_full {
                        let err_resp = jsonrpc_error(
                            rpc_id,
                            -32600,
                            msg,
                            json!({ "decision": "deny", "reason_code": "invalid_request" }),
                        );
                        write_json_value(&client_out, &err_resp).await?;
                        continue;
                    }
                    if let Ok(mut active_guard) = active_requests.lock() {
                        active_guard.insert(id_key.clone(), req_id.clone());
                    }
                }

                let permit = semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow::anyhow!("concurrency semaphore closed"))?;

                let actor =
                    ActorContext::new(config.agent_id.clone()).with_session_id(session_id.clone());
                let mut req = ToolRequest::new(req_id.clone(), tool_name.clone(), arguments, actor);
                if let Some(ns) = namespace {
                    req = req.with_namespace(ns);
                }

                let mut ctx = PolicyContext::new(config.environment.clone());
                if let Some(ws) = &config.workspace_root {
                    ctx = ctx.with_workspace_root(ws.to_string_lossy().into_owned());
                }

                let pipeline_clone = Arc::clone(&pipeline);
                let verifier_clone = Arc::clone(&verifier);
                let client_out_clone = Arc::clone(&client_out);
                let tx_clone = tx.clone();
                let active_clone = Arc::clone(&active_requests);
                let pending_clone = Arc::clone(&pending_upstream);
                let ws_root = config.workspace_root.clone();
                let fs_boundary = config.fs_boundary;
                let fs_limits = config.fs_limits;
                let precondition_store = config.precondition_store.clone();
                let session_clone = session_id.clone();

                join_set.spawn(async move {
                    let _sem_permit = permit;
                    let res = handle_guarded_tool_request(
                        req,
                        ctx,
                        rpc_id.clone(),
                        id_key.clone(),
                        session_clone,
                        modern_result,
                        ws_root,
                        fs_boundary,
                        fs_limits,
                        max_pending,
                        upstream_timeout,
                        pipeline_clone,
                        verifier_clone,
                        precondition_store,
                        tx_clone,
                        client_out_clone,
                        pending_clone,
                    )
                    .await;

                    if rpc_id != Value::Null
                        && let Ok(mut guard) = active_clone.lock()
                    {
                        guard.remove(&id_key);
                    }

                    if let Err(err) = res {
                        warn!(tool = %tool_name, "error handling guarded tool request: {err}");
                    }
                });
            }
        }
    }

    if signal_shutdown {
        let drained = tokio::time::timeout(SIGNAL_DRAIN_TIMEOUT, async {
            while join_set.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            join_set.shutdown().await;
        }
    } else if stdout_exited {
        #[cfg(unix)]
        if let Some(broker) = &config.approval_broker {
            broker.shutdown();
        }
        join_set.shutdown().await;
    } else {
        while join_set.join_next().await.is_some() {}
    }

    drop(tx);
    let _ = writer_task.await;
    if kill_child {
        if tokio::time::timeout(CHILD_EXIT_GRACE, &mut stdout_task)
            .await
            .is_err()
        {
            let _ = child.kill().await;
            stdout_task.abort();
            let _ = stdout_task.await;
        }
    } else {
        let _ = stdout_task.await;
    }

    if !stdout_exited && let Ok(ChildStdoutExit::TooLong) = stdout_exit_rx.try_recv() {
        let resp = oversized_child_error();
        write_json_value(&client_out, &resp).await?;
        kill_child = true;
    }

    let remaining_pending = {
        let mut guard = pending_upstream
            .lock()
            .map_err(|_| anyhow::anyhow!("pending upstream lock poisoned"))?;
        let mut drained = Vec::with_capacity(guard.len());
        let keys: Vec<String> = guard.keys().cloned().collect();
        for k in keys {
            if let Some(entry) = guard.remove(&k) {
                drained.push((k, entry));
            }
        }
        drained
    };

    for (id_key, entry) in remaining_pending {
        entry.timeout_handle.abort();
        let (outcome_kind, reason) = if stdout_exited {
            (
                ExecutionOutcomeKind::ChildLost,
                "upstream MCP server connection lost",
            )
        } else if signal_shutdown {
            (
                ExecutionOutcomeKind::Cancelled,
                "proxy received shutdown signal before upstream response",
            )
        } else {
            (
                ExecutionOutcomeKind::Unknown,
                "client stream closed before upstream response",
            )
        };
        let record = ExecutionOutcomeRecord::new(
            pipeline.now_ns(),
            Some(session_id.clone()),
            entry.request_id,
            Some(id_key),
            entry.tool_name,
            entry.namespace,
            entry.trace_canonical_digest,
            ExecutionRoute::ForwardedUpstream,
            outcome_kind,
        )
        .with_error(Some(-32005), Some(reason.to_owned()));
        if let Err(err) = pipeline.record_outcome(&record) {
            warn!("failed to record drained upstream outcome: {err}");
        }
        let err_resp = child_lost_jsonrpc_error(entry.rpc_id, reason);
        let _ = write_json_value(&client_out, &err_resp).await;
    }

    if kill_child {
        let _ = child.kill().await;
    }
    let _ = tokio::time::timeout(CHILD_WAIT_TIMEOUT, child.wait()).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_guarded_tool_request<W: AsyncWrite + Unpin + Send + 'static>(
    req: ToolRequest,
    ctx: PolicyContext,
    rpc_id: Value,
    id_key: String,
    session_id: String,
    modern_result: bool,
    workspace_root: Option<PathBuf>,
    fs_boundary: FsBoundaryMode,
    fs_limits: FsLimits,
    max_pending: usize,
    upstream_timeout: Duration,
    pipeline: Arc<GuardPipeline>,
    verifier: Arc<RuntimePathVerifier>,
    precondition_store: Option<Arc<ApprovalPreconditionStore>>,
    tx: mpsc::Sender<UpstreamMessage>,
    client_out: Arc<Mutex<W>>,
    pending_upstream: Arc<StdMutex<BTreeMap<String, PendingUpstreamEntry>>>,
) -> anyhow::Result<()> {
    let req_id = req.id.clone();
    let tool_name = req.tool_name.clone();
    let namespace = req.namespace.clone();

    if should_handle_strict_fs(fs_boundary, &verifier, &req) {
        let precondition_check: Option<PreconditionCheckFn> = precondition_store.map(|store| {
            let check: PreconditionCheckFn =
                Arc::new(move |r: &ToolRequest| store.verify_and_consume(r));
            check
        });
        let pipeline_clone = Arc::clone(&pipeline);
        let verifier_clone = Arc::clone(&verifier);
        let outcome = tokio::task::spawn_blocking(move || {
            execute_strict_fs_pipeline(
                &pipeline_clone,
                &verifier_clone,
                &req,
                &ctx,
                workspace_root,
                fs_limits,
                precondition_check,
            )
        })
        .await
        .context("guard pipeline task panicked")??;

        let trace_digest = outcome.trace().canonical_digest.clone();
        match outcome {
            PipelineOutcome::Executed { mut output, .. } => {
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
                    pipeline.now_ns(),
                    Some(session_id),
                    req_id,
                    Some(id_key),
                    tool_name,
                    namespace,
                    trace_digest,
                    ExecutionRoute::LocalGuarded,
                    outcome_kind,
                );
                if is_mcp_err {
                    record = record.with_error(None, Some(extract_mcp_error_summary(&output)));
                }
                pipeline.record_outcome(&record)?;

                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": output,
                });
                write_json_value(&client_out, &resp).await?;
            }
            other => {
                record_blocked_outcome(
                    &pipeline,
                    &session_id,
                    &req_id,
                    &id_key,
                    &tool_name,
                    namespace.as_deref(),
                    &other,
                )?;
                if let Some(err_resp) = outcome_to_jsonrpc_error(rpc_id, &other) {
                    write_json_value(&client_out, &err_resp).await?;
                }
            }
        }
        return Ok(());
    }

    let pending_for_hook = Arc::clone(&pending_upstream);
    let pipeline_for_timeout = Arc::clone(&pipeline);
    let client_out_for_timeout = Arc::clone(&client_out);
    let rpc_id_for_hook = rpc_id.clone();
    let id_key_for_hook = id_key.clone();
    let req_id_for_hook = req_id.clone();
    let tool_name_for_hook = tool_name.clone();
    let namespace_for_hook = namespace.clone();
    let session_for_hook = session_id.clone();

    let before_forward: BeforeForwardHook = Arc::new(move |canonical_digest: &str| {
        let mut guard = pending_for_hook
            .lock()
            .map_err(|_| anyhow::anyhow!("pending upstream lock poisoned"))?;
        if guard.contains_key(&id_key_for_hook) {
            anyhow::bail!("duplicate in-flight JSON-RPC request id");
        }
        if guard.len() >= max_pending {
            anyhow::bail!("pending upstream request limit exceeded");
        }

        let pending_for_timer = Arc::clone(&pending_for_hook);
        let pipeline_for_timer = Arc::clone(&pipeline_for_timeout);
        let out_for_timer = Arc::clone(&client_out_for_timeout);
        let id_key_timer = id_key_for_hook.clone();
        let rpc_id_timer = rpc_id_for_hook.clone();
        let req_id_timer = req_id_for_hook.clone();
        let tool_timer = tool_name_for_hook.clone();
        let ns_timer = namespace_for_hook.clone();
        let session_timer = session_for_hook.clone();
        let digest_timer = canonical_digest.to_owned();

        let handle = tokio::runtime::Handle::current().spawn(async move {
            tokio::time::sleep(upstream_timeout).await;
            let removed = pending_for_timer
                .lock()
                .ok()
                .and_then(|mut g| g.remove(&id_key_timer));
            if removed.is_some() {
                let record = ExecutionOutcomeRecord::new(
                    pipeline_for_timer.now_ns(),
                    Some(session_timer),
                    req_id_timer,
                    Some(id_key_timer),
                    tool_timer,
                    ns_timer,
                    digest_timer,
                    ExecutionRoute::ForwardedUpstream,
                    ExecutionOutcomeKind::Timeout,
                )
                .with_error(
                    Some(-32004),
                    Some("upstream tool call timed out".to_owned()),
                );
                if let Err(err) = pipeline_for_timer.record_outcome(&record) {
                    warn!("failed to record timeout outcome: {err}");
                }
                let err_resp = timeout_jsonrpc_error(rpc_id_timer, "upstream tool call timed out");
                let _ = write_json_value(&out_for_timer, &err_resp).await;
            }
        });

        guard.insert(
            id_key_for_hook.clone(),
            PendingUpstreamEntry {
                rpc_id: rpc_id_for_hook.clone(),
                request_id: req_id_for_hook.clone(),
                tool_name: tool_name_for_hook.clone(),
                namespace: namespace_for_hook.clone(),
                trace_canonical_digest: canonical_digest.to_owned(),
                timeout_handle: handle,
            },
        );
        Ok(())
    });

    let executor = ForwardingExecutor::new(
        verifier,
        workspace_root,
        ctx.clone(),
        tx,
        rpc_id.clone(),
        req.id.clone(),
    )
    .with_before_forward(before_forward);

    let pipeline_clone = Arc::clone(&pipeline);
    let outcome =
        tokio::task::spawn_blocking(move || pipeline_clone.process(&req, &ctx, &executor))
            .await
            .context("guard pipeline task panicked")??;

    if let Some(err_resp) = outcome_to_jsonrpc_error(rpc_id, &outcome) {
        if let Ok(mut guard) = pending_upstream.lock()
            && let Some(entry) = guard.remove(&id_key)
        {
            entry.timeout_handle.abort();
        }
        record_blocked_outcome(
            &pipeline,
            &session_id,
            &req_id,
            &id_key,
            &tool_name,
            namespace.as_deref(),
            &outcome,
        )?;
        write_json_value(&client_out, &err_resp).await?;
    } else if let PipelineOutcome::Executed { decision, .. } = outcome {
        debug!(tool = %tool_name, ?decision.kind, "tool call forwarded to child");
    }

    Ok(())
}

fn record_blocked_outcome<T>(
    pipeline: &GuardPipeline,
    session_id: &str,
    req_id: &RequestId,
    id_key: &str,
    tool_name: &str,
    namespace: Option<&str>,
    outcome: &PipelineOutcome<T>,
) -> anyhow::Result<()> {
    let trace_digest = outcome.trace().canonical_digest.clone();
    let (kind, code, msg) = match outcome {
        PipelineOutcome::Executed { .. } => return Ok(()),
        PipelineOutcome::Denied { decision, .. } => (
            ExecutionOutcomeKind::Blocked,
            Some(-32001),
            Some(redact_short_message(&decision.reason)),
        ),
        PipelineOutcome::ApprovalRequired { reason, .. } => {
            let kind = if reason.contains("timed out") {
                ExecutionOutcomeKind::Timeout
            } else if reason.contains("cancelled") {
                ExecutionOutcomeKind::Cancelled
            } else {
                ExecutionOutcomeKind::Blocked
            };
            (kind, Some(-32002), Some(redact_short_message(reason)))
        }
        PipelineOutcome::RuntimeBlocked { reason, .. } => (
            ExecutionOutcomeKind::Blocked,
            Some(-32003),
            Some(redact_short_message(reason)),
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
    pipeline.record_outcome(&record)
}

fn redact_short_message(msg: &str) -> String {
    let scrubbed = redact_secret_text(msg);
    let mut out = String::new();
    for ch in scrubbed.chars().take(MAX_ERROR_MESSAGE_CHARS) {
        out.push(ch);
    }
    out
}

fn extract_mcp_error_summary(raw: &Value) -> String {
    let text = raw
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("MCP tool returned isError=true");
    redact_short_message(text)
}

fn oversized_child_error() -> Value {
    jsonrpc_error(
        Value::Null,
        -32603,
        "Upstream MCP response frame exceeded maximum allowed size",
        json!({ "max_frame_bytes": MAX_FRAME_BYTES }),
    )
}

async fn write_json_value<W: AsyncWrite + Unpin>(
    out: &Arc<Mutex<W>>,
    value: &Value,
) -> anyhow::Result<()> {
    let encoded = serde_json::to_string(value)?;
    write_json_line(out, &encoded).await
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    out: &Arc<Mutex<W>>,
    line: &str,
) -> anyhow::Result<()> {
    let mut guard = out.lock().await;
    guard.write_all(line.as_bytes()).await?;
    guard.write_all(b"\n").await?;
    guard.flush().await?;
    Ok(())
}
