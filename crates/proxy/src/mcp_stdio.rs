use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use agent_guard_core::{ActorContext, PolicyContext, RequestId, ToolRequest};
use anyhow::Context;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc, oneshot};
use tracing::{debug, warn};

use crate::executor::{ForwardingExecutor, UpstreamMessage};
use crate::jsonrpc::{
    ClassifiedRpc, classify_jsonrpc_message, format_request_id, jsonrpc_error,
    outcome_to_jsonrpc_error,
};
use crate::path_verify::RuntimePathVerifier;
use crate::pipeline::{GuardPipeline, PipelineOutcome};

const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const UPSTREAM_CHANNEL_CAPACITY: usize = 64;

/// Configuration for the MCP STDIO proxy session.
#[derive(Debug, Clone)]
pub struct McpProxyConfig {
    pub workspace_root: Option<PathBuf>,
    pub environment: String,
    pub agent_id: String,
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
/// verification). Batch arrays and malformed frames are rejected fail-closed.
pub async fn run_mcp_stdio_proxy<R, W>(
    mut client_in: R,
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
    let mut cmd = Command::new(child_cmd);
    cmd.args(child_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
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

    let (stdout_exit_tx, mut stdout_exit_rx) = oneshot::channel::<ChildStdoutExit>();
    let out_for_child = Arc::clone(&client_out);
    let stdout_task = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stdout);
        let exit_reason = loop {
            match read_bounded_line(&mut reader, MAX_FRAME_BYTES).await {
                Ok(BoundedLine::Line(line)) => {
                    if let Err(err) = write_json_line(&out_for_child, &line).await {
                        warn!("failed to forward child stdout line: {err}");
                        break ChildStdoutExit::IoError;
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

    let mut req_seq: u64 = 0;
    let mut stdout_exited = false;
    let mut kill_child = false;

    loop {
        let line_opt = tokio::select! {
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
                canonical_frame, ..
            } => {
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
                req_seq = req_seq.saturating_add(1);
                let req_id = RequestId::new(format_request_id("mcp", &rpc_id, req_seq));
                let actor = ActorContext::new(config.agent_id.clone());
                let mut req = ToolRequest::new(req_id, tool_name.clone(), arguments, actor);
                if let Some(ns) = namespace {
                    req = req.with_namespace(ns);
                }

                let mut ctx = PolicyContext::new(config.environment.clone());
                if let Some(ws) = &config.workspace_root {
                    ctx = ctx.with_workspace_root(ws.to_string_lossy().into_owned());
                }

                let executor = ForwardingExecutor::new(
                    Arc::clone(&verifier),
                    config.workspace_root.clone(),
                    ctx.clone(),
                    tx.clone(),
                    frame,
                );

                let pipeline_clone = Arc::clone(&pipeline);
                let outcome = tokio::task::spawn_blocking(move || {
                    pipeline_clone.process(&req, &ctx, &executor)
                })
                .await
                .context("guard pipeline task panicked")??;

                if let Some(err_resp) = outcome_to_jsonrpc_error(rpc_id, &outcome) {
                    write_json_value(&client_out, &err_resp).await?;
                } else if let PipelineOutcome::Executed { decision, .. } = outcome {
                    debug!(tool = %tool_name, ?decision.kind, "tool call forwarded to child");
                }
            }
        }
    }

    drop(tx);
    let _ = writer_task.await;
    let _ = stdout_task.await;
    if !stdout_exited && let Ok(ChildStdoutExit::TooLong) = stdout_exit_rx.try_recv() {
        let resp = oversized_child_error();
        write_json_value(&client_out, &resp).await?;
        kill_child = true;
    }
    if kill_child {
        let _ = child.kill().await;
    }
    let _ = child.wait().await;
    Ok(())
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
