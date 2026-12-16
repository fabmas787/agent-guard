use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use agent_guard_core::{ActorContext, PolicyContext, RequestId, ToolRequest};
use anyhow::Context;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, warn};

use crate::executor::{ForwardingExecutor, UpstreamMessage};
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
/// Only `tools/call` requests are intercepted and gated through `GuardPipeline` +
/// `ForwardingExecutor` (`ExecutionPermit` + runtime path verification). Non-`tools/call`
/// single-object MCP messages are re-serialized and forwarded; batch arrays are rejected fail-closed.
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

    let out_for_child = Arc::clone(&client_out);
    let stdout_task = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stdout);
        loop {
            match read_bounded_line(&mut reader, MAX_FRAME_BYTES).await {
                Ok(BoundedLine::Line(line)) => {
                    if let Err(err) = write_json_line(&out_for_child, &line).await {
                        warn!("failed to forward child stdout line: {err}");
                        break;
                    }
                }
                Ok(BoundedLine::TooLong) => {
                    warn!("child stdout frame exceeded {MAX_FRAME_BYTES} bytes; closing stream");
                    break;
                }
                Ok(BoundedLine::Eof) => break,
                Err(err) => {
                    warn!("error reading child stdout: {err}");
                    break;
                }
            }
        }
    });

    let mut req_seq: u64 = 0;

    loop {
        let line = match read_bounded_line(&mut client_in, MAX_FRAME_BYTES)
            .await
            .context("failed reading client stdin")?
        {
            BoundedLine::Line(l) => l,
            BoundedLine::TooLong => {
                let resp = jsonrpc_error(
                    Value::Null,
                    -32600,
                    "Invalid Request: frame exceeds maximum allowed size",
                    json!({ "max_frame_bytes": MAX_FRAME_BYTES }),
                );
                write_json_value(&client_out, &resp).await?;
                continue;
            }
            BoundedLine::Eof => break,
        };

        if line.trim().is_empty() {
            continue;
        }

        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(
                    Value::Null,
                    -32700,
                    "Parse error",
                    json!({ "detail": err.to_string() }),
                );
                write_json_value(&client_out, &resp).await?;
                continue;
            }
        };

        if !msg.is_object() {
            let resp = jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: JSON-RPC frame must be a single object (batch arrays are not allowed)",
                json!({ "decision": "deny", "reason_code": "malformed_request" }),
            );
            write_json_value(&client_out, &resp).await?;
            continue;
        }

        // Re-serialize the parsed `Value` so duplicate JSON keys cannot smuggle a different
        // payload past policy evaluation to the child server.
        let canonical_frame = serde_json::to_string(&msg)?;
        let method = msg.get("method").and_then(Value::as_str);

        if method == Some("tools/call") {
            req_seq = req_seq.saturating_add(1);
            let rpc_id = msg.get("id").cloned().unwrap_or(Value::Null);
            let params = msg.get("params");

            let Some(tool_name) = params.and_then(|p| p.get("name")).and_then(Value::as_str) else {
                let resp = jsonrpc_error(
                    rpc_id,
                    -32602,
                    "Invalid params: missing `params.name`",
                    json!({ "decision": "deny", "reason_code": "malformed_request" }),
                );
                write_json_value(&client_out, &resp).await?;
                continue;
            };

            let arguments = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));

            let req_id = RequestId::new(format_request_id(&rpc_id, req_seq));
            let actor = ActorContext::new(config.agent_id.clone());
            let req = ToolRequest::new(req_id, tool_name, arguments, actor);

            let mut ctx = PolicyContext::new(config.environment.clone());
            if let Some(ws) = &config.workspace_root {
                ctx = ctx.with_workspace_root(ws.to_string_lossy().into_owned());
            }

            let executor = ForwardingExecutor::new(
                Arc::clone(&verifier),
                config.workspace_root.clone(),
                tx.clone(),
                canonical_frame,
            );

            let pipeline_clone = Arc::clone(&pipeline);
            let outcome =
                tokio::task::spawn_blocking(move || pipeline_clone.process(&req, &ctx, &executor))
                    .await
                    .context("guard pipeline task panicked")??;

            match outcome {
                PipelineOutcome::Executed { decision, .. } => {
                    debug!(tool = tool_name, ?decision.kind, "tool call forwarded to child");
                }
                PipelineOutcome::Denied { decision, trace } => {
                    let resp = jsonrpc_error(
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
                    );
                    write_json_value(&client_out, &resp).await?;
                }
                PipelineOutcome::ApprovalRequired {
                    decision,
                    trace,
                    reason,
                } => {
                    let resp = jsonrpc_error(
                        rpc_id,
                        -32002,
                        "Tool call requires explicit approval",
                        json!({
                            "decision": "require_approval",
                            "reason": reason,
                            "rule_id": decision.deciding_rule_id,
                            "canonical_digest": trace.canonical_digest,
                        }),
                    );
                    write_json_value(&client_out, &resp).await?;
                }
                PipelineOutcome::RuntimeBlocked {
                    decision,
                    trace,
                    reason,
                } => {
                    let resp = jsonrpc_error(
                        rpc_id,
                        -32003,
                        "Tool call blocked by runtime verification",
                        json!({
                            "decision": "runtime_blocked",
                            "reason": reason,
                            "rule_id": decision.deciding_rule_id,
                            "canonical_digest": trace.canonical_digest,
                        }),
                    );
                    write_json_value(&client_out, &resp).await?;
                }
            }
        } else {
            tx.send(UpstreamMessage::ProtocolControl(canonical_frame))
                .await
                .map_err(|_| anyhow::anyhow!("upstream child stdin channel closed"))?;
        }
    }

    drop(tx);
    let _ = writer_task.await;
    let _ = stdout_task.await;
    let _ = child.wait().await;
    Ok(())
}

fn format_request_id(rpc_id: &Value, seq: u64) -> String {
    match rpc_id {
        Value::String(s) => format!("mcp-{s}-{seq}"),
        Value::Number(n) => format!("mcp-{n}-{seq}"),
        _ => format!("mcp-seq-{seq}"),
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
