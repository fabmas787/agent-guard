use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_guard_core::{
    ExecutionPermit, ExecutionTrace, GuardedExecutor, PolicyContext, ToolRequest,
};
use anyhow::bail;
use serde_json::{Value, json};
use tokio::sync::mpsc::Sender;

use crate::path_verify::RuntimePathVerifier;

/// Validated tool-call frame that can only be constructed inside `GuardedExecutor::execute`
/// after consuming an `ExecutionPermit` and passing runtime anti-TOCTOU checks.
#[derive(Debug, Clone)]
pub struct ValidatedToolCall {
    raw_frame: String,
}

impl ValidatedToolCall {
    const fn new(raw_frame: String) -> Self {
        Self { raw_frame }
    }

    #[must_use]
    pub fn raw_frame(&self) -> &str {
        &self.raw_frame
    }
}

/// Message forwarded to the child MCP server's stdin.
#[derive(Debug, Clone)]
pub enum UpstreamMessage {
    ProtocolControl(String),
    GuardedToolCall(ValidatedToolCall),
}

impl UpstreamMessage {
    #[must_use]
    pub fn raw_frame(&self) -> &str {
        match self {
            Self::ProtocolControl(frame) => frame,
            Self::GuardedToolCall(call) => call.raw_frame(),
        }
    }
}

fn verify_permit_and_frame(
    permit: ExecutionPermit,
    req: &ToolRequest,
    ctx: &PolicyContext,
    frame: &Value,
    verifier: &RuntimePathVerifier,
    workspace_root: Option<&Path>,
) -> anyhow::Result<ValidatedToolCall> {
    if permit.request_id() != &req.id {
        bail!(
            "ExecutionPermit request_id `{}` does not match ToolRequest `{}`",
            permit.request_id(),
            req.id
        );
    }

    let expected_digest = ExecutionTrace::compute_canonical_digest(req, ctx)?;
    if permit.canonical_digest() != expected_digest {
        bail!(
            "ExecutionPermit canonical_digest `{}` does not match ToolRequest digest `{}`",
            permit.canonical_digest(),
            expected_digest
        );
    }

    verify_frame_matches_request(frame, req)?;
    verifier.verify_request_paths(req, workspace_root)?;

    // `permit` is consumed here by value; only now is the validated frame serialized.
    drop(permit);
    let canonical_frame = serde_json::to_string(frame)?;
    Ok(ValidatedToolCall::new(canonical_frame))
}

fn verify_frame_matches_request(frame: &Value, req: &ToolRequest) -> anyhow::Result<()> {
    let Some(obj) = frame.as_object() else {
        bail!("JSON-RPC frame must be a JSON object");
    };
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        bail!("JSON-RPC frame missing string `method`");
    };
    let empty_obj = json!({});

    if method == "tools/call" {
        if req.namespace.is_some() {
            bail!("tools/call frame cannot bind to namespaced ToolRequest");
        }
        let Some(params) = obj.get("params") else {
            bail!("tools/call frame missing `params`");
        };
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            bail!("tools/call frame missing `params.name`");
        };
        if name != req.tool_name {
            bail!(
                "tools/call frame tool `{name}` does not match ToolRequest `{}`",
                req.tool_name
            );
        }
        let frame_args = params.get("arguments").unwrap_or(&empty_obj);
        if frame_args != &req.arguments {
            bail!("tools/call frame `params.arguments` do not match ToolRequest arguments");
        }
    } else {
        if req.namespace.as_deref() != Some("mcp") {
            bail!("guarded MCP method frame requires ToolRequest namespace `mcp`");
        }
        if method != req.tool_name {
            bail!(
                "MCP frame method `{method}` does not match ToolRequest `{}`",
                req.tool_name
            );
        }
        let frame_params = obj.get("params").unwrap_or(&empty_obj);
        if frame_params != &req.arguments {
            bail!("MCP frame `params` do not match ToolRequest arguments");
        }
    }

    Ok(())
}

/// Compile-time guarded executor that forwards a validated MCP frame only after
/// consuming `ExecutionPermit`, verifying digest/frame binding, and verifying runtime paths.
pub struct ForwardingExecutor {
    verifier: Arc<RuntimePathVerifier>,
    workspace_root: Option<PathBuf>,
    ctx: PolicyContext,
    tx: Sender<UpstreamMessage>,
    frame: Value,
}

impl ForwardingExecutor {
    #[must_use]
    pub fn new(
        verifier: Arc<RuntimePathVerifier>,
        workspace_root: Option<PathBuf>,
        ctx: PolicyContext,
        tx: Sender<UpstreamMessage>,
        frame: Value,
    ) -> Self {
        Self {
            verifier,
            workspace_root,
            ctx,
            tx,
            frame,
        }
    }
}

impl GuardedExecutor for ForwardingExecutor {
    type Output = ();
    type Error = anyhow::Error;

    fn execute(
        &self,
        permit: ExecutionPermit,
        req: &ToolRequest,
    ) -> Result<Self::Output, Self::Error> {
        let validated = verify_permit_and_frame(
            permit,
            req,
            &self.ctx,
            &self.frame,
            &self.verifier,
            self.workspace_root.as_deref(),
        )?;
        self.tx
            .blocking_send(UpstreamMessage::GuardedToolCall(validated))
            .map_err(|_| anyhow::anyhow!("upstream child stdin channel closed"))?;

        Ok(())
    }
}

/// Compile-time guarded executor for HTTP JSON-RPC requests that emits a `ValidatedToolCall`
/// only after consuming `ExecutionPermit`, verifying digest/frame binding, and verifying runtime paths.
#[cfg(feature = "http")]
pub struct ToolCallGateExecutor {
    verifier: Arc<RuntimePathVerifier>,
    workspace_root: Option<PathBuf>,
    ctx: PolicyContext,
    frame: Value,
}

#[cfg(feature = "http")]
impl ToolCallGateExecutor {
    #[must_use]
    pub fn new(
        verifier: Arc<RuntimePathVerifier>,
        workspace_root: Option<PathBuf>,
        ctx: PolicyContext,
        frame: Value,
    ) -> Self {
        Self {
            verifier,
            workspace_root,
            ctx,
            frame,
        }
    }
}

#[cfg(feature = "http")]
impl GuardedExecutor for ToolCallGateExecutor {
    type Output = ValidatedToolCall;
    type Error = anyhow::Error;

    fn execute(
        &self,
        permit: ExecutionPermit,
        req: &ToolRequest,
    ) -> Result<Self::Output, Self::Error> {
        verify_permit_and_frame(
            permit,
            req,
            &self.ctx,
            &self.frame,
            &self.verifier,
            self.workspace_root.as_deref(),
        )
    }
}
