use std::path::PathBuf;
use std::sync::Arc;

use agent_guard_core::{ExecutionPermit, GuardedExecutor, ToolRequest};
use anyhow::bail;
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

/// Compile-time guarded executor that forwards a validated MCP `tools/call` frame
/// only after consuming `ExecutionPermit` and verifying runtime filesystem paths.
pub struct ForwardingExecutor {
    verifier: Arc<RuntimePathVerifier>,
    workspace_root: Option<PathBuf>,
    tx: Sender<UpstreamMessage>,
    raw_frame: String,
}

impl ForwardingExecutor {
    #[must_use]
    pub fn new(
        verifier: Arc<RuntimePathVerifier>,
        workspace_root: Option<PathBuf>,
        tx: Sender<UpstreamMessage>,
        raw_frame: String,
    ) -> Self {
        Self {
            verifier,
            workspace_root,
            tx,
            raw_frame,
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
        if permit.request_id() != &req.id {
            bail!(
                "ExecutionPermit request_id `{}` does not match ToolRequest `{}`",
                permit.request_id(),
                req.id
            );
        }

        self.verifier
            .verify_request_paths(req, self.workspace_root.as_deref())?;

        // `permit` is consumed here by value; only now is the tool call forwarded.
        drop(permit);
        self.tx
            .blocking_send(UpstreamMessage::GuardedToolCall(ValidatedToolCall::new(
                self.raw_frame.clone(),
            )))
            .map_err(|_| anyhow::anyhow!("upstream child stdin channel closed"))?;

        Ok(())
    }
}

/// Compile-time guarded executor for HTTP JSON-RPC requests that emits a `ValidatedToolCall`
/// only after consuming an `ExecutionPermit` and verifying runtime filesystem paths.
#[cfg(feature = "http")]
pub struct ToolCallGateExecutor {
    verifier: Arc<RuntimePathVerifier>,
    workspace_root: Option<PathBuf>,
    raw_frame: String,
    tx: std::sync::mpsc::SyncSender<ValidatedToolCall>,
}

#[cfg(feature = "http")]
impl ToolCallGateExecutor {
    #[must_use]
    pub fn new(
        verifier: Arc<RuntimePathVerifier>,
        workspace_root: Option<PathBuf>,
        raw_frame: String,
        tx: std::sync::mpsc::SyncSender<ValidatedToolCall>,
    ) -> Self {
        Self {
            verifier,
            workspace_root,
            raw_frame,
            tx,
        }
    }
}

#[cfg(feature = "http")]
impl GuardedExecutor for ToolCallGateExecutor {
    type Output = ();
    type Error = anyhow::Error;

    fn execute(
        &self,
        permit: ExecutionPermit,
        req: &ToolRequest,
    ) -> Result<Self::Output, Self::Error> {
        if permit.request_id() != &req.id {
            bail!(
                "ExecutionPermit request_id `{}` does not match ToolRequest `{}`",
                permit.request_id(),
                req.id
            );
        }

        self.verifier
            .verify_request_paths(req, self.workspace_root.as_deref())?;

        // `permit` is consumed here by value before emitting `ValidatedToolCall`.
        drop(permit);
        self.tx
            .try_send(ValidatedToolCall::new(self.raw_frame.clone()))
            .map_err(|_| anyhow::anyhow!("validated tool-call gate channel unavailable"))?;

        Ok(())
    }
}
