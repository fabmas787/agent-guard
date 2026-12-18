use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_guard_core::{
    ExecutionPermit, ExecutionTrace, GuardedExecutor, PolicyContext, RequestId, ToolRequest,
};
use anyhow::bail;
use serde_json::{Value, json};
use tokio::sync::mpsc::Sender;

use crate::path_verify::RuntimePathVerifier;

/// Validated tool-call frame synthesized inside `GuardedExecutor::execute`
/// after consuming an `ExecutionPermit` and verifying digest/path bindings.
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

fn verify_permit_and_synthesize_frame(
    permit: ExecutionPermit,
    req: &ToolRequest,
    ctx: &PolicyContext,
    rpc_id: &Value,
    expected_request_id: &RequestId,
    verifier: &RuntimePathVerifier,
    workspace_root: Option<&Path>,
) -> anyhow::Result<ValidatedToolCall> {
    if &req.id != expected_request_id {
        bail!(
            "ToolRequest `{}` does not match executor expected_request_id `{}`",
            req.id,
            expected_request_id
        );
    }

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

    verifier.verify_request_paths(req, workspace_root)?;

    let synthesized = match req.namespace.as_deref() {
        None => json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {
                "name": req.tool_name,
                "arguments": req.arguments,
            }
        }),
        Some("mcp") => json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": req.tool_name,
            "params": req.arguments,
        }),
        Some(other) => bail!("unsupported ToolRequest namespace `{other}` for JSON-RPC synthesis"),
    };

    // `permit` is consumed here by value; only now is the synthesized frame serialized.
    drop(permit);
    let canonical_frame = serde_json::to_string(&synthesized)?;
    Ok(ValidatedToolCall::new(canonical_frame))
}

pub type BeforeForwardHook = Arc<dyn Fn(&str) -> anyhow::Result<()> + Send + Sync>;

/// Compile-time guarded executor that synthesizes and forwards a validated MCP frame
/// only after consuming `ExecutionPermit` and verifying digest/path bindings.
pub struct ForwardingExecutor {
    verifier: Arc<RuntimePathVerifier>,
    workspace_root: Option<PathBuf>,
    ctx: PolicyContext,
    tx: Sender<UpstreamMessage>,
    rpc_id: Value,
    expected_request_id: RequestId,
    before_forward: Option<BeforeForwardHook>,
}

impl ForwardingExecutor {
    #[must_use]
    pub(crate) fn new(
        verifier: Arc<RuntimePathVerifier>,
        workspace_root: Option<PathBuf>,
        ctx: PolicyContext,
        tx: Sender<UpstreamMessage>,
        rpc_id: Value,
        expected_request_id: RequestId,
    ) -> Self {
        Self {
            verifier,
            workspace_root,
            ctx,
            tx,
            rpc_id,
            expected_request_id,
            before_forward: None,
        }
    }

    #[must_use]
    pub(crate) fn with_before_forward(mut self, hook: BeforeForwardHook) -> Self {
        self.before_forward = Some(hook);
        self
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
        let canonical_digest = permit.canonical_digest().to_owned();
        let validated = verify_permit_and_synthesize_frame(
            permit,
            req,
            &self.ctx,
            &self.rpc_id,
            &self.expected_request_id,
            &self.verifier,
            self.workspace_root.as_deref(),
        )?;
        if let Some(hook) = &self.before_forward {
            hook(&canonical_digest)?;
        }
        self.tx
            .blocking_send(UpstreamMessage::GuardedToolCall(validated))
            .map_err(|_| anyhow::anyhow!("upstream child stdin channel closed"))?;

        Ok(())
    }
}

/// Compile-time guarded executor for HTTP JSON-RPC requests that emits a `ValidatedToolCall`
/// synthesized from the permit-validated `ToolRequest`.
#[cfg(feature = "http")]
pub struct ToolCallGateExecutor {
    verifier: Arc<RuntimePathVerifier>,
    workspace_root: Option<PathBuf>,
    ctx: PolicyContext,
    rpc_id: Value,
    expected_request_id: RequestId,
}

#[cfg(feature = "http")]
impl ToolCallGateExecutor {
    #[must_use]
    pub(crate) fn new(
        verifier: Arc<RuntimePathVerifier>,
        workspace_root: Option<PathBuf>,
        ctx: PolicyContext,
        rpc_id: Value,
        expected_request_id: RequestId,
    ) -> Self {
        Self {
            verifier,
            workspace_root,
            ctx,
            rpc_id,
            expected_request_id,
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
        verify_permit_and_synthesize_frame(
            permit,
            req,
            &self.ctx,
            &self.rpc_id,
            &self.expected_request_id,
            &self.verifier,
            self.workspace_root.as_deref(),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use agent_guard_core::{
        ActorContext, FixedClock, GuardedExecutor, PolicyContext, PolicyEngine, RequestId,
        ToolRequest,
    };
    use agent_guard_policies::ToolListRule;
    use serde_json::{Value, json};
    use tempfile::tempdir;

    use super::ForwardingExecutor;
    use crate::path_verify::RuntimePathVerifier;

    #[test]
    fn executor_synthesizes_exact_payload_and_rejects_mismatched_permit()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let ws = fs::canonicalize(dir.path())?;
        let file_a = ws.join("a.txt");
        let file_b = ws.join("b.txt");
        fs::write(&file_a, "a")?;
        fs::write(&file_b, "b")?;

        let rule = ToolListRule::new("tools", &["read_file".to_owned()], &[], &[], true)?;
        let engine = PolicyEngine::with_default_strategy(vec![Box::new(rule)]);
        let clock = FixedClock::new(1_000);
        let ctx =
            PolicyContext::new("local").with_workspace_root(ws.to_string_lossy().into_owned());
        let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(&ws))?);

        let req_a = ToolRequest::new(
            RequestId::new("req-a"),
            "read_file",
            json!({"path": file_a.to_string_lossy(), "z": 1, "a": 2}),
            ActorContext::new("agent"),
        );
        let req_b = ToolRequest::new(
            RequestId::new("req-b"),
            "read_file",
            json!({"path": file_b.to_string_lossy()}),
            ActorContext::new("agent"),
        );
        let req_a_diff_tool = ToolRequest::new(
            RequestId::new("req-a"),
            "write_file",
            json!({"path": file_a.to_string_lossy(), "z": 1, "a": 2}),
            ActorContext::new("agent"),
        );
        let req_a_reordered: ToolRequest = ToolRequest::new(
            RequestId::new("req-a"),
            "read_file",
            serde_json::from_str(&format!(r#"{{"a":2,"path":"{}","z":1}}"#, file_a.display()))?,
            ActorContext::new("agent"),
        );

        // 1. Permit for req_a cannot forward req_b.
        let permit_a1 = engine
            .evaluate(&req_a, &ctx, &clock)?
            .permit
            .ok_or("expected permit")?;
        let (tx1, mut rx1) = tokio::sync::mpsc::channel(4);
        let exec1 = ForwardingExecutor::new(
            Arc::clone(&verifier),
            Some(ws.clone()),
            ctx.clone(),
            tx1,
            json!(1),
            req_b.id.clone(),
        );
        assert!(exec1.execute(permit_a1, &req_b).is_err());
        assert!(rx1.try_recv().is_err());

        // 2. Same RequestId with different tool_name is rejected via digest mismatch.
        let permit_a2 = engine
            .evaluate(&req_a, &ctx, &clock)?
            .permit
            .ok_or("expected permit")?;
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(4);
        let exec2 = ForwardingExecutor::new(
            Arc::clone(&verifier),
            Some(ws.clone()),
            ctx.clone(),
            tx2,
            json!(2),
            req_a.id.clone(),
        );
        assert!(exec2.execute(permit_a2, &req_a_diff_tool).is_err());
        assert!(rx2.try_recv().is_err());

        // 3. Canonically equivalent JSON key orderings succeed and synthesize exact frame.
        let permit_a3 = engine
            .evaluate(&req_a, &ctx, &clock)?
            .permit
            .ok_or("expected permit")?;
        let (tx3, mut rx3) = tokio::sync::mpsc::channel(4);
        let exec3 = ForwardingExecutor::new(
            verifier,
            Some(ws),
            ctx,
            tx3,
            json!(3),
            req_a_reordered.id.clone(),
        );
        exec3.execute(permit_a3, &req_a_reordered)?;
        let msg = rx3.try_recv()?;
        let parsed: Value = serde_json::from_str(msg.raw_frame())?;
        assert_eq!(parsed.get("method"), Some(&json!("tools/call")));
        assert_eq!(
            parsed.get("params").and_then(|p| p.get("name")),
            Some(&json!("read_file"))
        );

        Ok(())
    }

    #[cfg(feature = "http")]
    #[test]
    fn http_gate_executor_synthesizes_exact_payload_and_rejects_mismatched_permit()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::ToolCallGateExecutor;

        let dir = tempdir()?;
        let ws = fs::canonicalize(dir.path())?;
        let file_a = ws.join("a.txt");
        let file_b = ws.join("b.txt");
        fs::write(&file_a, "a")?;
        fs::write(&file_b, "b")?;

        let rule = ToolListRule::new("tools", &["read_file".to_owned()], &[], &[], true)?;
        let engine = PolicyEngine::with_default_strategy(vec![Box::new(rule)]);
        let clock = FixedClock::new(1_000);
        let ctx =
            PolicyContext::new("local").with_workspace_root(ws.to_string_lossy().into_owned());
        let verifier = Arc::new(RuntimePathVerifier::new(std::slice::from_ref(&ws))?);

        let req_a = ToolRequest::new(
            RequestId::new("http-a"),
            "read_file",
            json!({"path": file_a.to_string_lossy(), "z": 1, "a": 2}),
            ActorContext::new("agent"),
        );
        let req_b = ToolRequest::new(
            RequestId::new("http-b"),
            "read_file",
            json!({"path": file_b.to_string_lossy()}),
            ActorContext::new("agent"),
        );
        let req_a_diff_args = ToolRequest::new(
            RequestId::new("http-a"),
            "read_file",
            json!({"path": file_b.to_string_lossy()}),
            ActorContext::new("agent"),
        );
        let req_a_reordered = ToolRequest::new(
            RequestId::new("http-a"),
            "read_file",
            serde_json::from_str(&format!(r#"{{"a":2,"path":"{}","z":1}}"#, file_a.display()))?,
            ActorContext::new("agent"),
        );

        let permit_a1 = engine
            .evaluate(&req_a, &ctx, &clock)?
            .permit
            .ok_or("expected permit")?;
        let exec1 = ToolCallGateExecutor::new(
            Arc::clone(&verifier),
            Some(ws.clone()),
            ctx.clone(),
            json!(10),
            req_b.id.clone(),
        );
        assert!(exec1.execute(permit_a1, &req_b).is_err());

        let permit_a2 = engine
            .evaluate(&req_a, &ctx, &clock)?
            .permit
            .ok_or("expected permit")?;
        let exec2 = ToolCallGateExecutor::new(
            Arc::clone(&verifier),
            Some(ws.clone()),
            ctx.clone(),
            json!(11),
            req_a.id.clone(),
        );
        assert!(exec2.execute(permit_a2, &req_a_diff_args).is_err());

        let permit_a3 = engine
            .evaluate(&req_a, &ctx, &clock)?
            .permit
            .ok_or("expected permit")?;
        let exec3 = ToolCallGateExecutor::new(
            verifier,
            Some(ws),
            ctx,
            json!(12),
            req_a_reordered.id.clone(),
        );
        let validated = exec3.execute(permit_a3, &req_a_reordered)?;
        let parsed: Value = serde_json::from_str(validated.raw_frame())?;
        assert_eq!(parsed.get("method"), Some(&json!("tools/call")));
        assert_eq!(
            parsed.get("params").and_then(|p| p.get("name")),
            Some(&json!("read_file"))
        );

        Ok(())
    }
}
