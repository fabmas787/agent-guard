pub mod approval;
pub mod approval_channel;
pub mod clock;
pub mod diagnostics;
pub mod executor;
pub mod fs_executor;
#[cfg(feature = "http")]
pub mod http_rpc;
pub mod jsonrpc;
pub mod mcp_stdio;
pub mod path_verify;
pub mod pipeline;

pub use approval::{
    TerminalApprovalProvider, format_redacted_arguments, prompt_approval_with_io,
    prompt_approval_with_options, sanitize_terminal_text,
};
pub use approval_channel::{
    ApprovalPreconditionStore, ApprovalPreview, DEFAULT_APPROVAL_TIMEOUT,
    DEFAULT_MAX_FINGERPRINT_BYTES, DEFAULT_MAX_PENDING_APPROVALS, DEFAULT_MAX_PREVIEW_BYTES,
    FileStateFingerprint, compute_file_state_fingerprint,
};
#[cfg(unix)]
pub use approval_channel::{
    ApprovalSocketClient, LocalSocketApprovalBroker, LocalSocketApprovalProvider,
};
pub use clock::SystemClock;
pub use diagnostics::{
    DoctorFinding, DoctorOptions, DoctorReport, DoctorSeverity, ExcludedTool, ExplainAssumptions,
    ExplainOptions, ExplainReport, format_doctor_report, format_explain_report, run_doctor,
    run_explain,
};
#[cfg(feature = "http")]
pub use executor::ToolCallGateExecutor;
pub use executor::{ForwardingExecutor, UpstreamMessage, ValidatedToolCall};
pub use fs_executor::{FailClosedPathExecutor, FsBoundaryMode, GuardedFsExecutor};
#[cfg(feature = "http")]
pub use http_rpc::{
    HttpProxyConfig, build_http_proxy_router, run_http_jsonrpc_proxy,
    run_http_jsonrpc_proxy_with_shutdown, validate_http_listener_security,
};
pub use mcp_stdio::{McpProxyConfig, run_mcp_stdio_proxy, run_mcp_stdio_proxy_with_shutdown};
pub use path_verify::RuntimePathVerifier;
pub use pipeline::{GuardPipeline, PipelineOutcome};
