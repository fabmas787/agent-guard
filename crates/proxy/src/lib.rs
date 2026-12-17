pub mod approval;
pub mod clock;
pub mod executor;
#[cfg(feature = "http")]
pub mod http_rpc;
pub mod jsonrpc;
pub mod mcp_stdio;
pub mod path_verify;
pub mod pipeline;

pub use approval::{TerminalApprovalProvider, prompt_approval_with_io, sanitize_terminal_text};
pub use clock::SystemClock;
#[cfg(feature = "http")]
pub use executor::ToolCallGateExecutor;
pub use executor::{ForwardingExecutor, UpstreamMessage, ValidatedToolCall};
#[cfg(feature = "http")]
pub use http_rpc::{HttpProxyConfig, build_http_proxy_router, run_http_jsonrpc_proxy};
pub use mcp_stdio::{McpProxyConfig, run_mcp_stdio_proxy};
pub use path_verify::RuntimePathVerifier;
pub use pipeline::{GuardPipeline, PipelineOutcome};
