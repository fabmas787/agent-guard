pub mod approval;
pub mod clock;
pub mod executor;
pub mod mcp_stdio;
pub mod path_verify;
pub mod pipeline;

pub use approval::{TerminalApprovalProvider, prompt_approval_with_io};
pub use clock::SystemClock;
pub use executor::{ForwardingExecutor, UpstreamMessage, ValidatedToolCall};
pub use mcp_stdio::{McpProxyConfig, run_mcp_stdio_proxy};
pub use path_verify::RuntimePathVerifier;
pub use pipeline::{GuardPipeline, PipelineOutcome};
