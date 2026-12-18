use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_guard_audit::{
    AuditSink, DEFAULT_MAX_AUDIT_RECORD_BYTES, JsonlAuditSink, RedactionConfig, ReplayEngine,
    ReplayOptions, export_redacted_jsonl, summarize_jsonl_file,
};
#[cfg(feature = "sqlite")]
use agent_guard_audit::{export_redacted_sqlite, summarize_sqlite_file};
use agent_guard_core::{
    ActorContext, ApprovalProvider, DecisionKind, EvaluationStrategy, FixedClock, PolicyContext,
    PolicyEngine, ReasonCode, RequestId, ToolRequest, approval_channel,
};
use agent_guard_policies::LocalTomlPolicySource;
use agent_guard_proxy::fs_executor::FsLimits;
use agent_guard_proxy::mcp_stdio::ToolsListFilterFn;
use agent_guard_proxy::{
    ApprovalPreconditionStore, DoctorOptions, ExplainOptions, FsBoundaryMode, GuardPipeline,
    McpProxyConfig, RuntimePathVerifier, SystemClock, TerminalApprovalProvider,
    format_doctor_report, format_explain_report, run_doctor, run_explain,
    run_mcp_stdio_proxy_with_shutdown,
};
#[cfg(unix)]
use agent_guard_proxy::{
    ApprovalSocketClient, LocalSocketApprovalBroker, LocalSocketApprovalProvider,
};
#[cfg(feature = "http")]
use agent_guard_proxy::{
    HttpProxyConfig, run_http_jsonrpc_proxy_with_shutdown, validate_http_listener_security,
};
use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use serde_json::json;
use tokio::io::{BufReader, stdin, stdout};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "agent-guard",
    version,
    about = "Deterministic execution proxy and guardrail engine for AI Agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, clap::Args)]
struct ProxyArgs {
    /// Path to the `policies.toml` file.
    #[arg(long)]
    policy: PathBuf,

    /// Path to the append-only JSONL audit log.
    #[arg(long)]
    audit: PathBuf,

    /// Workspace root used for resolving relative paths.
    #[arg(long)]
    workspace_root: Option<PathBuf>,

    /// Allowed filesystem root(s) verified at runtime path-check stage.
    #[arg(long = "allowed-root")]
    allowed_roots: Vec<PathBuf>,

    /// Additional reserved path(s) blocked from tool access.
    #[arg(long = "reserved-path")]
    reserved_paths: Vec<PathBuf>,

    /// Trust an external OS sandbox for path-sensitive tools instead of `GuardedFsExecutor`.
    #[arg(long, default_value_t = false)]
    external_fs_sandbox: bool,

    /// Path to HMAC key file (>=16 bytes) used for approval authentication and checkpoints.
    #[arg(long)]
    hmac_key_file: Option<PathBuf>,

    /// Path to external HMAC-signed audit checkpoint file (requires --hmac-key-file).
    #[arg(long)]
    checkpoint: Option<PathBuf>,

    /// Policy evaluation environment name.
    #[arg(long, default_value = "local")]
    environment: String,

    /// Actor / agent identifier recorded in traces.
    #[arg(long, default_value = "mcp-client")]
    agent_id: String,

    /// Prompt interactively on `/dev/tty` when a rule returns `RequireApproval`.
    #[arg(long, default_value_t = false)]
    interactive_approval: bool,

    /// Unix domain socket path for headless out-of-band operator approvals.
    #[arg(long)]
    approval_socket: Option<PathBuf>,

    /// Token file path for authenticating to `--approval-socket` (defaults to `<socket>.token`).
    #[arg(long)]
    approval_token_file: Option<PathBuf>,

    /// Timeout in seconds for pending out-of-band approvals.
    #[arg(long, default_value_t = 120)]
    approval_timeout_secs: u64,

    /// Maximum number of concurrent pending approvals in the approval queue.
    #[arg(long, default_value_t = 32)]
    approval_queue_limit: usize,

    /// Timeout in seconds for upstream forwarded MCP requests.
    #[arg(long, default_value_t = 120)]
    upstream_timeout_secs: u64,

    /// Filter `tools/list` responses to remove tools denied by policy.
    #[arg(long, default_value_t = false)]
    filter_tools_list: bool,

    /// Maximum bytes allowed per Strict FS read operation.
    #[arg(long)]
    fs_max_read_bytes: Option<u64>,

    /// Maximum bytes allowed per Strict FS write/append operation.
    #[arg(long)]
    fs_max_write_bytes: Option<u64>,

    /// Maximum directory traversal depth for Strict FS tree/search tools.
    #[arg(long)]
    fs_max_depth: Option<usize>,

    /// Maximum file count for `read_multiple_files`.
    #[arg(long)]
    fs_max_files: Option<usize>,

    /// Maximum entries/results returned by Strict FS listing/search tools.
    #[arg(long)]
    fs_max_results: Option<usize>,

    /// Call `sync_data()` on every audit entry append.
    #[arg(long, default_value_t = false)]
    fsync: bool,

    /// Use SQLite (`SqliteAuditSink`) instead of JSONL for the audit log.
    #[cfg(feature = "sqlite")]
    #[arg(long, default_value_t = false)]
    sqlite: bool,

    /// Child MCP server command and arguments (passed after `--`).
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[cfg(feature = "http")]
#[derive(Debug, clap::Args)]
struct ProxyHttpArgs {
    /// Path to the `policies.toml` file.
    #[arg(long)]
    policy: PathBuf,

    /// Path to the append-only audit log (JSONL, or SQLite with `--sqlite`).
    #[arg(long)]
    audit: PathBuf,

    /// Listen address for the HTTP JSON-RPC server.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,

    /// Upstream HTTP JSON-RPC endpoint URL.
    #[arg(long)]
    upstream: String,

    /// Workspace root used for resolving relative paths.
    #[arg(long)]
    workspace_root: Option<PathBuf>,

    /// Allowed filesystem root(s) verified at runtime path-check stage.
    #[arg(long = "allowed-root")]
    allowed_roots: Vec<PathBuf>,

    /// Additional reserved path(s) blocked from tool access.
    #[arg(long = "reserved-path")]
    reserved_paths: Vec<PathBuf>,

    /// Trust an external OS sandbox for path-sensitive tools instead of `GuardedFsExecutor`.
    #[arg(long, default_value_t = false)]
    external_fs_sandbox: bool,

    /// Path to HMAC key file (>=16 bytes) used for approval authentication and checkpoints.
    #[arg(long)]
    hmac_key_file: Option<PathBuf>,

    /// Path to external HMAC-signed audit checkpoint file (requires --hmac-key-file).
    #[arg(long)]
    checkpoint: Option<PathBuf>,

    /// Explicitly allow binding HTTP listener to a non-loopback address (requires bearer auth).
    #[arg(long, default_value_t = false)]
    allow_non_loopback: bool,

    /// Environment variable name holding the HTTP bearer authentication token.
    #[arg(long)]
    auth_token_env: Option<String>,

    /// File path containing the HTTP bearer authentication token.
    #[arg(long)]
    auth_token_file: Option<PathBuf>,

    /// Policy evaluation environment name.
    #[arg(long, default_value = "local")]
    environment: String,

    /// Actor / agent identifier recorded in traces.
    #[arg(long, default_value = "http-client")]
    agent_id: String,

    /// Prompt interactively on `/dev/tty` when a rule returns `RequireApproval`.
    #[arg(long, default_value_t = false)]
    interactive_approval: bool,

    /// Unix domain socket path for headless out-of-band operator approvals.
    #[arg(long)]
    approval_socket: Option<PathBuf>,

    /// Token file path for authenticating to `--approval-socket` (defaults to `<socket>.token`).
    #[arg(long)]
    approval_token_file: Option<PathBuf>,

    /// Timeout in seconds for pending out-of-band approvals.
    #[arg(long, default_value_t = 120)]
    approval_timeout_secs: u64,

    /// Maximum number of concurrent pending approvals in the approval queue.
    #[arg(long, default_value_t = 32)]
    approval_queue_limit: usize,

    /// Timeout in seconds for upstream HTTP requests.
    #[arg(long, default_value_t = 120)]
    upstream_timeout_secs: u64,

    /// Maximum bytes allowed per Strict FS read operation.
    #[arg(long)]
    fs_max_read_bytes: Option<u64>,

    /// Maximum bytes allowed per Strict FS write/append operation.
    #[arg(long)]
    fs_max_write_bytes: Option<u64>,

    /// Maximum directory traversal depth for Strict FS tree/search tools.
    #[arg(long)]
    fs_max_depth: Option<usize>,

    /// Maximum file count for `read_multiple_files`.
    #[arg(long)]
    fs_max_files: Option<usize>,

    /// Maximum entries/results returned by Strict FS listing/search tools.
    #[arg(long)]
    fs_max_results: Option<usize>,

    /// Call `sync_data()` on every audit entry append.
    #[arg(long, default_value_t = false)]
    fsync: bool,

    /// Use SQLite (`SqliteAuditSink`) instead of JSONL for the audit log.
    #[cfg(feature = "sqlite")]
    #[arg(long, default_value_t = false)]
    sqlite: bool,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the MCP STDIO proxy gating `tools/call` requests against a policy file.
    Proxy(Box<ProxyArgs>),

    /// Start the HTTP JSON-RPC 2.0 proxy gating `tools/call` requests against a policy file.
    #[cfg(feature = "http")]
    ProxyHttp(Box<ProxyHttpArgs>),

    /// Verify and deterministically replay a JSONL (or SQLite with `--sqlite`) audit log against a policy file.
    Replay {
        /// Path to the `policies.toml` file.
        #[arg(long)]
        policy: PathBuf,

        /// Path to the audit log to verify and replay.
        #[arg(long)]
        audit: PathBuf,

        /// Replay a SQLite audit database instead of a JSONL file.
        #[cfg(feature = "sqlite")]
        #[arg(long, default_value_t = false)]
        sqlite: bool,

        /// Emit machine-readable JSON report.
        #[arg(long, default_value_t = false)]
        json: bool,

        /// Path to HMAC key file (>=16 bytes) for verifying approval evidence and checkpoints.
        #[arg(long)]
        hmac_key_file: Option<PathBuf>,

        /// Path to external HMAC-signed audit checkpoint file (requires --hmac-key-file).
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },

    /// Run static and policy-level diagnostics without spawning any child process.
    Doctor {
        /// Path to the `policies.toml` file.
        #[arg(long)]
        policy: PathBuf,

        /// Workspace root used for control-file exposure checks.
        #[arg(long)]
        workspace_root: Option<PathBuf>,

        /// Allowed filesystem root(s).
        #[arg(long = "allowed-root")]
        allowed_roots: Vec<PathBuf>,

        /// Whether `--external-fs-sandbox` will be enabled at runtime.
        #[arg(long, default_value_t = false)]
        external_fs_sandbox: bool,

        /// Whether `--interactive-approval` will be enabled at runtime.
        #[arg(long, default_value_t = false)]
        interactive_approval: bool,

        /// Approval socket path configured at runtime.
        #[arg(long)]
        approval_socket: Option<PathBuf>,

        /// Optional JSON string or path to a `tools/list` JSON file to inspect.
        #[arg(long = "tools", alias = "tools-json")]
        tools_json: Option<String>,

        /// Path to HMAC key file (>=16 bytes) used at runtime (suppresses ephemeral key warning).
        #[arg(long)]
        hmac_key_file: Option<PathBuf>,

        /// Additional control file path(s) to check for exposure inside allowed roots.
        #[arg(long = "control-file")]
        control_files: Vec<PathBuf>,

        /// Emit machine-readable JSON report.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Simulate policy evaluation of a single request with zero side effects and zero audit writes.
    Explain {
        /// Path to the `policies.toml` file.
        #[arg(long)]
        policy: PathBuf,

        /// JSON request payload (or path to a JSON file).
        #[arg(long)]
        request: String,

        /// Policy evaluation environment name.
        #[arg(long, default_value = "local")]
        environment: String,

        /// Workspace root used for resolving relative paths in simulation.
        #[arg(long)]
        workspace_root: Option<PathBuf>,

        /// Actor / agent identifier.
        #[arg(long, default_value = "explain-agent")]
        agent_id: String,

        /// Deterministic timestamp in nanoseconds for simulation.
        #[arg(long, default_value_t = 0)]
        timestamp_ns: i64,

        /// Whether `--external-fs-sandbox` is assumed.
        #[arg(long, default_value_t = false)]
        external_fs_sandbox: bool,

        /// Whether `--interactive-approval` is assumed.
        #[arg(long, default_value_t = false)]
        interactive_approval: bool,

        /// Approval socket path assumed for channel reporting.
        #[arg(long)]
        approval_socket: Option<PathBuf>,

        /// Emit machine-readable JSON report.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Manage pending out-of-band approvals via a running proxy's `--approval-socket`.
    Approvals {
        #[command(subcommand)]
        action: ApprovalsAction,
    },

    /// Inspect and export audit logs safely.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
}

#[derive(Debug, Subcommand)]
enum ApprovalsAction {
    /// List pending approval requests.
    List {
        /// Path to the proxy's approval Unix domain socket.
        #[arg(long)]
        socket: PathBuf,

        /// Path to the approval token file (defaults to `<socket>.token`).
        #[arg(long)]
        token_file: Option<PathBuf>,

        /// Emit machine-readable JSON array.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Approve a pending request once.
    Approve {
        /// Path to the proxy's approval Unix domain socket.
        #[arg(long)]
        socket: PathBuf,

        /// Path to the approval token file (defaults to `<socket>.token`).
        #[arg(long)]
        token_file: Option<PathBuf>,

        /// Request ID to approve.
        #[arg(long = "request-id", alias = "id")]
        request_id: String,

        /// Approver identity recorded in the receipt.
        #[arg(long, default_value = "operator")]
        approver: String,
    },
    /// Deny a pending request.
    Deny {
        /// Path to the proxy's approval Unix domain socket.
        #[arg(long)]
        socket: PathBuf,

        /// Path to the approval token file (defaults to `<socket>.token`).
        #[arg(long)]
        token_file: Option<PathBuf>,

        /// Request ID to deny.
        #[arg(long = "request-id", alias = "id")]
        request_id: String,

        /// Approver identity recorded in the denial.
        #[arg(long, default_value = "operator")]
        approver: String,

        /// Optional denial reason.
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AuditAction {
    /// Verify the audit chain and export a secret-redacted diagnostic copy.
    Export {
        /// Path to the audit log.
        #[arg(long)]
        audit: PathBuf,

        /// Output file path (writes to stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,

        /// Emit a single JSON document instead of JSONL lines.
        #[arg(long, default_value_t = false)]
        json: bool,

        /// Allow overwriting an existing non-audit output file.
        #[arg(long, default_value_t = false)]
        overwrite: bool,

        /// Read a SQLite audit database instead of a JSONL file.
        #[cfg(feature = "sqlite")]
        #[arg(long, default_value_t = false)]
        sqlite: bool,
    },
    /// Verify the audit chain and summarize operations, decisions, and execution outcomes.
    Summary {
        /// Path to the audit log.
        #[arg(long)]
        audit: PathBuf,

        /// Emit machine-readable JSON summary.
        #[arg(long, default_value_t = false)]
        json: bool,

        /// Read a SQLite audit database instead of a JSONL file.
        #[cfg(feature = "sqlite")]
        #[arg(long, default_value_t = false)]
        sqlite: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Logging must always go to stderr so MCP STDIO stdout remains clean JSON-RPC.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Proxy(args) => {
            let ProxyArgs {
                policy,
                audit,
                workspace_root,
                allowed_roots,
                reserved_paths,
                environment,
                agent_id,
                interactive_approval,
                approval_socket,
                approval_token_file,
                approval_timeout_secs,
                approval_queue_limit,
                upstream_timeout_secs,
                filter_tools_list,
                fs_max_read_bytes,
                fs_max_write_bytes,
                fs_max_depth,
                fs_max_files,
                fs_max_results,
                fsync,
                external_fs_sandbox,
                hmac_key_file,
                checkpoint,
                #[cfg(feature = "sqlite")]
                sqlite,
                command,
            } = *args;
            let Some((child_cmd, child_args)) = command.split_first() else {
                bail!("missing child MCP server command after `--`");
            };
            let shutdown = ShutdownSignal::install();

            let runtime = build_proxy_runtime(ProxyRuntimeParams {
                policy: &policy,
                audit: &audit,
                workspace_root,
                allowed_roots,
                extra_reserved_paths: reserved_paths,
                auth_token_file: None,
                interactive_approval,
                approval_socket,
                approval_token_file,
                approval_timeout_secs,
                approval_queue_limit,
                fsync,
                hmac_key_file,
                checkpoint,
                #[cfg(feature = "sqlite")]
                sqlite,
            })?;

            let tools_list_filter = if filter_tools_list {
                Some(build_tools_list_filter(&policy, &environment, &agent_id)?)
            } else {
                None
            };

            let config = McpProxyConfig {
                workspace_root: runtime.workspace_root.clone(),
                environment,
                agent_id,
                fs_boundary: if external_fs_sandbox {
                    FsBoundaryMode::ExternalSandbox
                } else {
                    FsBoundaryMode::Strict
                },
                session_id: None,
                fs_limits: build_fs_limits(
                    fs_max_read_bytes,
                    fs_max_write_bytes,
                    fs_max_depth,
                    fs_max_files,
                    fs_max_results,
                ),
                upstream_timeout_secs,
                max_pending_requests: 1024,
                filter_tools_list,
                #[cfg(unix)]
                approval_broker: runtime.approval_broker.clone(),
                precondition_store: runtime.precondition_store.clone(),
                tools_list_filter,
            };

            let proxy_res = run_mcp_stdio_proxy_with_shutdown(
                BufReader::new(stdin()),
                stdout(),
                child_cmd,
                child_args,
                runtime.pipeline.clone(),
                runtime.verifier.clone(),
                config,
                shutdown.recv(),
            )
            .await;
            drop(runtime);
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            // Exit immediately after dropping runtime so an idle blocking read on
            // `tokio::io::stdin()` cannot hang runtime shutdown when the client keeps stdin open.
            match proxy_res {
                Ok(()) => std::process::exit(0),
                Err(err) => {
                    eprintln!("Error: {err:?}");
                    std::process::exit(1);
                }
            }
        }
        #[cfg(feature = "http")]
        Commands::ProxyHttp(args) => {
            let ProxyHttpArgs {
                policy,
                audit,
                listen,
                upstream,
                workspace_root,
                allowed_roots,
                reserved_paths,
                external_fs_sandbox,
                allow_non_loopback,
                auth_token_env,
                auth_token_file,
                hmac_key_file,
                checkpoint,
                environment,
                agent_id,
                interactive_approval,
                approval_socket,
                approval_token_file,
                approval_timeout_secs,
                approval_queue_limit,
                upstream_timeout_secs,
                fs_max_read_bytes,
                fs_max_write_bytes,
                fs_max_depth,
                fs_max_files,
                fs_max_results,
                fsync,
                #[cfg(feature = "sqlite")]
                sqlite,
            } = *args;
            let shutdown = ShutdownSignal::install();
            let runtime = build_proxy_runtime(ProxyRuntimeParams {
                policy: &policy,
                audit: &audit,
                workspace_root,
                allowed_roots,
                extra_reserved_paths: reserved_paths,
                auth_token_file: auth_token_file.clone(),
                interactive_approval,
                approval_socket,
                approval_token_file,
                approval_timeout_secs,
                approval_queue_limit,
                fsync,
                hmac_key_file,
                checkpoint,
                #[cfg(feature = "sqlite")]
                sqlite,
            })?;

            let auth_bearer_token = resolve_auth_token(auth_token_env, auth_token_file)?;
            let mut config = HttpProxyConfig::new(upstream);
            config.workspace_root = runtime.workspace_root.clone();
            config.environment = environment;
            config.agent_id = agent_id;
            config.upstream_timeout_secs = upstream_timeout_secs;
            config.fs_boundary = if external_fs_sandbox {
                FsBoundaryMode::ExternalSandbox
            } else {
                FsBoundaryMode::Strict
            };
            config.allow_non_loopback = allow_non_loopback;
            config.auth_bearer_token = auth_bearer_token;
            config.fs_limits = build_fs_limits(
                fs_max_read_bytes,
                fs_max_write_bytes,
                fs_max_depth,
                fs_max_files,
                fs_max_results,
            );
            config.precondition_store = runtime.precondition_store.clone();

            if let Ok(parsed_addr) = listen.parse::<std::net::SocketAddr>() {
                validate_http_listener_security(parsed_addr, &config)?;
            }

            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .with_context(|| format!("failed to bind HTTP proxy on `{listen}`"))?;
            #[cfg(unix)]
            let broker_for_shutdown = runtime.approval_broker.clone();
            let shutdown_fut = async move {
                shutdown.recv().await;
                #[cfg(unix)]
                if let Some(broker) = broker_for_shutdown {
                    broker.shutdown();
                }
            };
            run_http_jsonrpc_proxy_with_shutdown(
                listener,
                runtime.pipeline.clone(),
                runtime.verifier.clone(),
                config,
                shutdown_fut,
            )
            .await?;
            drop(runtime);
        }
        Commands::Replay {
            policy,
            audit,
            #[cfg(feature = "sqlite")]
            sqlite,
            json: json_output,
            hmac_key_file,
            checkpoint,
        } => {
            let hmac_key = match hmac_key_file {
                Some(path) => Some(read_hmac_key_file(&path)?),
                None => None,
            };
            let checkpoint_opt = match (checkpoint, &hmac_key) {
                (Some(cp_path), Some(key)) => {
                    ensure_distinct_checkpoint_path(&audit, &cp_path)?;
                    Some((cp_path, key.clone()))
                }
                (Some(_), None) => {
                    bail!("--checkpoint requires --hmac-key-file");
                }
                (None, _) => None,
            };
            let source = LocalTomlPolicySource::from_file(&policy)
                .with_context(|| format!("failed to load policy `{}`", policy.display()))?;
            let mut engine =
                PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
            if let Some(key) = hmac_key {
                let (_, verifier) = approval_channel(key)?;
                engine = engine.with_approval_verifier(verifier);
            }
            let options = ReplayOptions {
                max_record_bytes: DEFAULT_MAX_AUDIT_RECORD_BYTES,
                checkpoint: checkpoint_opt,
            };
            #[cfg(feature = "sqlite")]
            let report = if sqlite {
                ReplayEngine::replay_sqlite_file_with_options(&engine, &audit, &options)?
            } else {
                ReplayEngine::replay_jsonl_file_with_options(&engine, &audit, &options)?
            };
            #[cfg(not(feature = "sqlite"))]
            let report = ReplayEngine::replay_jsonl_file_with_options(&engine, &audit, &options)?;

            if json_output {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Replay complete: total={}, matched={}, drifts={}",
                    report.total_entries,
                    report.matched,
                    report.drifts.len()
                );
            }

            if !report.is_clean() {
                bail!("replay detected {} policy drift(s)", report.drifts.len());
            }
        }
        Commands::Doctor {
            policy,
            workspace_root,
            allowed_roots,
            external_fs_sandbox,
            interactive_approval,
            approval_socket,
            tools_json,
            hmac_key_file,
            control_files,
            json: json_output,
        } => {
            let resolved_tools_json = match tools_json {
                Some(raw_or_path) => {
                    let as_path = Path::new(&raw_or_path);
                    if as_path.is_file() {
                        Some(std::fs::read_to_string(as_path).with_context(|| {
                            format!("failed to read --tools-json file `{}`", as_path.display())
                        })?)
                    } else {
                        Some(raw_or_path)
                    }
                }
                None => None,
            };

            let report = run_doctor(&DoctorOptions {
                policy_path: policy,
                workspace_root,
                allowed_roots,
                external_fs_sandbox,
                interactive_approval,
                approval_socket,
                hmac_key_file,
                tools_json: resolved_tools_json,
                control_files,
            })?;

            if json_output {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_doctor_report(&report));
            }

            if report.has_errors {
                bail!("doctor reported one or more errors");
            }
        }
        Commands::Explain {
            policy,
            request,
            environment,
            workspace_root,
            agent_id,
            timestamp_ns,
            external_fs_sandbox,
            interactive_approval,
            approval_socket,
            json: json_output,
        } => {
            let request_json = if request.trim_start().starts_with('{') {
                request
            } else {
                let as_path = Path::new(&request);
                if as_path.is_file() {
                    std::fs::read_to_string(as_path).with_context(|| {
                        format!("failed to read --request file `{}`", as_path.display())
                    })?
                } else {
                    request
                }
            };

            let report = run_explain(&ExplainOptions {
                policy_path: policy,
                request_json,
                environment,
                workspace_root,
                agent_id,
                timestamp_ns,
                external_fs_sandbox,
                interactive_approval,
                approval_socket,
            })?;

            if json_output {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_explain_report(&report));
            }
        }
        Commands::Approvals { action } => {
            #[cfg(not(unix))]
            {
                let _ = action;
                bail!("`approvals` subcommand requires a Unix platform");
            }
            #[cfg(unix)]
            match action {
                ApprovalsAction::List {
                    socket,
                    token_file,
                    json: json_output,
                } => {
                    let tok = token_file.unwrap_or_else(|| default_approval_token_path(&socket));
                    let client = ApprovalSocketClient::new(socket, tok);
                    let pending = client.list()?;
                    if json_output {
                        println!("{}", serde_json::to_string_pretty(&pending)?);
                    } else if pending.is_empty() {
                        println!("No pending approvals.");
                    } else {
                        for item in pending {
                            println!(
                                "{}  tool={}  paths={:?}  reason={}",
                                item.request_id, item.tool_name, item.paths, item.reason
                            );
                        }
                    }
                }
                ApprovalsAction::Approve {
                    socket,
                    token_file,
                    request_id,
                    approver,
                } => {
                    let tok = token_file.unwrap_or_else(|| default_approval_token_path(&socket));
                    let client = ApprovalSocketClient::new(socket, tok);
                    client.approve(&request_id, &approver)?;
                    println!("Approved `{request_id}` as `{approver}`.");
                }
                ApprovalsAction::Deny {
                    socket,
                    token_file,
                    request_id,
                    approver,
                    reason,
                } => {
                    let tok = token_file.unwrap_or_else(|| default_approval_token_path(&socket));
                    let client = ApprovalSocketClient::new(socket, tok);
                    client.deny(&request_id, &approver, reason.as_deref())?;
                    println!("Denied `{request_id}` as `{approver}`.");
                }
            }
        }
        Commands::Audit { action } => match action {
            AuditAction::Export {
                audit,
                out,
                json: as_json_document,
                overwrite,
                #[cfg(feature = "sqlite")]
                sqlite,
            } => {
                if let Some(out_path) = &out {
                    ensure_safe_export_target(&audit, out_path, overwrite)?;
                }

                let cfg = RedactionConfig::default();
                let mut buf = Vec::new();
                #[cfg(feature = "sqlite")]
                if sqlite {
                    export_redacted_sqlite(&audit, &mut buf, &cfg, as_json_document)?;
                } else {
                    export_redacted_jsonl(&audit, &mut buf, &cfg, as_json_document)?;
                }
                #[cfg(not(feature = "sqlite"))]
                export_redacted_jsonl(&audit, &mut buf, &cfg, as_json_document)?;

                if let Some(out_path) = out {
                    ensure_safe_export_target(&audit, &out_path, overwrite)?;
                    write_export_atomically(&out_path, &buf, overwrite)?;
                } else {
                    let mut out_handle = std::io::stdout().lock();
                    out_handle.write_all(&buf)?;
                    out_handle.flush()?;
                }
            }
            AuditAction::Summary {
                audit,
                json: json_output,
                #[cfg(feature = "sqlite")]
                sqlite,
            } => {
                #[cfg(feature = "sqlite")]
                let summary = if sqlite {
                    summarize_sqlite_file(&audit)?
                } else {
                    summarize_jsonl_file(&audit)?
                };
                #[cfg(not(feature = "sqlite"))]
                let summary = summarize_jsonl_file(&audit)?;

                if json_output {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    println!(
                        "Audit summary: events={} (auth={}, outcome={}), operations={}, legacy_without_outcome={}",
                        summary.total_events,
                        summary.authorization_events,
                        summary.outcome_events,
                        summary.total_operations,
                        summary.legacy_operations_without_outcome
                    );
                    println!("  decisions: {:?}", summary.by_decision);
                    println!("  outcomes: {:?}", summary.by_outcome);
                    println!("  tools: {:?}", summary.by_tool);
                }
            }
        },
    }

    Ok(())
}

struct ShutdownSignal {
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignal {
    fn install() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let sigterm = match signal(SignalKind::terminate()) {
                Ok(s) => Some(s),
                Err(err) => {
                    tracing::warn!("failed to install SIGTERM handler: {err}");
                    None
                }
            };
            let sigint = match signal(SignalKind::interrupt()) {
                Ok(s) => Some(s),
                Err(err) => {
                    tracing::warn!("failed to install SIGINT handler: {err}");
                    None
                }
            };
            Self { sigterm, sigint }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    async fn recv(self) {
        #[cfg(unix)]
        {
            let Self { sigterm, sigint } = self;
            match (sigterm, sigint) {
                (Some(mut term), Some(mut intr)) => {
                    tokio::select! {
                        _ = term.recv() => {
                            tracing::info!(signal = "SIGTERM", "received shutdown signal");
                        }
                        _ = intr.recv() => {
                            tracing::info!(signal = "SIGINT", "received shutdown signal");
                        }
                    }
                }
                (Some(mut term), None) => {
                    let _ = term.recv().await;
                    tracing::info!(signal = "SIGTERM", "received shutdown signal");
                }
                (None, Some(mut intr)) => {
                    let _ = intr.recv().await;
                    tracing::info!(signal = "SIGINT", "received shutdown signal");
                }
                (None, None) => {
                    if let Err(err) = tokio::signal::ctrl_c().await {
                        tracing::warn!("failed waiting for ctrl_c shutdown signal: {err}");
                    } else {
                        tracing::info!(signal = "ctrl_c", "received shutdown signal");
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            if let Err(err) = tokio::signal::ctrl_c().await {
                tracing::warn!("failed waiting for ctrl_c shutdown signal: {err}");
            } else {
                tracing::info!(signal = "ctrl_c", "received shutdown signal");
            }
        }
    }
}

fn default_approval_token_path(socket: &Path) -> PathBuf {
    PathBuf::from(format!("{}.token", socket.display()))
}

fn build_fs_limits(
    max_read_bytes: Option<u64>,
    max_write_bytes: Option<u64>,
    max_depth: Option<usize>,
    max_files: Option<usize>,
    max_results: Option<usize>,
) -> FsLimits {
    let mut limits = FsLimits::default();
    if let Some(v) = max_read_bytes {
        limits.max_read_bytes = v;
    }
    if let Some(v) = max_write_bytes {
        limits.max_write_bytes = v;
    }
    if let Some(v) = max_depth {
        limits.max_depth = v;
    }
    if let Some(v) = max_files {
        limits.max_multi_files = v;
    }
    if let Some(v) = max_results {
        limits.max_entries = v;
        limits.max_results = v;
    }
    limits
}

fn build_tools_list_filter(
    policy_path: &Path,
    environment: &str,
    agent_id: &str,
) -> anyhow::Result<ToolsListFilterFn> {
    let source = LocalTomlPolicySource::from_file(policy_path)
        .with_context(|| format!("failed to load policy `{}`", policy_path.display()))?;
    let engine = Mutex::new(PolicyEngine::from_source(
        &source,
        EvaluationStrategy::ShortCircuitOnDeny,
    )?);
    let env = environment.to_owned();
    let agent = agent_id.to_owned();

    Ok(Arc::new(move |tool_name: &str| {
        let Ok(guard) = engine.lock() else {
            return false;
        };
        let req = ToolRequest::new(
            RequestId::new("tools-list-filter"),
            tool_name,
            json!({}),
            ActorContext::new(agent.clone()),
        );
        let ctx = PolicyContext::new(env.clone());
        let clock = FixedClock::new(0);
        match guard.evaluate(&req, &ctx, &clock) {
            Ok(outcome) => {
                let is_tool_list_denied = outcome.decision.kind == DecisionKind::Deny
                    && matches!(
                        outcome.decision.reason_code,
                        ReasonCode::DeniedByRule | ReasonCode::DefaultDenyNoMatchingRule
                    );
                !is_tool_list_denied
            }
            Err(_) => false,
        }
    }))
}

struct ProxyRuntimeParams<'a> {
    policy: &'a Path,
    audit: &'a Path,
    workspace_root: Option<PathBuf>,
    allowed_roots: Vec<PathBuf>,
    extra_reserved_paths: Vec<PathBuf>,
    auth_token_file: Option<PathBuf>,
    interactive_approval: bool,
    approval_socket: Option<PathBuf>,
    approval_token_file: Option<PathBuf>,
    approval_timeout_secs: u64,
    approval_queue_limit: usize,
    fsync: bool,
    hmac_key_file: Option<PathBuf>,
    checkpoint: Option<PathBuf>,
    #[cfg(feature = "sqlite")]
    sqlite: bool,
}

struct ProxyRuntime {
    pipeline: Arc<GuardPipeline>,
    verifier: Arc<RuntimePathVerifier>,
    workspace_root: Option<PathBuf>,
    #[cfg(unix)]
    approval_broker: Option<Arc<LocalSocketApprovalBroker>>,
    precondition_store: Option<Arc<ApprovalPreconditionStore>>,
}

fn build_proxy_runtime(params: ProxyRuntimeParams<'_>) -> anyhow::Result<ProxyRuntime> {
    let workspace_root = match params.workspace_root {
        Some(ws) => Some(std::fs::canonicalize(&ws).with_context(|| {
            format!("failed to canonicalize workspace_root `{}`", ws.display())
        })?),
        None => None,
    };

    let source = LocalTomlPolicySource::from_file(params.policy)
        .with_context(|| format!("failed to load policy `{}`", params.policy.display()))?;

    let mut allowed_roots = params.allowed_roots;
    if allowed_roots.is_empty() {
        let policy_roots = source.runtime_allowed_roots();
        if !policy_roots.is_empty() {
            allowed_roots = policy_roots.into_iter().map(PathBuf::from).collect();
        } else if let Some(ws) = &workspace_root {
            allowed_roots.push(ws.clone());
        }
    }

    if source.has_path_traversal_rules() && allowed_roots.is_empty() {
        bail!(
            "policy defines path_traversal rules, but neither --allowed-root, policy allowed_roots, nor --workspace-root is configured"
        );
    }

    if params.interactive_approval && params.approval_socket.is_some() {
        bail!("specify at most one of --interactive-approval or --approval-socket");
    }

    let hmac_key = match &params.hmac_key_file {
        Some(path) => Some(read_hmac_key_file(path)?),
        None => None,
    };
    let checkpoint_cfg = match (&params.checkpoint, &hmac_key) {
        (Some(cp_path), Some(key)) => {
            ensure_distinct_checkpoint_path(params.audit, cp_path)?;
            Some((cp_path.clone(), key.clone()))
        }
        (Some(_), None) => bail!("--checkpoint requires --hmac-key-file"),
        (None, _) => None,
    };

    let mut reserved_paths = vec![params.policy.to_path_buf(), params.audit.to_path_buf()];
    if let Some(cp) = &params.checkpoint {
        reserved_paths.push(cp.clone());
    }
    if let Some(hk) = &params.hmac_key_file {
        reserved_paths.push(hk.clone());
    }
    if let Some(af) = &params.auth_token_file {
        reserved_paths.push(af.clone());
    }
    if let Some(sock) = &params.approval_socket {
        reserved_paths.push(sock.clone());
        let tok = params
            .approval_token_file
            .clone()
            .unwrap_or_else(|| default_approval_token_path(sock));
        reserved_paths.push(tok);
    } else if let Some(tok) = &params.approval_token_file {
        reserved_paths.push(tok.clone());
    }
    reserved_paths.extend(params.extra_reserved_paths);

    let mut engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let sink = open_audit_sink(
        params.audit,
        params.fsync,
        checkpoint_cfg,
        #[cfg(feature = "sqlite")]
        params.sqlite,
    )?;
    let clock = Arc::new(SystemClock::new());

    #[cfg(unix)]
    let mut approval_broker: Option<Arc<LocalSocketApprovalBroker>> = None;
    let mut precondition_store: Option<Arc<ApprovalPreconditionStore>> = None;

    if (params.interactive_approval || params.approval_socket.is_some()) && hmac_key.is_none() {
        eprintln!(
            "[agent-guard] WARNING: running with an ephemeral approval HMAC key (--hmac-key-file not provided); approved traces will not be verifiable by `agent-guard replay` in another process. Pass --hmac-key-file <PATH> for reproducible approval replay."
        );
    }

    let approval_provider: Arc<dyn ApprovalProvider> = if params.interactive_approval {
        let key_bytes = match hmac_key {
            Some(k) => k,
            None => read_random_hmac_key()?,
        };
        let (signer, verifier) = approval_channel(key_bytes)?;
        engine = engine.with_approval_verifier(verifier);
        Arc::new(TerminalApprovalProvider::tty("local-operator", signer))
    } else if let Some(sock_path) = params.approval_socket {
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            bail!("--approval-socket is only supported on Unix platforms");
        }
        #[cfg(unix)]
        {
            let tok_path = params
                .approval_token_file
                .unwrap_or_else(|| default_approval_token_path(&sock_path));
            let broker = Arc::new(LocalSocketApprovalBroker::start(
                &sock_path,
                &tok_path,
                params.approval_queue_limit,
            )?);
            let store = ApprovalPreconditionStore::default();
            let key_bytes = match hmac_key {
                Some(k) => k,
                None => read_random_hmac_key()?,
            };
            let (signer, verifier) = approval_channel(key_bytes)?;
            engine = engine.with_approval_verifier(verifier);
            let provider = LocalSocketApprovalProvider::new(Arc::clone(&broker), signer)
                .with_timeout(Duration::from_secs(params.approval_timeout_secs.max(1)))
                .with_precondition_store(store.clone());
            approval_broker = Some(broker);
            precondition_store = Some(Arc::new(store));
            Arc::new(provider)
        }
    } else {
        if let Some(key) = hmac_key {
            let (_, verifier) = approval_channel(key)?;
            engine = engine.with_approval_verifier(verifier);
        }
        Arc::new(TerminalApprovalProvider::non_interactive())
    };

    let (path_tool_patterns, path_fields) = source.runtime_path_scope();
    let path_specs = source.runtime_path_specs();
    let verifier = Arc::new(
        RuntimePathVerifier::new(&allowed_roots)?
            .with_tool_patterns(&path_tool_patterns)?
            .with_path_fields(path_fields)
            .with_max_decode_passes(source.runtime_max_decode_passes())
            .with_rule_specs(&path_specs)?
            .with_reserved_paths(&reserved_paths, true)?,
    );

    #[cfg(feature = "sqlite")]
    if params.sqlite {
        ReplayEngine::hydrate_engine_from_sqlite(
            &engine,
            params.audit,
            DEFAULT_MAX_AUDIT_RECORD_BYTES,
        )
        .with_context(|| {
            format!(
                "failed to hydrate policy engine from SQLite audit DB `{}`",
                params.audit.display()
            )
        })?;
    } else {
        ReplayEngine::hydrate_engine_from_jsonl(
            &engine,
            params.audit,
            DEFAULT_MAX_AUDIT_RECORD_BYTES,
        )
        .with_context(|| {
            format!(
                "failed to hydrate policy engine from JSONL audit log `{}`",
                params.audit.display()
            )
        })?;
    }
    #[cfg(not(feature = "sqlite"))]
    ReplayEngine::hydrate_engine_from_jsonl(&engine, params.audit, DEFAULT_MAX_AUDIT_RECORD_BYTES)
        .with_context(|| {
            format!(
                "failed to hydrate policy engine from JSONL audit log `{}`",
                params.audit.display()
            )
        })?;

    let pipeline = Arc::new(GuardPipeline::new(
        engine,
        sink,
        clock,
        Some(approval_provider),
    ));

    Ok(ProxyRuntime {
        pipeline,
        verifier,
        workspace_root,
        #[cfg(unix)]
        approval_broker,
        precondition_store,
    })
}

fn read_random_hmac_key() -> anyhow::Result<Vec<u8>> {
    let mut secret = [0u8; 32];
    let mut urandom = std::fs::File::open("/dev/urandom")
        .context("failed to open /dev/urandom for approval HMAC key")?;
    urandom
        .read_exact(&mut secret)
        .context("failed to read /dev/urandom for approval HMAC key")?;
    Ok(secret.to_vec())
}

#[cfg(feature = "http")]
fn resolve_auth_token(
    env_var: Option<String>,
    file_path: Option<PathBuf>,
) -> anyhow::Result<Option<String>> {
    match (env_var, file_path) {
        (Some(_), Some(_)) => bail!("specify at most one of --auth-token-env or --auth-token-file"),
        (Some(var), None) => {
            let val = std::env::var(&var).with_context(|| {
                format!("missing environment variable `{var}` for --auth-token-env")
            })?;
            let trimmed = val.trim().to_owned();
            if trimmed.is_empty() {
                bail!("HTTP bearer token in `{var}` must not be empty");
            }
            Ok(Some(trimmed))
        }
        (None, Some(path)) => {
            let raw = std::fs::read_to_string(&path).with_context(|| {
                format!("failed to read --auth-token-file `{}`", path.display())
            })?;
            let trimmed = raw.trim().to_owned();
            if trimmed.is_empty() {
                bail!(
                    "HTTP bearer token file `{}` must not be empty",
                    path.display()
                );
            }
            Ok(Some(trimmed))
        }
        (None, None) => Ok(None),
    }
}

fn read_hmac_key_file(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("failed to read --hmac-key-file `{}`", path.display()))?;
    if bytes.len() < agent_guard_core::MIN_HMAC_KEY_BYTES {
        bail!(
            "HMAC key file `{}` must be at least {} bytes",
            path.display(),
            agent_guard_core::MIN_HMAC_KEY_BYTES
        );
    }
    Ok(bytes)
}

fn ensure_distinct_checkpoint_path(
    audit: &std::path::Path,
    checkpoint: &std::path::Path,
) -> anyhow::Result<()> {
    if audit == checkpoint {
        bail!("--checkpoint must not point to the same path as --audit");
    }
    if let (Ok(a), Ok(c)) = (
        std::fs::canonicalize(audit),
        std::fs::canonicalize(checkpoint),
    ) && a == c
    {
        bail!("--checkpoint must not resolve to the same file as --audit");
    }
    Ok(())
}

fn ensure_safe_export_target(audit: &Path, out: &Path, overwrite: bool) -> anyhow::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(out)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to write audit export to symlink `{}`",
            out.display()
        );
    }

    let mut protected = vec![audit.to_path_buf()];
    let audit_str = audit.as_os_str().to_string_lossy();
    for suffix in ["-wal", "-shm", "-journal"] {
        protected.push(PathBuf::from(format!("{audit_str}{suffix}")));
    }

    let out_lex = normalize_export_path(out);
    let out_canon = canonical_or_parent_joined(out);

    for p in &protected {
        let p_lex = normalize_export_path(p);
        if paths_equal_platform(&out_lex, &p_lex) {
            bail!(
                "refusing to export over protected audit path `{}`",
                p.display()
            );
        }
        let p_canon = canonical_or_parent_joined(p);
        if paths_equal_platform(&out_canon, &p_canon) {
            bail!(
                "refusing to export over protected audit path `{}`",
                p.display()
            );
        }
    }

    #[cfg(unix)]
    if let Ok(out_meta) = std::fs::metadata(out) {
        use std::os::unix::fs::MetadataExt;
        let out_dev_ino = (out_meta.dev(), out_meta.ino());
        for p in &protected {
            if let Ok(p_meta) = std::fs::metadata(p)
                && (p_meta.dev(), p_meta.ino()) == out_dev_ino
            {
                bail!(
                    "refusing to export over protected audit inode `{}`",
                    p.display()
                );
            }
        }
    }

    if !overwrite && std::fs::symlink_metadata(out).is_ok() {
        bail!(
            "refusing to overwrite existing file `{}`; pass --overwrite or choose a new path",
            out.display()
        );
    }

    Ok(())
}

fn write_export_atomically(out_path: &Path, buf: &[u8], overwrite: bool) -> anyhow::Result<()> {
    use std::fs::OpenOptions;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    if !overwrite {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts
            .open(out_path)
            .with_context(|| format!("failed to create export file `{}`", out_path.display()))?;
        file.write_all(buf)?;
        file.flush()?;
        return Ok(());
    }

    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let mut seq = 0u64;
    let (tmp_path, mut tmp_file) = loop {
        let candidate = parent.join(format!(".agent-guard-export.{pid}.{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && seq < 1000 => {
                seq = seq.saturating_add(1);
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to create temporary export file `{}`",
                        candidate.display()
                    )
                });
            }
        }
    };

    let write_res = (|| -> anyhow::Result<()> {
        tmp_file.write_all(buf)?;
        tmp_file.flush()?;
        drop(tmp_file);
        std::fs::rename(&tmp_path, out_path).with_context(|| {
            format!(
                "failed to rename temporary export `{}` to `{}`",
                tmp_path.display(),
                out_path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn normalize_export_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonical_or_parent_joined(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        let canon_parent = if parent.as_os_str().is_empty() {
            std::fs::canonicalize(".").unwrap_or_else(|_| PathBuf::from("."))
        } else {
            std::fs::canonicalize(parent).unwrap_or_else(|_| normalize_export_path(parent))
        };
        return canon_parent.join(name);
    }
    normalize_export_path(path)
}

fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    if cfg!(target_os = "macos") {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    } else {
        a == b
    }
}

fn open_audit_sink(
    audit: &std::path::Path,
    fsync: bool,
    checkpoint: Option<(PathBuf, Vec<u8>)>,
    #[cfg(feature = "sqlite")] sqlite: bool,
) -> anyhow::Result<Arc<dyn AuditSink>> {
    #[cfg(feature = "sqlite")]
    if sqlite {
        let mut sink = agent_guard_audit::SqliteAuditSink::open(audit, fsync)?;
        if let Some((cp_path, key)) = checkpoint {
            sink = sink.with_checkpoint(cp_path, key)?;
        }
        return Ok(Arc::new(sink));
    }
    let mut sink = JsonlAuditSink::open(audit, fsync)?;
    if let Some((cp_path, key)) = checkpoint {
        sink = sink.with_checkpoint(cp_path, key)?;
    }
    Ok(Arc::new(sink))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use agent_guard_core::{ActorContext, RequestId, ToolRequest};
    use serde_json::json;
    use tempfile::tempdir;

    use super::{ProxyRuntimeParams, build_proxy_runtime};

    #[test]
    fn build_proxy_runtime_canonicalizes_workspace_and_derives_policy_roots()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let real_ws = dir.path().join("real_ws");
        fs::create_dir_all(&real_ws)?;
        let link_ws = dir.path().join("link_ws");
        symlink(&real_ws, &link_ws)?;

        let canonical_ws = fs::canonicalize(&real_ws)?;
        let double_space = canonical_ws.join("hello world.txt");
        fs::write(&double_space, "ok")?;

        let policy_path = dir.path().join("policies.toml");
        fs::write(
            &policy_path,
            format!(
                r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["read_file"]
allowed_roots = ["{}"]
max_decode_passes = 2
"#,
                canonical_ws.display()
            ),
        )?;
        let audit_path = dir.path().join("audit.jsonl");

        let runtime = build_proxy_runtime(ProxyRuntimeParams {
            policy: &policy_path,
            audit: &audit_path,
            workspace_root: Some(link_ws),
            allowed_roots: Vec::new(),
            extra_reserved_paths: Vec::new(),
            auth_token_file: None,
            interactive_approval: false,
            approval_socket: None,
            approval_token_file: None,
            approval_timeout_secs: 120,
            approval_queue_limit: 32,
            fsync: false,
            hmac_key_file: None,
            checkpoint: None,
            #[cfg(feature = "sqlite")]
            sqlite: false,
        })?;
        assert_eq!(runtime.workspace_root.as_ref(), Some(&canonical_ws));
        assert_eq!(
            runtime.verifier.allowed_roots(),
            std::slice::from_ref(&canonical_ws)
        );

        let req = ToolRequest::new(
            RequestId::new("req-rt"),
            "read_file",
            json!({ "path": format!("{}/hello%2520world.txt", canonical_ws.display()) }),
            ActorContext::new("agent"),
        );
        runtime
            .verifier
            .verify_request_paths(&req, runtime.workspace_root.as_deref())?;

        Ok(())
    }

    #[test]
    fn build_proxy_runtime_fails_fast_when_path_rules_have_no_roots()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let policy_path = dir.path().join("policies.toml");
        fs::write(
            &policy_path,
            r#"
[[rules]]
type = "path_traversal"
id = "paths"
allowed_roots = []
"#,
        )?;
        let audit_path = dir.path().join("audit.jsonl");

        let res = build_proxy_runtime(ProxyRuntimeParams {
            policy: &policy_path,
            audit: &audit_path,
            workspace_root: None,
            allowed_roots: Vec::new(),
            extra_reserved_paths: Vec::new(),
            auth_token_file: None,
            interactive_approval: false,
            approval_socket: None,
            approval_token_file: None,
            approval_timeout_secs: 120,
            approval_queue_limit: 32,
            fsync: false,
            hmac_key_file: None,
            checkpoint: None,
            #[cfg(feature = "sqlite")]
            sqlite: false,
        });
        assert!(res.is_err());
        Ok(())
    }
}
