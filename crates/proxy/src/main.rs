use std::path::PathBuf;
use std::sync::Arc;

use agent_guard_audit::{AuditSink, JsonlAuditSink, ReplayEngine};
use agent_guard_core::{ApprovalProvider, EvaluationStrategy, PolicyEngine};
use agent_guard_policies::LocalTomlPolicySource;
use agent_guard_proxy::{
    GuardPipeline, McpProxyConfig, RuntimePathVerifier, SystemClock, TerminalApprovalProvider,
    run_mcp_stdio_proxy,
};
#[cfg(feature = "http")]
use agent_guard_proxy::{HttpProxyConfig, run_http_jsonrpc_proxy};
use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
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

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the MCP STDIO proxy gating `tools/call` requests against a policy file.
    Proxy {
        /// Path to the `policies.toml` file.
        #[arg(long)]
        policy: PathBuf,

        /// Path to the append-only JSONL audit log.
        #[arg(long)]
        audit: PathBuf,

        /// Workspace root used for resolving relative paths.
        #[arg(long)]
        workspace_root: Option<PathBuf>,

        /// Allowed filesystem root(s) verified at runtime anti-TOCTOU stage.
        #[arg(long = "allowed-root")]
        allowed_roots: Vec<PathBuf>,

        /// Policy evaluation environment name.
        #[arg(long, default_value = "local")]
        environment: String,

        /// Actor / agent identifier recorded in traces.
        #[arg(long, default_value = "mcp-client")]
        agent_id: String,

        /// Prompt interactively on `/dev/tty` when a rule returns `RequireApproval`.
        #[arg(long, default_value_t = false)]
        interactive_approval: bool,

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
    },

    /// Start the HTTP JSON-RPC 2.0 proxy gating `tools/call` requests against a policy file.
    #[cfg(feature = "http")]
    ProxyHttp {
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

        /// Allowed filesystem root(s) verified at runtime anti-TOCTOU stage.
        #[arg(long = "allowed-root")]
        allowed_roots: Vec<PathBuf>,

        /// Policy evaluation environment name.
        #[arg(long, default_value = "local")]
        environment: String,

        /// Actor / agent identifier recorded in traces.
        #[arg(long, default_value = "http-client")]
        agent_id: String,

        /// Prompt interactively on `/dev/tty` when a rule returns `RequireApproval`.
        #[arg(long, default_value_t = false)]
        interactive_approval: bool,

        /// Call `sync_data()` on every audit entry append.
        #[arg(long, default_value_t = false)]
        fsync: bool,

        /// Use SQLite (`SqliteAuditSink`) instead of JSONL for the audit log.
        #[cfg(feature = "sqlite")]
        #[arg(long, default_value_t = false)]
        sqlite: bool,
    },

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
        Commands::Proxy {
            policy,
            audit,
            workspace_root,
            mut allowed_roots,
            environment,
            agent_id,
            interactive_approval,
            fsync,
            #[cfg(feature = "sqlite")]
            sqlite,
            command,
        } => {
            let Some((child_cmd, child_args)) = command.split_first() else {
                bail!("missing child MCP server command after `--`");
            };

            if allowed_roots.is_empty()
                && let Some(ws) = &workspace_root
            {
                allowed_roots.push(ws.clone());
            }

            let source = LocalTomlPolicySource::from_file(&policy)
                .with_context(|| format!("failed to load policy `{}`", policy.display()))?;
            let engine =
                PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
            let sink: Arc<dyn AuditSink> = open_audit_sink(
                &audit,
                fsync,
                #[cfg(feature = "sqlite")]
                sqlite,
            )?;
            let clock = Arc::new(SystemClock::new());
            let approval_provider: Arc<dyn ApprovalProvider> = if interactive_approval {
                Arc::new(TerminalApprovalProvider::tty("local-operator"))
            } else {
                Arc::new(TerminalApprovalProvider::non_interactive())
            };

            let (path_tool_patterns, path_fields) = source.runtime_path_scope();
            let verifier = Arc::new(
                RuntimePathVerifier::new(&allowed_roots)?
                    .with_tool_patterns(&path_tool_patterns)?
                    .with_path_fields(path_fields),
            );
            let pipeline = Arc::new(GuardPipeline::new(
                engine,
                sink,
                clock,
                Some(approval_provider),
            ));

            let config = McpProxyConfig {
                workspace_root,
                environment,
                agent_id,
            };

            run_mcp_stdio_proxy(
                BufReader::new(stdin()),
                stdout(),
                child_cmd,
                child_args,
                pipeline,
                verifier,
                config,
            )
            .await?;
        }
        #[cfg(feature = "http")]
        Commands::ProxyHttp {
            policy,
            audit,
            listen,
            upstream,
            workspace_root,
            mut allowed_roots,
            environment,
            agent_id,
            interactive_approval,
            fsync,
            #[cfg(feature = "sqlite")]
            sqlite,
        } => {
            if allowed_roots.is_empty()
                && let Some(ws) = &workspace_root
            {
                allowed_roots.push(ws.clone());
            }

            let source = LocalTomlPolicySource::from_file(&policy)
                .with_context(|| format!("failed to load policy `{}`", policy.display()))?;
            let engine =
                PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
            let sink: Arc<dyn AuditSink> = open_audit_sink(
                &audit,
                fsync,
                #[cfg(feature = "sqlite")]
                sqlite,
            )?;
            let clock = Arc::new(SystemClock::new());
            let approval_provider: Arc<dyn ApprovalProvider> = if interactive_approval {
                Arc::new(TerminalApprovalProvider::tty("local-operator"))
            } else {
                Arc::new(TerminalApprovalProvider::non_interactive())
            };

            let (path_tool_patterns, path_fields) = source.runtime_path_scope();
            let verifier = Arc::new(
                RuntimePathVerifier::new(&allowed_roots)?
                    .with_tool_patterns(&path_tool_patterns)?
                    .with_path_fields(path_fields),
            );
            let pipeline = Arc::new(GuardPipeline::new(
                engine,
                sink,
                clock,
                Some(approval_provider),
            ));

            let mut config = HttpProxyConfig::new(upstream);
            config.workspace_root = workspace_root;
            config.environment = environment;
            config.agent_id = agent_id;

            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .with_context(|| format!("failed to bind HTTP proxy on `{listen}`"))?;
            run_http_jsonrpc_proxy(listener, pipeline, verifier, config).await?;
        }
        Commands::Replay {
            policy,
            audit,
            #[cfg(feature = "sqlite")]
            sqlite,
            json: json_output,
        } => {
            let source = LocalTomlPolicySource::from_file(&policy)
                .with_context(|| format!("failed to load policy `{}`", policy.display()))?;
            let engine =
                PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
            #[cfg(feature = "sqlite")]
            let report = if sqlite {
                ReplayEngine::replay_sqlite_file(&engine, &audit)?
            } else {
                ReplayEngine::replay_jsonl_file(&engine, &audit)?
            };
            #[cfg(not(feature = "sqlite"))]
            let report = ReplayEngine::replay_jsonl_file(&engine, &audit)?;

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
    }

    Ok(())
}

fn open_audit_sink(
    audit: &std::path::Path,
    fsync: bool,
    #[cfg(feature = "sqlite")] sqlite: bool,
) -> anyhow::Result<Arc<dyn AuditSink>> {
    #[cfg(feature = "sqlite")]
    if sqlite {
        return Ok(Arc::new(agent_guard_audit::SqliteAuditSink::open(
            audit, fsync,
        )?));
    }
    Ok(Arc::new(JsonlAuditSink::open(audit, fsync)?))
}
