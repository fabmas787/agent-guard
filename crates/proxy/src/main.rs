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
            allowed_roots,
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

            let runtime = build_proxy_runtime(
                &policy,
                &audit,
                workspace_root,
                allowed_roots,
                interactive_approval,
                fsync,
                #[cfg(feature = "sqlite")]
                sqlite,
            )?;

            let config = McpProxyConfig {
                workspace_root: runtime.workspace_root,
                environment,
                agent_id,
            };

            run_mcp_stdio_proxy(
                BufReader::new(stdin()),
                stdout(),
                child_cmd,
                child_args,
                runtime.pipeline,
                runtime.verifier,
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
            allowed_roots,
            environment,
            agent_id,
            interactive_approval,
            fsync,
            #[cfg(feature = "sqlite")]
            sqlite,
        } => {
            let runtime = build_proxy_runtime(
                &policy,
                &audit,
                workspace_root,
                allowed_roots,
                interactive_approval,
                fsync,
                #[cfg(feature = "sqlite")]
                sqlite,
            )?;

            let mut config = HttpProxyConfig::new(upstream);
            config.workspace_root = runtime.workspace_root;
            config.environment = environment;
            config.agent_id = agent_id;

            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .with_context(|| format!("failed to bind HTTP proxy on `{listen}`"))?;
            run_http_jsonrpc_proxy(listener, runtime.pipeline, runtime.verifier, config).await?;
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

struct ProxyRuntime {
    pipeline: Arc<GuardPipeline>,
    verifier: Arc<RuntimePathVerifier>,
    workspace_root: Option<PathBuf>,
}

fn build_proxy_runtime(
    policy: &std::path::Path,
    audit: &std::path::Path,
    workspace_root: Option<PathBuf>,
    mut allowed_roots: Vec<PathBuf>,
    interactive_approval: bool,
    fsync: bool,
    #[cfg(feature = "sqlite")] sqlite: bool,
) -> anyhow::Result<ProxyRuntime> {
    let workspace_root = match workspace_root {
        Some(ws) => Some(std::fs::canonicalize(&ws).with_context(|| {
            format!("failed to canonicalize workspace_root `{}`", ws.display())
        })?),
        None => None,
    };

    let source = LocalTomlPolicySource::from_file(policy)
        .with_context(|| format!("failed to load policy `{}`", policy.display()))?;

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

    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let sink = open_audit_sink(
        audit,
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
            .with_path_fields(path_fields)
            .with_max_decode_passes(source.runtime_max_decode_passes()),
    );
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
    })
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use agent_guard_core::{ActorContext, RequestId, ToolRequest};
    use serde_json::json;
    use tempfile::tempdir;

    use super::build_proxy_runtime;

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

        // Omit `--allowed-root`: runtime derives roots and max_decode_passes=2 from policy,
        // and canonicalizes `workspace_root`.
        let runtime = build_proxy_runtime(
            &policy_path,
            &audit_path,
            Some(link_ws),
            Vec::new(),
            false,
            false,
            #[cfg(feature = "sqlite")]
            false,
        )?;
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

        let res = build_proxy_runtime(
            &policy_path,
            &audit_path,
            None,
            Vec::new(),
            false,
            false,
            #[cfg(feature = "sqlite")]
            false,
        );
        assert!(res.is_err());
        Ok(())
    }
}
