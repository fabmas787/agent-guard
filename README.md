# agent-guard

A **deterministic execution proxy and policy guardrail engine** written in Rust for AI agents.

Large language models are probabilistic, but executing shell commands, modifying filesystems, querying databases, or calling external APIs requires **strict, verifiable boundaries**. `agent-guard` sits between AI agents and real-world tools to enforce explicit policies *before* side effects happen, record tamper-evident execution traces, and support deterministic replay.

Architectural invariants and contribution rules are defined in [AGENTS.md](AGENTS.md). Migration instructions for strict MCP filesystem profiles and out-of-band approvals are in [docs/migration.md](docs/migration.md). Historical architecture notes are archived in [docs/implementation_plan.md](docs/implementation_plan.md).

---

## Prerequisites

- **Rust 1.89+** (`edition = "2024"`, `rust-version = "1.89"` in [Cargo.toml](Cargo.toml))

---

## Why `agent-guard`?

* **Fail-Closed & Deny-Overrides:** Missing rules, unanimous abstentions, or evaluation errors default to blocking execution rather than failing open.
* **Deterministic Policy Evaluation:** Security verdicts rely on explicit rules (allow/deny lists, path/argument checks, rate/budget limits) rather than asking an LLM to act as a judge.
* **Single-Use Execution Permits:** Guarded execution requires a non-forgeable, affine permit (`ExecutionPermit`) so side effects cannot bypass policy evaluation.
* **Strict Handle-Relative Filesystem Confinement:** By default (`Strict` mode), all 18 supported MCP filesystem tools execute locally inside `GuardedFsExecutor` using pre-opened `cap-std` directory handles with reserved-path and `(dev, ino)` protections.
* **Auditability & Replay:** Append-only execution traces and outcome records with a SHA-256 hash chain capture inputs, policy decisions, and tool outcomes for tamper detection, summary reporting, redacted diagnostic export, and deterministic policy replay.
* **Memory-Safe & Low Overhead in Rust:** Built as a modular Cargo workspace with strict lints (`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`) and no `unsafe` code (`unsafe_code = "forbid"`).

---

## Quickstart (First Success in 2 Minutes)

Run `agent-guard` end-to-end with zero external runtimes using the demo policy ([examples/quickstart_policies.toml](examples/quickstart_policies.toml)) and a POSIX `sh` no-op child process (control files stored outside the workspace root):

1. Create a demo workspace, a private control directory (resolving canonical `DEMO_WS` so macOS `/tmp` → `/private/tmp` matches `allowed_roots`), and build the proxy binary:

```bash
mkdir -p /tmp/agent-guard-demo /tmp/agent-guard-demo-ctrl
chmod 700 /tmp/agent-guard-demo-ctrl
DEMO_WS="$(cd /tmp/agent-guard-demo && pwd -P)"
printf 'hello from workspace\n' > "$DEMO_WS/hello.txt"
rm -f /tmp/agent-guard-demo-ctrl/audit.jsonl
sed "s|\"/tmp/agent-guard-demo\"|\"$DEMO_WS\"|g" examples/quickstart_policies.toml > /tmp/agent-guard-demo-ctrl/policies.toml
cargo build -p agent-guard-proxy
```

2. Send three JSON-RPC 2.0 `tools/call` requests (an allowed `read_file`, a denied `rm_rf`, and a path-traversal `read_file` attempt) through `agent-guard`:

```bash
printf '%s\n' \
  "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"$DEMO_WS/hello.txt\"}}}" \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rm_rf","arguments":{}}}' \
  "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"$DEMO_WS/../../etc/passwd\"}}}" \
| ./target/debug/agent-guard proxy \
    --policy /tmp/agent-guard-demo-ctrl/policies.toml \
    --audit /tmp/agent-guard-demo-ctrl/audit.jsonl \
    --workspace-root "$DEMO_WS" \
    --allowed-root "$DEMO_WS" \
    -- sh -c 'while IFS= read -r _; do :; done'
```

Expected behavior:
- `id: 1` (`read_file` inside `$DEMO_WS`) executes locally inside `GuardedFsExecutor` (without forwarding to the child server) and returns `"hello from workspace\n"`.
- `id: 2` (`rm_rf`) and `id: 3` (`../../etc/passwd`) are blocked before reaching the child server with JSON-RPC error `-32001` (`"Tool call denied by agent-guard policy"`).

3. Verify and deterministically replay the recorded audit log:

```bash
./target/debug/agent-guard replay \
  --policy /tmp/agent-guard-demo-ctrl/policies.toml \
  --audit /tmp/agent-guard-demo-ctrl/audit.jsonl
```

Expected output:

```text
Replay complete: total=3, matched=3, drifts=0
```

---

## Reproducible Offline STDIO Example (`replay`, `audit summary`, `audit export`)

For a self-contained offline workflow using synthetic `/tmp` data, a strict filesystem policy ([examples/strict_mcp_filesystem_policies.toml](examples/strict_mcp_filesystem_policies.toml)), and out-of-workspace control files:

```bash
mkdir -p /tmp/ag-offline-ctrl /tmp/ag-offline-ws
chmod 700 /tmp/ag-offline-ctrl
OFFLINE_WS="$(cd /tmp/ag-offline-ws && pwd -P)"
printf 'alpha\n' > "$OFFLINE_WS/notes.txt"
rm -f /tmp/ag-offline-ctrl/audit.jsonl /tmp/ag-offline-ctrl/audit.redacted.json
sed "s|\"/workspace\"|\"$OFFLINE_WS\"|g" examples/strict_mcp_filesystem_policies.toml > /tmp/ag-offline-ctrl/policies.toml

printf '%s\n' \
  "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_text_file\",\"arguments\":{\"path\":\"$OFFLINE_WS/notes.txt\"}}}" \
  "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"write_file\",\"arguments\":{\"path\":\"$OFFLINE_WS/notes.txt\",\"content\":\"SECRET_TOKEN=sk-demo-12345\"}}}" \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rm_rf","arguments":{}}}' \
| ./target/debug/agent-guard proxy \
    --policy /tmp/ag-offline-ctrl/policies.toml \
    --audit /tmp/ag-offline-ctrl/audit.jsonl \
    --workspace-root "$OFFLINE_WS" \
    --allowed-root "$OFFLINE_WS" \
    -- sh -c 'while IFS= read -r _; do :; done'

./target/debug/agent-guard replay \
  --policy /tmp/ag-offline-ctrl/policies.toml \
  --audit /tmp/ag-offline-ctrl/audit.jsonl

./target/debug/agent-guard audit summary \
  --audit /tmp/ag-offline-ctrl/audit.jsonl \
  --json

./target/debug/agent-guard audit export \
  --audit /tmp/ag-offline-ctrl/audit.jsonl \
  --out /tmp/ag-offline-ctrl/audit.redacted.json \
  --json
```

In this offline run, `read_text_file` (`id: 1`) executes locally inside `GuardedFsExecutor`, `write_file` (`id: 2`) fails closed (`-32002`) because no approval channel is attached, and `rm_rf` (`id: 3`) is denied (`-32001`). `replay` verifies the primary log with `drifts=0`, `audit summary --json` reports operation and outcome counts without inflating unconfirmed calls, and `audit export` writes a non-replayable redacted diagnostic document scrubbing `SECRET_TOKEN=sk-demo-12345`.

---

## Connecting a Real MCP Client

Any MCP STDIO client can wrap a downstream tool server by pointing the client's `command` to `agent-guard` and placing the downstream server command after `--`. Keep `allowed_roots` in your `policies.toml` aligned with `--workspace-root` and `--allowed-root` (see [examples/strict_mcp_filesystem_policies.toml](examples/strict_mcp_filesystem_policies.toml)).

**Control-file placement:** Always store your policy file, audit log, HMAC key, checkpoint, approval socket, and approval token file **outside** the exposed workspace root—for example under `~/.config/agent-guard/` or `/var/lib/agent-guard/` with `0o700` directory permissions and `0o600` file permissions. Do not place `policies.toml`, `audit.jsonl`, or `hmac.key` inside `/workspace` or `${workspaceFolder}`. On macOS, keep `--approval-socket` under ~104 bytes (`sun_path` limit), such as `/tmp/ag-approval.sock`.

**Graceful signal shutdown (`SIGTERM`/`SIGINT`):** Both `proxy` and `proxy-http` install `SIGTERM` and `SIGINT` handlers before starting the approval broker. On signal receipt, pending approvals fail closed immediately, the child MCP server is terminated within a bounded grace window, and `--approval-socket` / `--approval-token-file` undergo inode-verified `(dev, ino)` cleanup so desktop and IDE hosts (such as VS Code and Claude Desktop) can stop and restart servers without leaving stale token files on disk. Unclean crashes (`SIGKILL`) intentionally leave token files intact so startup refuses to overwrite unknown files.

### Claude Desktop & Cursor (`"mcpServers"` format)

Claude Desktop (`claude_desktop_config.json`) and Cursor (`mcp.json`) use the `"mcpServers"` root key. Give each concurrent client instance its own private `0o700` control directory and distinct `--approval-socket`, `--approval-token-file`, `--audit`, and `--checkpoint` paths—**never** share `--approval-socket` across concurrent proxy instances (an active socket refuses a second proxy instance rather than overwriting it):

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "/abs/path/to/agent-guard",
      "args": [
        "proxy",
        "--policy", "/Users/you/.config/agent-guard/policies.toml",
        "--audit", "/Users/you/.config/agent-guard/claude/audit.jsonl",
        "--hmac-key-file", "/Users/you/.config/agent-guard/hmac.key",
        "--checkpoint", "/Users/you/.config/agent-guard/claude/audit.checkpoint",
        "--approval-socket", "/tmp/ag-claude/a.sock",
        "--approval-token-file", "/Users/you/.config/agent-guard/claude/a.token",
        "--filter-tools-list",
        "--workspace-root", "/abs/path/to/workspace",
        "--allowed-root", "/abs/path/to/workspace",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/abs/path/to/workspace"
      ]
    }
  }
}
```

### VS Code User Settings / Workspace MCP (`"servers"` format)

VS Code (`settings.json` under `"mcp"` or `.vscode/mcp.json`) uses `"servers"` with `"type": "stdio"` rather than `"mcpServers"`. Use a separate `0o700` directory and distinct socket/token/audit/checkpoint paths from Claude Desktop:

```json
{
  "servers": {
    "filesystem-guarded": {
      "type": "stdio",
      "command": "/abs/path/to/agent-guard",
      "args": [
        "proxy",
        "--policy", "/Users/you/.config/agent-guard/policies.toml",
        "--audit", "/Users/you/.config/agent-guard/vscode/audit.jsonl",
        "--hmac-key-file", "/Users/you/.config/agent-guard/hmac.key",
        "--checkpoint", "/Users/you/.config/agent-guard/vscode/audit.checkpoint",
        "--approval-socket", "/tmp/ag-vscode/a.sock",
        "--approval-token-file", "/Users/you/.config/agent-guard/vscode/a.token",
        "--filter-tools-list",
        "--workspace-root", "${workspaceFolder}",
        "--allowed-root", "${workspaceFolder}",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "${workspaceFolder}"
      ]
    }
  }
}
```

---

## Architecture Overview

`agent-guard` is structured as a modular Rust workspace:

* `crates/core` (`agent-guard-core`) — Domain models (`ToolRequest`, `PolicyDecision`, `ExecutionTrace`, `ExecutionOutcomeRecord`), `PolicyRule` and `PolicyEngine` traits, single-use `ExecutionPermit`, `ApprovalChallenge`/`ApprovalReceipt`, and extension traits (`PolicySource`, `ApprovalProvider`, `GuardedExecutor`). Kept free of I/O, network, and wall-clock dependencies for pure, deterministic testing.
* `crates/policies` (`agent-guard-policies`) — Deterministic rules (`ToolListRule`, `ArgMatcherRule`, `PathTraversalGuardRule`, `RateBudgetRule`), shared 18-tool `fs_registry`, `DEFAULT_CONTROL_FILE_PATTERNS`, and `LocalTomlPolicySource` with static `inspect()` support (see [configs/policies.toml](configs/policies.toml) and [examples/strict_mcp_filesystem_policies.toml](examples/strict_mcp_filesystem_policies.toml)).
* `crates/audit` (`agent-guard-audit`) — Append-only `JsonlAuditSink` (SHA-256 hash chain), optional `SqliteAuditSink` (`sqlite` feature, WAL mode + immutability triggers), redacted diagnostic export (`RedactedAuditExport`), `AuditSummary`, and deterministic `ReplayEngine` to re-evaluate recorded traces against policy rules.
* `crates/proxy` (`agent-guard-proxy`) — `agent-guard` CLI binary orchestrating policy evaluation, handle-relative capability filesystem confinement (`GuardedFsExecutor` / `RuntimePathVerifier` / `ReservedPathMatcher`), HMAC-signed `TerminalApprovalProvider` and `LocalSocketApprovalBroker`, graceful `SIGTERM`/`SIGINT` lifecycle cleanup, `doctor`/`explain` diagnostics, guarded MCP STDIO and optional HTTP JSON-RPC (`http` feature) proxying, and audit replay/summary/export.
* `configs/`, `docs/`, & `examples/` — Example policy configurations ([configs/policies.toml](configs/policies.toml), [examples/strict_mcp_filesystem_policies.toml](examples/strict_mcp_filesystem_policies.toml)), migration guide ([docs/migration.md](docs/migration.md)), diagnostic fixtures ([examples/fixtures/](examples/fixtures/)), Quickstart policy ([examples/quickstart_policies.toml](examples/quickstart_policies.toml)), and an optional mock STDIO server ([examples/mock_mcp_server.py](examples/mock_mcp_server.py)) for passthrough/`tools/list` demos.

---

## Development & Verification

```bash
cargo fmt --all -- --check

# Default features
cargo check --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# Optional feature matrix (SQLite audit, HTTP JSON-RPC, and combined)
cargo clippy --locked --workspace --all-targets --features sqlite -- -D warnings
cargo test --locked --workspace --features sqlite
cargo clippy --locked --workspace --all-targets --features http -- -D warnings
cargo test --locked --workspace --features http
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
```

---

## CLI Usage

### `proxy` (MCP STDIO Proxy) and `proxy-http` (HTTP JSON-RPC Proxy)

```bash
cargo run -p agent-guard-proxy -- proxy \
  --policy ~/.config/agent-guard/policies.toml \
  --audit ~/.config/agent-guard/audit.jsonl \
  --workspace-root /workspace \
  --allowed-root /workspace \
  -- /path/to/mcp-server --stdio
```

For HTTP JSON-RPC (`--features http`):

```bash
cargo run -p agent-guard-proxy --features http -- proxy-http \
  --policy ~/.config/agent-guard/policies.toml \
  --audit ~/.config/agent-guard/audit.jsonl \
  --listen 127.0.0.1:8080 \
  --upstream http://127.0.0.1:9000/rpc \
  --workspace-root /workspace \
  --allowed-root /workspace
```

#### Proxy Flags, Defaults & Limits

| Flag | Default | Description |
| --- | --- | --- |
| `--environment <ENV>` | `"local"` | Policy evaluation environment name recorded in evaluation context. |
| `--agent-id <ID>` | `"mcp-client"` | Actor / agent identifier recorded in audit traces and rate-budget scopes. |
| `--interactive-approval` | `false` | Prompt interactively on `/dev/tty` when a rule returns `RequireApproval`. |
| `--approval-socket <PATH>` | unset | Bind a `0o600` Unix domain socket for headless out-of-band approvals (same-UID + token authenticated). |
| `--approval-token-file <PATH>` | `<socket>.token` | File storing the `0o600` approval socket bearer token. |
| `--approval-timeout-secs <SECS>` | `120` | Seconds before a pending out-of-band approval expires and fails closed. |
| `--approval-queue-limit <N>` | `32` | Maximum concurrent pending approval requests held in the broker queue. |
| `--upstream-timeout-secs <SECS>` | `120` | Seconds to wait for an upstream tool response before recording `Timeout` and returning `-32004`. |
| `--filter-tools-list` | `false` | Filter `tools/list` responses to omit tools blocked by policy while preserving `nextCursor` and schemas. |
| `--reserved-path <PATH>` | unset | Additional path (repeatable) protected at runtime alongside policy/audit/checkpoint/HMAC/socket control files. |
| `--fs-max-read-bytes <BYTES>` | `4194304` | Maximum bytes per `read_file`, `read_text_file`, `read_multiple_files` item, or `read_media_file` (4 MiB). |
| `--fs-max-write-bytes <BYTES>` | `4194304` | Maximum bytes per `write_file`, `append_file`, or `edit_file` operation (4 MiB). |
| `--fs-max-depth <N>` | `32` | Maximum recursion depth for `directory_tree` and `search_files`. |
| `--fs-max-files <N>` | `64` | Maximum file count accepted by `read_multiple_files`. |
| `--fs-max-results <N>` | `1000` | Maximum result entries returned by `search_files` and `directory_tree`. |
| `--hmac-key-file <PATH>` | unset | Path to persistent HMAC key file (>=16 bytes) for approval signatures and checkpoints. Required on both `proxy` and `replay` to replay human-approved records with `drifts=0`; without it, `proxy` generates an ephemeral key and emits a stderr warning. |
| `--checkpoint <PATH>` | unset | External HMAC-signed audit checkpoint file (requires `--hmac-key-file`). |
| `--external-fs-sandbox` | `false` | Trust an OS-sandboxed child server instead of `GuardedFsExecutor` for path-sensitive tools. |
| `--fsync` | `false` | Call `sync_data()` on every audit entry append. |
| `--sqlite` | `false` | Use `SqliteAuditSink` instead of JSONL (requires `--features sqlite`). |

**Reverting to a previous configuration:** To revert, remove `--approval-socket`, `--approval-token-file`, `--filter-tools-list`, and any `--fs-max-*` overrides from your proxy invocation (and pass `--external-fs-sandbox` if your downstream server is OS-sandboxed and uses custom FS tool names). Keep appending to the same `--audit` log or start a new log file after running `replay` so hash-chain continuity is preserved. See [docs/migration.md](docs/migration.md) for the full rollback checklist.

### `doctor` (Static Policy & Catalog Diagnostics)

Validate a policy file against an exported `tools/list` JSON fixture (`--tools`, or its `--tools-json` alias) without spawning any child process:

```bash
agent-guard doctor \
  --policy examples/fixtures/legacy_policy_mismatch.toml \
  --tools examples/fixtures/tools_list_filesystem.json \
  --workspace-root /workspace \
  --allowed-root /workspace
```

`doctor` flags legacy/mismatched tool names (such as `list_dir` vs `list_directory`), rule conflicts, unprotected path-sensitive tools, control files located inside workspace/allowed roots, Strict-mode incompatibilities, `require_approval` rules lacking an approval channel, and `ephemeral_approval_hmac_key` when an approval channel is configured without `--hmac-key-file`.

### `explain` (Isolated Dry-Run Policy Evaluation)

Evaluate a single synthetic request in complete isolation (zero side effects, zero audit writes, zero rate-budget persistence), optionally providing `--workspace-root` to resolve relative paths:

```bash
agent-guard explain \
  --policy examples/strict_mcp_filesystem_policies.toml \
  --request examples/fixtures/explain_allow.json \
  --workspace-root /workspace
```

Synthetic fixtures for `Allow`, `Deny`, and `RequireApproval` are provided in [examples/fixtures/explain_allow.json](examples/fixtures/explain_allow.json), [examples/fixtures/explain_deny.json](examples/fixtures/explain_deny.json), and [examples/fixtures/explain_approval.json](examples/fixtures/explain_approval.json).

### `approvals` (`list` | `approve` | `deny`)

Manage pending requests when running `proxy` with `--approval-socket`:

```bash
agent-guard approvals list --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token
agent-guard approvals approve --request-id <REQUEST_ID> --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token
agent-guard approvals deny --request-id <REQUEST_ID> --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token
```

### `replay`, `audit summary`, and `audit export`

```bash
# Verify hash chain and deterministically replay policy decisions
# (pass the same --hmac-key-file used by `proxy` when human approvals were recorded)
agent-guard replay \
  --policy ~/.config/agent-guard/policies.toml \
  --audit ~/.config/agent-guard/claude/audit.jsonl \
  --hmac-key-file ~/.config/agent-guard/hmac.key \
  --checkpoint ~/.config/agent-guard/claude/audit.checkpoint

# Summarize operations, decisions, rules, and outcomes (JSON or human-readable)
agent-guard audit summary --audit ~/.config/agent-guard/claude/audit.jsonl --json

# Export a redacted, non-replayable diagnostic copy (verifies original chain first;
# refuses to overwrite an existing file unless --overwrite is passed)
agent-guard audit export --audit ~/.config/agent-guard/claude/audit.jsonl --out ./audit.redacted.json --json
```

Pass `--sqlite` (when built with `--features sqlite`) on `replay`, `audit summary`, and `audit export` to read from a SQLite audit database instead of JSONL.

---

## Security Note

`agent-guard` provides **defense-in-depth and deterministic execution control** around agent tool calls. It should be paired with OS sandboxing, least-privilege credentials, and network controls—not treated as a silver bullet against all system vulnerabilities. See [SECURITY.md](SECURITY.md) for the threat model, primary-log vs. redacted-export guarantees, macOS Unix-socket trust boundaries, and private vulnerability reporting.

---

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
* MIT License ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
