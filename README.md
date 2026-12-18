# agent-guard

**Review file writes before your MCP agent makes them.**

`agent-guard` is a deterministic Rust proxy for MCP over stdio. Define rules in TOML, require explicit approval for writes, and replay policy decisions from a local hash-chained audit log. Run the included demo with a sample file and no model API key.

> **Important scope & security notes before you start**
>
> - **Plaintext primary audit logs:** Replayable logs (`audit.jsonl` / `audit.db`) store full tool arguments in plaintext so policy decisions can be re-evaluated deterministically. Keep them private and **outside** your workspace root. Never paste raw logs or HMAC keys into public issues—use synthetic examples or hand-reviewed `agent-guard audit export` output instead.
> - **MCP protocol coverage:** Tested over STDIO with clients using the `initialize` handshake and MCP `2026-07-28` `server/discover` negotiation (`@modelcontextprotocol/sdk@1.32.3`, `@modelcontextprotocol/client@2.6.0` in default, `auto`, and `{ pin: '2026-07-28' }` modes, against `@modelcontextprotocol/server-filesystem@2.5.0`). Unknown JSON-RPC methods fail closed (`default_deny_no_matching_rule`). The optional `proxy-http` subcommand is a JSON-RPC 2.0 HTTP proxy, **not** a full MCP Streamable HTTP implementation.
> - **Stateful quotas across restarts:** Starting in `v0.2.1`, both `proxy` and `proxy-http` hydrate `RateBudgetRule` state from the existing verified JSONL or SQLite audit log on startup so quotas remain cumulative across restarts and `agent-guard replay` stays drift-free (`drifts=0`). Archive your policy, audit log, HMAC key, checkpoint, and binary version together; use separate logs per independent policy/actor scope.
> - **Filesystem vs. non-FS tools:** In default `Strict` mode, `agent-guard` executes supported filesystem tools locally inside `GuardedFsExecutor` using pre-opened `cap-std` directory handles. Non-filesystem tools (shell, network) forwarded downstream are governed by `ToolListRule`, `ArgMatcherRule`, and `RateBudgetRule`, not `cap-std` handles. Replay re-evaluates policy decisions; it does **not** re-execute tool side effects.
> - **Platform status:** CI verifies Linux (`ubuntu-latest`), macOS (`macos-latest`), and Rust `1.89.0` (MSRV). Windows is currently untested.

Architectural invariants are defined in [AGENTS.md](AGENTS.md), contributor guidance in [CONTRIBUTING.md](CONTRIBUTING.md), threat model in [SECURITY.md](SECURITY.md), and upgrade steps in [docs/migration.md](docs/migration.md).

---

## Try the Demo (No API Key Required)

Clone the repository and run the standalone POSIX `sh` demo from the checkout root:

```sh
git clone https://github.com/fabmas787/agent-guard.git
cd agent-guard
git switch --detach v0.2.1
sh examples/demo.sh
```

Observed output (Cargo builds `agent-guard` with `--locked` on the first run if no binary is present, writes synthetic data only inside a temporary `mktemp -d` directory, verifies each JSON-RPC response by `id`, checks the blocked file remained unchanged, replays with HMAC checkpoint verification, and cleans up its temporary directory):

```text
ALLOW     read_text_file    hello from the workspace
BLOCK     write_file        no approval channel, file unchanged
DENY      rm_rf             synthetic tool denied by policy
REPLAY    3 calls, 4 decisions including the approval outcome
Replay complete: total=4, matched=4, drifts=0
```

`rm_rf` is a synthetic tool name; the demo runs an inert `sh` child and never invokes a deletion command.

---

## Install from Source

> **Do not run `cargo install agent-guard`.** The `agent-guard` package name on crates.io belongs to a different project (`RecursiveIntell/Libraries`). Install from this repository directly:

```sh
git clone https://github.com/fabmas787/agent-guard.git
cd agent-guard
git switch --detach v0.2.1
cargo install --locked --path crates/proxy
agent-guard --version
```

Requires **Rust 1.89+** (`edition = "2024"`, `rust-version = "1.89"` in [Cargo.toml](Cargo.toml)) and Cargo's bin directory on your `PATH`.

---

## Prerequisites

- **Rust 1.89+** (`edition = "2024"`, `rust-version = "1.89"` in [Cargo.toml](Cargo.toml))
- **Node.js 20+** (only when wrapping `@modelcontextprotocol/server-filesystem@2.5.0` from a desktop MCP client)

---

## Manual Quickstart

Run `agent-guard` end-to-end manually with `mktemp -d`, canonical workspace resolution (`pwd -P`, matching macOS `/tmp` → `/private/tmp`), and out-of-workspace control files:

```sh
cargo build --locked -p agent-guard-proxy

TMP_DEMO="$(mktemp -d)"
mkdir -p "$TMP_DEMO/ws" "$TMP_DEMO/ctrl"
chmod 700 "$TMP_DEMO/ctrl"
DEMO_WS="$(cd "$TMP_DEMO/ws" && pwd -P)"
printf 'hello from workspace\n' > "$DEMO_WS/hello.txt"
sed "s|\"/tmp/agent-guard-demo\"|\"$DEMO_WS\"|g" examples/quickstart_policies.toml > "$TMP_DEMO/ctrl/policies.toml"

printf '%s\n' \
  "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"$DEMO_WS/hello.txt\"}}}" \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rm_rf","arguments":{}}}' \
  "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"$DEMO_WS/../../etc/passwd\"}}}" \
| ./target/debug/agent-guard proxy \
    --policy "$TMP_DEMO/ctrl/policies.toml" \
    --audit "$TMP_DEMO/ctrl/audit.jsonl" \
    --workspace-root "$DEMO_WS" \
    --allowed-root "$DEMO_WS" \
    -- sh -c 'while IFS= read -r _; do :; done'

./target/debug/agent-guard replay \
  --policy "$TMP_DEMO/ctrl/policies.toml" \
  --audit "$TMP_DEMO/ctrl/audit.jsonl"

rm -rf "$TMP_DEMO"
```

Expected behavior:
- `id: 1` (`read_file` inside `$DEMO_WS`) executes locally inside `GuardedFsExecutor` and returns `"hello from workspace\n"`.
- `id: 2` (`rm_rf`) and `id: 3` (`../../etc/passwd`) are blocked before reaching the child server with JSON-RPC error `-32001` (`"Tool call denied by agent-guard policy"`).
- `replay` outputs `Replay complete: total=3, matched=3, drifts=0`.

---

## Reproducible Offline STDIO Example (`replay`, `audit summary`, `audit export`)

```sh
TMP_OFF="$(mktemp -d)"
mkdir -p "$TMP_OFF/ctrl" "$TMP_OFF/ws"
chmod 700 "$TMP_OFF/ctrl"
OFFLINE_WS="$(cd "$TMP_OFF/ws" && pwd -P)"
printf 'alpha\n' > "$OFFLINE_WS/notes.txt"
sed "s|\"/workspace\"|\"$OFFLINE_WS\"|g" examples/strict_mcp_filesystem_policies.toml > "$TMP_OFF/ctrl/policies.toml"

printf '%s\n' \
  "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_text_file\",\"arguments\":{\"path\":\"$OFFLINE_WS/notes.txt\"}}}" \
  "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"write_file\",\"arguments\":{\"path\":\"$OFFLINE_WS/notes.txt\",\"content\":\"SECRET_TOKEN=sk-demo-12345\"}}}" \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rm_rf","arguments":{}}}' \
| ./target/debug/agent-guard proxy \
    --policy "$TMP_OFF/ctrl/policies.toml" \
    --audit "$TMP_OFF/ctrl/audit.jsonl" \
    --workspace-root "$OFFLINE_WS" \
    --allowed-root "$OFFLINE_WS" \
    -- sh -c 'while IFS= read -r _; do :; done'

./target/debug/agent-guard replay \
  --policy "$TMP_OFF/ctrl/policies.toml" \
  --audit "$TMP_OFF/ctrl/audit.jsonl"

./target/debug/agent-guard audit summary \
  --audit "$TMP_OFF/ctrl/audit.jsonl" \
  --json

./target/debug/agent-guard audit export \
  --audit "$TMP_OFF/ctrl/audit.jsonl" \
  --out "$TMP_OFF/ctrl/audit.redacted.json" \
  --json

rm -rf "$TMP_OFF"
```

In this run, `read_text_file` (`id: 1`) executes locally inside `GuardedFsExecutor`, `write_file` (`id: 2`) fails closed (`-32002`) because no approval channel is attached, and `rm_rf` (`id: 3`) is denied (`-32001`). `replay` prints `Replay complete: total=4, matched=4, drifts=0`, `audit summary --json` reports `"succeeded": 1`, `"blocked": 2`, and `"legacy_operations_without_outcome": 0`, and `audit export` writes a non-replayable diagnostic copy scrubbing `SECRET_TOKEN=sk-demo-12345`.

---

## Desktop Setup Guide (Claude Desktop & VS Code)

Store your policy file, audit log, HMAC key, checkpoint, approval socket, and token file **outside** the exposed workspace root with `0o700` directory permissions and `0o600` file permissions. On macOS, keep `--approval-socket` under ~104 bytes (`sun_path` limit). **Never** share `--approval-socket` across concurrent proxy instances.

### 1. One-Time Control Directory & Persistent HMAC Key

Create a private control directory, copy the strict policy, replace `"/workspace"` with your canonical workspace path, and generate a persistent 32-byte HMAC key (required for both checkpoint verification and cross-process approval replay):

```sh
mkdir -p "$HOME/.config/agent-guard/claude" /tmp/ag-claude
chmod 700 "$HOME/.config/agent-guard" "$HOME/.config/agent-guard/claude" /tmp/ag-claude
openssl rand -hex 32 > "$HOME/.config/agent-guard/claude/hmac.key"
chmod 600 "$HOME/.config/agent-guard/claude/hmac.key"
sed 's|"/workspace"|"/abs/path/to/workspace"|g' examples/strict_mcp_filesystem_policies.toml > "$HOME/.config/agent-guard/policies.toml"
chmod 600 "$HOME/.config/agent-guard/policies.toml"
```

### 2. Configure Claude Desktop (`"mcpServers"` format)

Add the pinned `@modelcontextprotocol/server-filesystem@2.5.0` server (Node.js 20+) wrapped by `agent-guard` in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "/abs/path/to/agent-guard",
      "args": [
        "proxy",
        "--policy", "/Users/you/.config/agent-guard/policies.toml",
        "--audit", "/Users/you/.config/agent-guard/claude/audit.jsonl",
        "--hmac-key-file", "/Users/you/.config/agent-guard/claude/hmac.key",
        "--checkpoint", "/Users/you/.config/agent-guard/claude/audit.checkpoint",
        "--approval-socket", "/tmp/ag-claude/a.sock",
        "--approval-token-file", "/Users/you/.config/agent-guard/claude/a.token",
        "--agent-id", "claude",
        "--filter-tools-list",
        "--workspace-root", "/abs/path/to/workspace",
        "--allowed-root", "/abs/path/to/workspace",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem@2.5.0", "/abs/path/to/workspace"
      ]
    }
  }
}
```

### 3. Approve Writes & Verify Your First Restart

When the client requests a mutating tool (such as `write_file`), it pauses up to `--approval-timeout-secs` (default `120`). Review and decide from a terminal:

```sh
agent-guard approvals list --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token
agent-guard approvals approve --request-id <REQUEST_ID> --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token
```

**Graceful signal shutdown (`SIGTERM`/`SIGINT`):** Both `proxy` and `proxy-http` install `SIGTERM` and `SIGINT` handlers before starting the approval broker. On signal receipt, pending approvals fail closed immediately, the child server is terminated within a bounded grace window, and `--approval-socket` / `--approval-token-file` undergo inode-verified `(dev, ino)` cleanup so hosts can stop and restart cleanly without stale token files. Unclean crashes (`SIGKILL`) intentionally leave token files intact so startup refuses to overwrite unknown files.

### 4. VS Code (`"servers"` format)

VS Code (`mcp.json` or `settings.json` under `"mcp"`) uses `"servers"` with `"type": "stdio"`. Give it its own private `0o700` directory, HMAC key, socket, token, audit log, and checkpoint:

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
        "--hmac-key-file", "/Users/you/.config/agent-guard/vscode/hmac.key",
        "--checkpoint", "/Users/you/.config/agent-guard/vscode/audit.checkpoint",
        "--approval-socket", "/tmp/ag-vscode/a.sock",
        "--approval-token-file", "/Users/you/.config/agent-guard/vscode/a.token",
        "--agent-id", "vscode",
        "--filter-tools-list",
        "--workspace-root", "${workspaceFolder}",
        "--allowed-root", "${workspaceFolder}",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem@2.5.0", "${workspaceFolder}"
      ]
    }
  }
}
```

### Tool Counts: Local Handlers vs. Server Catalog vs. Visible Tools

- **18 local handlers** in `GuardedFsExecutor` / [fs_registry.rs](crates/policies/src/fs_registry.rs) (including the legacy alias `list_dir` and `delete_file`).
- **18 tools advertised** by `@modelcontextprotocol/server-filesystem@2.5.0` (which includes `delete_directory`, intentionally excluded by [examples/strict_mcp_filesystem_policies.toml](examples/strict_mcp_filesystem_policies.toml)).
- **17 tools visible** to the client when running `strict_mcp_filesystem_policies.toml` with `--filter-tools-list` against `server-filesystem@2.5.0`.

---

## Why `agent-guard`?

- **Fail-Closed & Deny-Overrides:** Missing rules, unanimous abstentions, unknown JSON-RPC methods, or evaluation errors default to blocking execution.
- **Deterministic Policy Evaluation:** Explicit TOML rules (allow/deny lists, path/argument checks, rate/budget limits) driven by an injected `Clock` rather than LLM judgment.
- **Single-Use Execution Permits:** Side-effect executors require an affine, non-forgeable `ExecutionPermit` minted solely by `PolicyEngine`.
- **Handle-Relative Filesystem Confinement:** `Strict` mode executes supported filesystem tools locally through `cap-std` directory handles with reserved-path and `(dev, ino)` protections; `edit_file` returns a bounded unified diff (for both `dryRun=true` and applied edits), and `get_file_info` includes `size`, UTC `created`/`modified`/`accessed` timestamps, Unix octal `permissions`, and type flags.
- **Auditability & Durable Quotas:** Append-only SHA-256 hash-chained logs (JSONL or optional SQLite) paired with external HMAC-signed checkpoints detect corruption, partial edits, and prefix truncations (not absolute impossibility against a host root attacker with access to the HMAC key). Startup hydration restores `RateBudgetRule` counters across restarts so quotas stay durable and replay stays consistent.
- **Memory Safety:** Built with `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, and `indexing_slicing = "deny"` across all targets including tests.

---

## Architecture Overview

- `crates/core` (`agent-guard-core`) — Pure domain models (`ToolRequest`, `PolicyDecision`, `ExecutionTrace`, `ExecutionOutcomeRecord`), `PolicyRule` and `PolicyEngine`, affine `ExecutionPermit`, `ApprovalChallenge`/`ApprovalReceipt`, and extension traits. Zero I/O, network, or wall-clock dependencies.
- `crates/policies` (`agent-guard-policies`) — Deterministic rules (`ToolListRule`, `ArgMatcherRule`, `PathTraversalGuardRule`, `RateBudgetRule`), shared 18-handler `fs_registry`, `DEFAULT_CONTROL_FILE_PATTERNS`, and `LocalTomlPolicySource`.
- `crates/audit` (`agent-guard-audit`) — Append-only `JsonlAuditSink` (SHA-256 hash chain), optional `SqliteAuditSink` (`sqlite` feature), external `AuditCheckpoint`, redacted diagnostic export (`RedactedAuditExport`), `AuditSummary`, `ReplayEngine` (including startup engine hydration for stateful rules).
- `crates/proxy` (`agent-guard-proxy`) — `agent-guard` CLI binary orchestrating `GuardedFsExecutor`, `RuntimePathVerifier`, HMAC-signed `TerminalApprovalProvider` and `LocalSocketApprovalBroker`, graceful `SIGTERM`/`SIGINT` lifecycle cleanup, MCP `initialize` and `2026-07-28` `server/discover` control handling, `doctor`/`explain` diagnostics, and optional HTTP JSON-RPC 2.0 (`http` feature) proxying.
- `configs/`, `docs/`, & `examples/` — Policy templates, migration guide ([docs/migration.md](docs/migration.md)), standalone demo ([examples/demo.sh](examples/demo.sh)), diagnostic fixtures ([examples/fixtures/](examples/fixtures/)), and an optional Python mock STDIO server ([examples/mock_mcp_server.py](examples/mock_mcp_server.py)) for custom passthrough experiments.

---

## CLI Usage

### `proxy` (MCP STDIO) and `proxy-http` (Optional JSON-RPC 2.0 over HTTP)

```sh
agent-guard proxy \
  --policy ~/.config/agent-guard/policies.toml \
  --audit ~/.config/agent-guard/audit.jsonl \
  --workspace-root /abs/path/to/workspace \
  --allowed-root /abs/path/to/workspace \
  -- /path/to/mcp-server --stdio
```

Optional HTTP JSON-RPC 2.0 proxy (`--features http`, **not** full MCP Streamable HTTP):

```sh
agent-guard proxy-http \
  --policy ~/.config/agent-guard/policies.toml \
  --audit ~/.config/agent-guard/audit.jsonl \
  --listen 127.0.0.1:8080 \
  --upstream http://127.0.0.1:9000/rpc \
  --workspace-root /abs/path/to/workspace \
  --allowed-root /abs/path/to/workspace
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
| `--hmac-key-file <PATH>` | unset | Path to persistent HMAC key file (>=16 bytes) for approval signatures and checkpoints. Required on both `proxy` and `replay` to replay human-approved records with `drifts=0`. |
| `--checkpoint <PATH>` | unset | External HMAC-signed audit checkpoint file (requires `--hmac-key-file`). |
| `--external-fs-sandbox` | `false` | Trust an OS-sandboxed child server instead of `GuardedFsExecutor` for path-sensitive tools. |
| `--fsync` | `false` | Call `sync_data()` on every audit entry append. |
| `--sqlite` | `false` | Use `SqliteAuditSink` instead of JSONL (requires `--features sqlite`). |

### `doctor`, `explain`, `approvals`, `replay`, and `audit`

```sh
# Static check against a tools/list JSON fixture
agent-guard doctor \
  --policy examples/fixtures/legacy_policy_mismatch.toml \
  --tools examples/fixtures/tools_list_filesystem.json \
  --workspace-root /workspace \
  --allowed-root /workspace

# Isolated dry-run policy evaluation (zero side effects, zero audit writes)
agent-guard explain \
  --policy examples/strict_mcp_filesystem_policies.toml \
  --request examples/fixtures/explain_allow.json \
  --workspace-root /workspace

# Manage pending approvals over Unix socket
agent-guard approvals list --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token
agent-guard approvals approve --request-id <REQUEST_ID> --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token
agent-guard approvals deny --request-id <REQUEST_ID> --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token

# Replay, summarize, and export redacted diagnostic copy (add --sqlite with --features sqlite)
agent-guard replay \
  --policy ~/.config/agent-guard/policies.toml \
  --audit ~/.config/agent-guard/claude/audit.jsonl \
  --hmac-key-file ~/.config/agent-guard/claude/hmac.key \
  --checkpoint ~/.config/agent-guard/claude/audit.checkpoint
agent-guard audit summary --audit ~/.config/agent-guard/claude/audit.jsonl --json
agent-guard audit export --audit ~/.config/agent-guard/claude/audit.jsonl --out ./audit.redacted.json --json
```

---

## Development & Verification

```sh
cargo fmt --all -- --check

# Default features
cargo check --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# Optional feature matrix
cargo clippy --locked --workspace --all-targets --features sqlite -- -D warnings
cargo test --locked --workspace --features sqlite
cargo clippy --locked --workspace --all-targets --features http -- -D warnings
cargo test --locked --workspace --features http
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features

# Standalone demo
sh examples/demo.sh
```

---

## Security & License

See [SECURITY.md](SECURITY.md) for the threat model, primary-log vs. redacted-export guarantees, macOS same-user Unix-socket trust boundary, and private vulnerability reporting via [GitHub Security Advisories](https://github.com/fabmas787/agent-guard/security/advisories/new).

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
