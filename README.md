# agent-guard

A **deterministic execution proxy and policy guardrail engine** written in Rust for AI agents.

Large language models are probabilistic, but executing shell commands, modifying filesystems, querying databases, or calling external APIs requires **strict, verifiable boundaries**. `agent-guard` sits between AI agents and real-world tools to enforce explicit policies *before* side effects happen, record tamper-evident execution traces, and support deterministic replay.

Architectural invariants and contribution rules are defined in [AGENTS.md](AGENTS.md). Historical architecture notes are archived in [docs/implementation_plan.md](docs/implementation_plan.md).

---

## Prerequisites

- **Rust 1.89+** (`edition = "2024"`, `rust-version = "1.89"` in [Cargo.toml](Cargo.toml))
- **Python 3** (optional, only for running the Quickstart mock MCP server in [examples/mock_mcp_server.py](examples/mock_mcp_server.py))

---

## Why `agent-guard`?

* **Fail-Closed & Deny-Overrides:** Missing rules, unanimous abstentions, or evaluation errors default to blocking execution rather than failing open.
* **Deterministic Policy Evaluation:** Security verdicts rely on explicit rules (allow/deny lists, path/argument checks, rate/budget limits) rather than asking an LLM to act as a judge.
* **Single-Use Execution Permits:** Guarded execution requires a non-forgeable, affine permit (`ExecutionPermit`) so side effects cannot bypass policy evaluation.
* **Auditability & Replay:** Append-only execution traces with a SHA-256 hash chain capture inputs, policy decisions, and tool outcomes for tamper detection and deterministic policy replay.
* **Memory-Safe & Low Overhead in Rust:** Built as a modular Cargo workspace with strict lints (`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`) and no `unsafe` code (`unsafe_code = "forbid"`).

---

## Quickstart (First Success in 2 Minutes)

Run `agent-guard` end-to-end against the included mock MCP STDIO server ([examples/mock_mcp_server.py](examples/mock_mcp_server.py)) and demo policy ([examples/quickstart_policies.toml](examples/quickstart_policies.toml)):

1. Create a demo workspace and build the proxy binary:

```bash
mkdir -p /tmp/agent-guard-demo
printf 'hello from workspace\n' > /tmp/agent-guard-demo/hello.txt
rm -f /tmp/agent-guard-demo/audit.jsonl
cargo build -p agent-guard-proxy
```

2. Send four JSON-RPC 2.0 requests (`tools/list`, an allowed `read_file`, a denied `rm_rf`, and a path-traversal `read_file` attempt) through `agent-guard` wrapping the mock MCP server:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/agent-guard-demo/hello.txt"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rm_rf","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/agent-guard-demo/../../etc/passwd"}}}' \
| ./target/debug/agent-guard proxy \
    --policy examples/quickstart_policies.toml \
    --audit /tmp/agent-guard-demo/audit.jsonl \
    --workspace-root /tmp/agent-guard-demo \
    --allowed-root /tmp/agent-guard-demo \
    -- python3 "$PWD/examples/mock_mcp_server.py"
```

Expected behavior:
- `id: 1` (`tools/list`) and `id: 2` (`read_file` inside `/tmp/agent-guard-demo`) are forwarded to the mock server and return `"hello from workspace\n"`.
- `id: 3` (`rm_rf`) and `id: 4` (`../../etc/passwd`) are blocked before reaching the child server with JSON-RPC error `-32001` (`"Tool call denied by agent-guard policy"`).

3. Verify and deterministically replay the recorded audit log:

```bash
./target/debug/agent-guard replay \
  --policy examples/quickstart_policies.toml \
  --audit /tmp/agent-guard-demo/audit.jsonl
```

Expected output:

```text
Replay complete: total=3, matched=3, drifts=0
```

---

## Connecting a Real MCP Client

Any MCP STDIO client can wrap a downstream tool server by pointing the client's `command` to `agent-guard` and placing the downstream server command after `--`. Keep `allowed_roots` in your `policies.toml` aligned with `--workspace-root` and `--allowed-root`.

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "/abs/path/to/agent-guard",
      "args": [
        "proxy",
        "--policy", "/abs/path/to/policies.toml",
        "--audit", "/abs/path/to/audit.jsonl",
        "--workspace-root", "/abs/path/to/workspace",
        "--allowed-root", "/abs/path/to/workspace",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/abs/path/to/workspace"
      ]
    }
  }
}
```

### Cursor / VS Code (`mcp.json`)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "/abs/path/to/agent-guard",
      "args": [
        "proxy",
        "--policy", "/abs/path/to/policies.toml",
        "--audit", "/abs/path/to/audit.jsonl",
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

* `crates/core` (`agent-guard-core`) — Domain models (`ToolRequest`, `PolicyDecision`, `ExecutionTrace`), `PolicyRule` and `PolicyEngine` traits, single-use `ExecutionPermit`, `ApprovalChallenge`/`ApprovalReceipt`, and extension traits (`PolicySource`, `ApprovalProvider`, `GuardedExecutor`). Kept free of I/O, network, and wall-clock dependencies for pure, deterministic testing.
* `crates/policies` (`agent-guard-policies`) — Deterministic rules (`ToolListRule`, `ArgMatcherRule`, `PathTraversalGuardRule`, `RateBudgetRule`) and `LocalTomlPolicySource` loaded from declarative configuration (see [configs/policies.toml](configs/policies.toml)).
* `crates/audit` (`agent-guard-audit`) — Append-only `JsonlAuditSink` (SHA-256 hash chain), optional `SqliteAuditSink` (`sqlite` feature, WAL mode + immutability triggers), and deterministic `ReplayEngine` to re-evaluate recorded traces against policy rules.
* `crates/proxy` (`agent-guard-proxy`) — `agent-guard` CLI binary orchestrating policy evaluation, TOCTOU-safe runtime path verification (`RuntimePathVerifier`), `TerminalApprovalProvider`, guarded MCP STDIO and optional HTTP JSON-RPC (`http` feature) proxying, and audit replay.
* `configs/` & `examples/` — Example policy configurations ([configs/policies.toml](configs/policies.toml)) and runnable Quickstart assets ([examples/quickstart_policies.toml](examples/quickstart_policies.toml), [examples/mock_mcp_server.py](examples/mock_mcp_server.py)).

---

## Project Status

All four workspace crates (`agent-guard-core`, `agent-guard-policies`, `agent-guard-audit`, `agent-guard-proxy`)—including optional `SqliteAuditSink` (`--features sqlite`) and HTTP JSON-RPC proxy (`--features http`)—are implemented and verified with GitHub Actions CI.

---

## Development & Verification

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Include optional SQLite audit and HTTP JSON-RPC transport features
cargo check --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

---

## CLI Usage

### Start the MCP STDIO Proxy

```bash
cargo run -p agent-guard-proxy -- proxy \
  --policy configs/policies.toml \
  --audit ./audit.jsonl \
  --workspace-root /workspace \
  --allowed-root /workspace \
  -- /path/to/mcp-server --stdio
```

Pass `--interactive-approval` to prompt on `/dev/tty` when a rule returns `RequireApproval`, `--fsync` to flush each audit record to disk, and `--sqlite` (when built with `--features sqlite`) to persist to a SQLite database instead of JSONL.

### Start the HTTP JSON-RPC Proxy

```bash
cargo run -p agent-guard-proxy --features http -- proxy-http \
  --policy configs/policies.toml \
  --audit ./audit.jsonl \
  --listen 127.0.0.1:8080 \
  --upstream http://127.0.0.1:9000/rpc \
  --workspace-root /workspace \
  --allowed-root /workspace
```

### Verify and Replay an Audit Log

```bash
cargo run -p agent-guard-proxy -- replay \
  --policy configs/policies.toml \
  --audit ./audit.jsonl
```

Pass `--sqlite` (with `--features sqlite`) to replay a SQLite audit database, and `--json` for a structured report; the command exits with a non-zero status code if hash-chain tampering or policy drift is detected.

---

## Roadmap

* **Phase 1 (Complete):** Core domain models, affine `ExecutionPermit`, deterministic `PolicyEngine`, and invariant/determinism test suites.
* **Phase 2 (Complete):** Deterministic policy rules (`ToolListRule`, `ArgMatcherRule`, `PathTraversalGuardRule`, `RateBudgetRule`), `LocalTomlPolicySource`, and evasion tests.
* **Phase 3 (Complete):** Append-only `JsonlAuditSink` with SHA-256 hash chain, `ReplayEngine`, MCP STDIO proxy, and runtime anti-TOCTOU path verification.
* **Phase 4 (Complete / Ongoing):** `SqliteAuditSink` (`sqlite` feature), HTTP JSON-RPC transport (`http` feature), and GitHub Actions CI. Future extensions: async human-in-the-loop approvals and centralized policy distribution.

---

## Security Note

`agent-guard` provides **defense-in-depth and deterministic execution control** around agent tool calls. It should be paired with OS sandboxing, least-privilege credentials, and network controls—not treated as a silver bullet against all system vulnerabilities. See [SECURITY.md](SECURITY.md) for private vulnerability reporting.

---

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
* MIT License ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
