# agent-guard

A **deterministic execution proxy and policy guardrail engine** written in Rust for AI agents.

Large language models are probabilistic, but executing shell commands, modifying filesystems, querying databases, or calling external APIs requires **strict, verifiable boundaries**. `agent-guard` sits between AI agents and real-world tools to enforce explicit policies *before* side effects happen, record tamper-evident execution traces, and support deterministic replay.

Architectural invariants and contribution rules are defined in [AGENTS.md](AGENTS.md).

---

## Why `agent-guard`?

* **Fail-Closed & Deny-Overrides:** Missing rules, unanimous abstentions, or evaluation errors default to blocking execution rather than failing open.
* **Deterministic Policy Evaluation:** Security verdicts rely on explicit rules (allow/deny lists, path/argument checks, rate/budget limits) rather than asking an LLM to act as a judge.
* **Single-Use Execution Permits:** Guarded execution requires a non-forgeable, affine permit (`ExecutionPermit`) so side effects cannot bypass policy evaluation.
* **Auditability & Replay:** Append-only execution traces with a SHA-256 hash chain capture inputs, policy decisions, and tool outcomes for tamper detection and deterministic policy replay.
* **Memory-Safe & Low Overhead in Rust:** Built as a modular Cargo workspace with strict lints (`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`) and no `unsafe` code (`unsafe_code = "forbid"`).

---

## Architecture Overview

`agent-guard` is structured as a modular Rust workspace:

* `crates/core` (`agent-guard-core`) — Domain models (`ToolRequest`, `PolicyDecision`, `ExecutionTrace`), `PolicyRule` and `PolicyEngine` traits, single-use `ExecutionPermit`, `ApprovalChallenge`/`ApprovalReceipt`, and extension traits (`PolicySource`, `ApprovalProvider`, `GuardedExecutor`). Kept free of I/O, network, and wall-clock dependencies for pure, deterministic testing.
* `crates/policies` (`agent-guard-policies`) — Deterministic rules (`ToolListRule`, `ArgMatcherRule`, `PathTraversalGuardRule`, `RateBudgetRule`) and `LocalTomlPolicySource` loaded from declarative configuration (see [configs/policies.toml](configs/policies.toml)).
* `crates/audit` (`agent-guard-audit`) — Append-only `JsonlAuditSink` (SHA-256 hash chain), optional `SqliteAuditSink` (`sqlite` feature, WAL mode + immutability triggers), and deterministic `ReplayEngine` to re-evaluate recorded traces against policy rules.
* `crates/proxy` (`agent-guard-proxy`) — `agent-guard` CLI binary orchestrating policy evaluation, TOCTOU-safe runtime path verification (`RuntimePathVerifier`), `TerminalApprovalProvider`, guarded MCP STDIO and optional HTTP JSON-RPC (`http` feature) proxying, and audit replay.
* `configs/` — Example policy configuration ([configs/policies.toml](configs/policies.toml)).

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

`agent-guard` provides **defense-in-depth and deterministic execution control** around agent tool calls. It should be paired with OS sandboxing, least-privilege credentials, and network controls—not treated as a silver bullet against all system vulnerabilities.

---

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
* MIT License ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
