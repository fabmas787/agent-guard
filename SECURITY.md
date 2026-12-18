# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.2.x   | :white_check_mark: |
| < 0.2.0 | :x:                |

## Reporting a Vulnerability

**Please do not report security vulnerabilities, policy bypasses, path-traversal escapes, or audit-chain tampering issues through public GitHub issues or pull requests.**

Instead, report them privately via GitHub Security Advisories:

- <https://github.com/fabmas787/agent-guard/security/advisories/new>

When submitting a report, please include:

1. A clear description of the vulnerability or bypass vector (e.g., rule evasion, TOCTOU path escape, JSON-RPC smuggling, or audit hash-chain forgery).
2. A minimal reproducible test case or payload (along with the `policies.toml` configuration used).
3. The affected crate(s) (`agent-guard-core`, `agent-guard-policies`, `agent-guard-audit`, `agent-guard-proxy`), Rust version, and operating system.

### Response Expectations

- We aim to acknowledge receipt of private reports within **72 hours**.
- Confirmed vulnerabilities will be fixed with a regression/evasion test before public disclosure.

## Scope & Threat Model

`agent-guard` provides deterministic policy evaluation, affine `ExecutionPermit` compile-time gating, HMAC-authenticated one-use approval challenges (`ApprovalSigner` / `ApprovalVerifier`), handle-relative filesystem confinement (`GuardedFsExecutor` backed by `cap-std`), and hash-chained audit logs. It is a **defense-in-depth** layer and should be paired with OS-level sandboxing, least-privilege credentials, and network controls.

### Primary Audit Log vs. `audit export` Redaction

Deterministic policy replay requires re-evaluating the exact `ToolRequest` inputs against `PolicyEngine`. Consequently, the **primary replayable audit log** (`audit.jsonl` or SQLite `audit.db`) stores request metadata, `tool_name`, `canonical_digest`, `decision`, `rule_hits`, outcome records, and the **full request arguments in plaintext**. Any secret or file content passed inside tool arguments will be present in the primary log.

To protect the primary audit log:

- Store the audit log, `--policy`, `--hmac-key-file`, `--checkpoint`, and approval socket/token **outside** the exposed `--workspace-root` and `--allowed-root` directories (for example under `~/.config/agent-guard/` or `/var/lib/agent-guard/`).
- Restrict permissions to `0o700` on the control directory and `0o600` on the primary audit log, HMAC key, and checkpoint files.
- Always pair `--audit` with `--checkpoint <path>` and a persistent `--hmac-key-file <path>` stored outside the log's writable trust boundary. A plain SHA-256 hash chain detects accidental corruption and partial edits, whereas an external HMAC checkpoint detects full log rewrites and clean prefix truncations. The same persistent `--hmac-key-file` is also required by `agent-guard replay` to verify human approval receipts across processes; running `proxy` with an approval channel and no `--hmac-key-file` falls back to an ephemeral key (emitting a stderr warning) and cannot be replayed across processes. Starting in `v0.2.1`, both `proxy` and `proxy-http` hydrate stateful rules (`RateBudgetRule`) from the verified existing JSONL or SQLite log at startup so quotas remain durable across restarts and match `agent-guard replay`.

When sharing logs for debugging or incident triage, generate a non-replayable diagnostic view using `agent-guard audit export --out <path>`. By default `audit export` refuses to overwrite an existing output file (preventing accidental destruction of primary logs or prior exports) unless `--overwrite` is explicitly passed. `audit export` verifies the original hash chain first and produces a `RedactedAuditExport` (`export_kind: "diagnostic_redacted"`, `replayable: false`, `redaction_version: 1`, `preserves_original_hashes: true`) that preserves `sequence`, `prev_hash`, `entry_hash`, and `original_canonical_digest` while redacting sensitive keys (`password`, `secret`, `token`, `api_key`, `authorization`, `private_key`, etc.), file contents/edits/payloads (`content`, `contents`, `data`, `edits`, `oldText`, `newText`, `body`, `payload`), inline secret patterns (`Bearer ...`, PEM private key blocks, `sk-`, `ghp_`, `gho_`, `github_pat_`, `AKIA`, `xoxb-`, `xoxp_`, `AIza`), and error/reason strings. `agent-guard replay` explicitly rejects redacted diagnostic exports.

### Unix Socket Approval Channel & macOS Same-User Trust Boundary

When `--approval-socket <path>` is enabled for headless clients, `LocalSocketApprovalBroker` creates a Unix domain socket with `0o700` parent directory permissions, `0o600` socket and token file permissions, and refuses symlinks and non-socket/non-regular files at those paths. Each proxy instance requires its own private socket and token path: on startup, `LocalSocketApprovalBroker` probes any existing socket and refuses to start if an active proxy is already listening (recovering only stale dead sockets), and on exit it performs inode-verified `(dev, ino)` cleanup so one instance can never delete another instance's socket or token. Both `proxy` and `proxy-http` install `SIGTERM`/`SIGINT` handlers before starting `LocalSocketApprovalBroker`: on graceful termination, `LocalSocketApprovalBroker::shutdown()` immediately rejects pending approvals fail-closed (recording closure traces and outcomes) and lets `Drop` perform inode-verified `(dev, ino)` removal of the socket and token file, whereas unclean crashes (`SIGKILL`) intentionally leave the token file intact so startup refuses to overwrite unknown or foreign regular files. Every client connection must pass both OS peer credential verification (`peer_cred().uid() == current_uid()`) and constant-time bearer token verification against the `0o600` token file. Before spawning the downstream MCP server, `agent-guard` scrubs `AGENT_GUARD_APPROVAL_*` environment variables from the child process environment so the downstream server cannot inherit approval credentials.

On macOS and other Unix hosts, the socket approval channel enforces a **same-user process trust boundary** (`uid` equality) rather than per-PID isolation. Any unsandboxed process running under the same local user account can read user-owned `0o600` token files or connect to user-owned `0o600` sockets unless separated by a distinct OS user or container/sandbox profile. Pending approvals also record file-state fingerprints (`FileStateFingerprint`) and verify them immediately before mutating execution, failing closed (`-32003`) if a target file was modified or created concurrently while waiting for human approval.

### Strict Filesystem Confinement Limits

By default (`Strict` mode), `agent-guard` executes all 18 supported filesystem tools locally inside `GuardedFsExecutor` using pre-opened `cap-std::fs::Dir` handles and fails closed on unverified path-sensitive tools. Pre-forward path canonicalization alone cannot eliminate TOCTOU races if a raw pathname is forwarded to an unconstrained child process; therefore, `--external-fs-sandbox` should only be enabled when the downstream MCP server is itself confined by an OS sandbox (such as Seatbelt, Landlock, seccomp, or a container).

Even in `Strict` mode, operators must account for OS filesystem semantics:

- **Hardlinks:** A hardlink inside an allowed root pointing to the same inode as a reserved control file outside or inside the root shares the same `(dev, ino)`. `ReservedPathMatcher` tracks `(dev, ino)` pairs on Unix for existing reserved files and rejects matching inodes across `read`, `write`, `move`, `copy`, `edit`, and `delete` operations, as well as omitting reserved entries from listings and searches. Keeping control files on a separate directory/mount outside the workspace remains essential, because hardlinks cannot cross filesystem boundaries.
- **macOS APFS Case & Unicode Equivalence:** APFS is typically case-insensitive and Unicode-normalizing. `PathTraversalGuardRule` (`case_insensitive_reserved = true` by default) and `ReservedPathMatcher` perform case-folded comparisons and canonical path resolution alongside `(dev, ino)` checks so case-variant paths (e.g., `Policies.TOML` or `/tmp` vs `/private/tmp`) cannot bypass reserved-path protection.
- **Unmapped Non-FS Tools:** `Strict` mode confines the 18 built-in filesystem tools and blocks unverified path-sensitive tools. Non-filesystem tools (such as shell or network tools) forwarded to a downstream server are governed by `ToolListRule`, `ArgMatcherRule`, and `RateBudgetRule`, not `cap-std` directory handles.

### Shell & HTTP Proxy Boundaries

- **Shell matcher boundary:** `ArgMatcherRule` inspects POSIX/Bourne-style shells and Windows shells (`cmd`, `pwsh`, `powershell`) up to `MAX_SHELL_NESTING_DEPTH`, and fails closed on unanalyzable modes (`sh -s`, PowerShell `-EncodedCommand`, inline `python -c` / `node -e` / `php -r`, or malformed quoting).
- **HTTP proxy boundary:** `proxy-http` binds to loopback (`127.0.0.1`) by default and refuses non-loopback bindings unless `--allow-non-loopback` and bearer authentication (`--auth-token-env` or `--auth-token-file`) are both configured. It exposes JSON-RPC 2.0 over HTTP rather than full MCP Streamable HTTP.
- **MCP negotiation control methods:** Alongside `initialize`, `SAFE_CONTROL_METHODS` permits read-only `server/discover` (MCP `2026-07-28`) to support modern discovery and `auto` fallback negotiation on STDIO; unknown JSON-RPC methods continue to fail closed (`default_deny_no_matching_rule`).
