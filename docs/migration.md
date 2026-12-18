# Migrating to Strict MCP Filesystem Profiles & Out-of-Band Approvals

This guide walks through upgrading an existing `agent-guard` deployment from legacy filesystem tool names (`read_file`, `list_dir`) and in-workspace control files to the strict `@modelcontextprotocol/server-filesystem` profile, externalized control files, and headless Unix-socket approvals.

## 1. Upgrade Legacy Tool Names to Real MCP Filesystem Tools

Older configurations used simplified names such as `list_dir`, whereas `@modelcontextprotocol/server-filesystem` exposes `list_directory`, `read_text_file`, `read_multiple_files`, `list_directory_with_sizes`, `directory_tree`, `search_files`, `get_file_info`, `list_allowed_directories`, `read_media_file`, `append_file`, `edit_file`, `create_directory`, `move_file`, `copy_file`, and `delete_file`. When running in default `Strict` filesystem mode, `agent-guard` executes all 18 supported filesystem tools locally through `GuardedFsExecutor` (`cap-std` directory handles) and fails closed on unmapped path-sensitive tools unless `--external-fs-sandbox` is enabled.

Run `agent-guard doctor` against your current policy and a `tools/list` fixture (such as [examples/fixtures/tools_list_filesystem.json](../examples/fixtures/tools_list_filesystem.json)) using `--tools` (or its `--tools-json` alias) to detect mismatches before restarting your MCP client:

```bash
agent-guard doctor \
  --policy examples/fixtures/legacy_policy_mismatch.toml \
  --tools examples/fixtures/tools_list_filesystem.json \
  --workspace-root /workspace \
  --allowed-root /workspace
```

Update your `tool_list` and `path_traversal` rules to use the full MCP filesystem tool names shown in [examples/strict_mcp_filesystem_policies.toml](../examples/strict_mcp_filesystem_policies.toml). Keep `read_file` in `allowlist` only if an older client or test harness still invokes it; keep all mutating tools (`write_file`, `append_file`, `edit_file`, `create_directory`, `move_file`, `copy_file`, `delete_file`) in `require_approval` and include every filesystem tool in `path_traversal.tool_patterns`.

## 2. Enable `protect_control_files = true`

In `[[rules]]` with `type = "path_traversal"`, set `protect_control_files = true` (and `case_insensitive_reserved = true`, which is the default) so both lexical policy evaluation and runtime `GuardedFsExecutor` path verification block access to `agent-guard` control files, SQLite WAL/SHM/journal siblings, HMAC keys, checkpoints, and approval sockets:

```toml
[[rules]]
type = "path_traversal"
id = "strict-mcp-fs-path-jail"
tool_patterns = [
  "read_file", "read_text_file", "read_multiple_files",
  "list_directory", "list_directory_with_sizes", "directory_tree",
  "search_files", "get_file_info", "list_allowed_directories", "read_media_file",
  "write_file", "append_file", "edit_file",
  "create_directory", "move_file", "copy_file", "delete_file",
]
allowed_roots = ["/workspace"]
protect_control_files = true
case_insensitive_reserved = true
```

Enabling `protect_control_files = true` also omits matching reserved entries from `list_directory`, `list_directory_with_sizes`, `directory_tree`, and `search_files` results.

## 3. Relocate Control Files Outside the Workspace Root

Even with `protect_control_files = true`, placing control artifacts inside the exposed workspace increases blast radius if a downstream non-FS tool or external process accesses the workspace directory. Move your policy file, audit log, HMAC key, checkpoint, and approval socket/token into a dedicated host directory outside `/workspace`, such as `~/.config/agent-guard/` or `/var/lib/agent-guard/`, with `0o700` directory permissions and `0o600` file permissions:

```bash
mkdir -p ~/.config/agent-guard
chmod 700 ~/.config/agent-guard
mv /workspace/policies.toml ~/.config/agent-guard/policies.toml
mv /workspace/audit.jsonl ~/.config/agent-guard/audit.jsonl
chmod 600 ~/.config/agent-guard/policies.toml ~/.config/agent-guard/audit.jsonl
```

If you store any additional custom control or secret files inside an allowed root, pass `--reserved-path <PATH>` (repeatable) to `agent-guard proxy` or `proxy-http` so `RuntimePathVerifier` blocks them at runtime.

## 4. Adopt `--approval-socket` for Headless MCP Clients

Desktop and IDE MCP clients (Claude Desktop, Cursor, VS Code) spawn `agent-guard proxy` without a controlling TTY, so `--interactive-approval` cannot prompt on `/dev/tty`. Instead, configure `--approval-socket` and `--approval-token-file` inside a private `0o700` directory per client instance, and pass a persistent `--hmac-key-file` so recorded human approvals can be verified later by `agent-guard replay` with `drifts=0` (running without `--hmac-key-file` uses an ephemeral key and emits a stderr warning).

**Never share `--approval-socket` across concurrent proxy instances.** Each proxy refuses to overwrite an active socket on startup and uses inode-verified cleanup on exit. On `v0.2.0+`, both `proxy` and `proxy-http` handle `SIGTERM`/`SIGINT` gracefully—rejecting pending approvals fail-closed and removing the socket and token file with `(dev, ino)` verification on client stop/restart, while preserving fail-closed protection after `SIGKILL`. On `v0.2.1+`, restarting against an existing JSONL or SQLite log also hydrates stateful `RateBudgetRule` counters from verified traces so quotas remain cumulative and `replay` reports `drifts=0`. For example, give Claude Desktop `/tmp/ag-claude/a.sock` + `~/.config/agent-guard/claude/` and VS Code `/tmp/ag-vscode/a.sock` + `~/.config/agent-guard/vscode/`:

```bash
mkdir -p /tmp/ag-claude ~/.config/agent-guard/claude
chmod 700 /tmp/ag-claude ~/.config/agent-guard/claude

agent-guard proxy \
  --policy ~/.config/agent-guard/policies.toml \
  --audit ~/.config/agent-guard/claude/audit.jsonl \
  --hmac-key-file ~/.config/agent-guard/hmac.key \
  --checkpoint ~/.config/agent-guard/claude/audit.checkpoint \
  --approval-socket /tmp/ag-claude/a.sock \
  --approval-token-file ~/.config/agent-guard/claude/a.token \
  --approval-timeout-secs 120 \
  --approval-queue-limit 32 \
  --workspace-root /workspace \
  --allowed-root /workspace \
  -- npx -y @modelcontextprotocol/server-filesystem@2.5.0 /workspace
```

Note that on macOS the Unix socket path (`sun_path`) is limited to roughly 104 bytes, so keep `--approval-socket` short (for example `/tmp/ag-claude/a.sock`). While a mutating tool call is paused awaiting approval, other non-mutating requests continue executing concurrently. Review and decide pending requests from another terminal:

```bash
agent-guard approvals list --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token
agent-guard approvals approve --request-id <REQUEST_ID> --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token
agent-guard approvals deny --request-id <REQUEST_ID> --socket /tmp/ag-claude/a.sock --token-file ~/.config/agent-guard/claude/a.token
```

## 5. Rolling Back Cleanly

If you need to revert to a previous setup without losing audit continuity:

1. **Preserve the audit chain:** Keep appending to the same `--audit` log file (or start a new dated log file after running `agent-guard replay` and `agent-guard audit summary` on the current one). Never truncate or edit existing JSONL lines in place.
2. **Revert proxy flags:** Remove `--approval-socket`, `--approval-token-file`, `--filter-tools-list`, and any `--fs-max-*` overrides from your client config. If you previously relied on an OS-sanctioned child server for non-standard FS tools, pass `--external-fs-sandbox`.
3. **Revert policy rules:** Restore your prior `policies.toml` backup (or set `protect_control_files = false` if a legacy test requires it) and run `agent-guard explain --workspace-root /workspace` on representative requests to verify expected verdicts before restarting the client.
