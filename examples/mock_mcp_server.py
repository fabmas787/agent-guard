#!/usr/bin/env python3
"""Minimal JSON-RPC 2.0 STDIO mock MCP server for the agent-guard Quickstart."""

import json
import pathlib
import sys


def respond(rpc_id, result=None, error=None):
    payload = {"jsonrpc": "2.0", "id": rpc_id}
    if error is not None:
        payload["error"] = error
    else:
        payload["result"] = result
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def handle_request(msg):
    rpc_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    # Ignore JSON-RPC notifications (no "id").
    if rpc_id is None:
        return

    if method == "initialize":
        respond(
            rpc_id,
            result={
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-mcp-server", "version": "0.1.0"},
            },
        )
    elif method == "tools/list":
        respond(
            rpc_id,
            result={
                "tools": [
                    {
                        "name": "read_file",
                        "description": "Read a UTF-8 file inside the workspace.",
                    },
                    {
                        "name": "run_command",
                        "description": "Echo a shell command (mocked).",
                    },
                    {
                        "name": "rm_rf",
                        "description": "Simulated dangerous tool (blocked by policy).",
                    },
                ]
            },
        )
    elif method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments") or {}
        if tool_name == "read_file":
            target = arguments.get("path", "")
            try:
                content = pathlib.Path(target).read_text(encoding="utf-8")
                respond(rpc_id, result={"content": [{"type": "text", "text": content}]})
            except OSError as exc:
                respond(
                    rpc_id,
                    result={
                        "isError": True,
                        "content": [{"type": "text", "text": str(exc)}],
                    },
                )
        else:
            respond(
                rpc_id,
                result={
                    "content": [
                        {
                            "type": "text",
                            "text": f"mock executed `{tool_name}` with {json.dumps(arguments)}",
                        }
                    ]
                },
            )
    else:
        respond(
            rpc_id,
            error={"code": -32601, "message": f"Method not found: {method}"},
        )


def main():
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            respond(None, error={"code": -32700, "message": f"Parse error: {exc}"})
            continue
        handle_request(msg)


if __name__ == "__main__":
    main()
