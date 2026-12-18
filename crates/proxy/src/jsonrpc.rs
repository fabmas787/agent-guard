use std::path::PathBuf;

use agent_guard_audit::redact_secret_text;
use serde_json::{Value, json};

use crate::pipeline::PipelineOutcome;

/// Safe, read-only/control MCP JSON-RPC methods permitted to pass through without
/// tool execution policy evaluation. Includes `server/discover` for MCP `2026-07-28`
/// version negotiation and capability discovery.
pub const SAFE_CONTROL_METHODS: [&str; 10] = [
    "initialize",
    "server/discover",
    "notifications/initialized",
    "notifications/cancelled",
    "ping",
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
    "logging/setLevel",
];

/// Classification of an incoming single-object JSON-RPC 2.0 frame.
#[derive(Debug, Clone)]
pub enum ClassifiedRpc {
    ControlPassthrough {
        rpc_id: Value,
        canonical_frame: String,
    },
    GuardedTool {
        rpc_id: Value,
        namespace: Option<&'static str>,
        tool_name: String,
        arguments: Value,
        frame: Value,
    },
}

/// Parses and classifies a raw JSON-RPC 2.0 frame fail-closed.
///
/// Rejects invalid JSON (`-32700`), non-object/batch payloads (`-32600`), non-string
/// `method` fields (`-32600`), objects without `method` that are not valid JSON-RPC
/// responses (`-32600`), and `tools/call` frames missing `params.name` (`-32602`).
pub fn classify_jsonrpc_message(raw: &str) -> Result<ClassifiedRpc, Value> {
    let msg: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(err) => {
            return Err(jsonrpc_error(
                Value::Null,
                -32700,
                "Parse error",
                json!({ "detail": err.to_string() }),
            ));
        }
    };

    let Some(obj) = msg.as_object() else {
        return Err(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: JSON-RPC frame must be a single object (batch arrays are not allowed)",
            json!({ "decision": "deny", "reason_code": "malformed_request" }),
        ));
    };

    let rpc_id = obj.get("id").cloned().unwrap_or(Value::Null);

    let Some(method_val) = obj.get("method") else {
        let has_valid_id = obj
            .get("id")
            .is_some_and(|id| id.is_string() || id.is_number() || id.is_null());
        let has_result_xor_error = obj.contains_key("result") ^ obj.contains_key("error");
        if has_valid_id && has_result_xor_error {
            let canonical_frame = serialize_canonical_frame(&msg, &rpc_id)?;
            return Ok(ClassifiedRpc::ControlPassthrough {
                rpc_id,
                canonical_frame,
            });
        }
        return Err(jsonrpc_error(
            rpc_id,
            -32600,
            "Invalid Request: missing `method` on JSON-RPC request",
            json!({ "decision": "deny", "reason_code": "malformed_request" }),
        ));
    };

    let Some(method) = method_val.as_str() else {
        return Err(jsonrpc_error(
            rpc_id,
            -32600,
            "Invalid Request: `method` must be a string",
            json!({ "decision": "deny", "reason_code": "malformed_request" }),
        ));
    };

    if method == "tools/call" {
        let params = obj.get("params");
        let Some(tool_name) = params.and_then(|p| p.get("name")).and_then(Value::as_str) else {
            return Err(jsonrpc_error(
                rpc_id,
                -32602,
                "Invalid params: missing `params.name`",
                json!({ "decision": "deny", "reason_code": "malformed_request" }),
            ));
        };
        let arguments = params
            .and_then(|p| p.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        return Ok(ClassifiedRpc::GuardedTool {
            rpc_id,
            namespace: None,
            tool_name: tool_name.to_owned(),
            arguments,
            frame: msg,
        });
    }

    if SAFE_CONTROL_METHODS.contains(&method) {
        let canonical_frame = serialize_canonical_frame(&msg, &rpc_id)?;
        return Ok(ClassifiedRpc::ControlPassthrough {
            rpc_id,
            canonical_frame,
        });
    }

    let arguments = obj.get("params").cloned().unwrap_or_else(|| json!({}));
    Ok(ClassifiedRpc::GuardedTool {
        rpc_id,
        namespace: Some("mcp"),
        tool_name: method.to_owned(),
        arguments,
        frame: msg,
    })
}

fn serialize_canonical_frame(msg: &Value, rpc_id: &Value) -> Result<String, Value> {
    serde_json::to_string(msg).map_err(|err| {
        jsonrpc_error(
            rpc_id.clone(),
            -32603,
            "Internal error",
            json!({ "detail": err.to_string() }),
        )
    })
}

/// Formats a deterministic `RequestId` string from a transport prefix, JSON-RPC `id`, and sequence.
#[must_use]
pub fn format_request_id(prefix: &str, rpc_id: &Value, seq: u64) -> String {
    match rpc_id {
        Value::String(s) => format!("{prefix}-{s}-{seq}"),
        Value::Number(n) => format!("{prefix}-{n}-{seq}"),
        _ => format!("{prefix}-seq-{seq}"),
    }
}

/// Constructs a JSON-RPC 2.0 error payload.
#[must_use]
pub fn jsonrpc_error(id: Value, code: i64, message: &str, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
            "data": data,
        }
    })
}

/// Classification of an incoming JSON-RPC 2.0 frame received from an upstream MCP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFrame {
    Response {
        id: Value,
        is_mcp_error: bool,
        rpc_error_code: Option<i64>,
        rpc_error_message: Option<String>,
        raw: Value,
    },
    Request {
        id: Value,
        method: String,
        raw: Value,
    },
    Notification {
        method: String,
        raw: Value,
    },
    Malformed,
}

/// Parses and classifies a raw JSON-RPC 2.0 frame emitted by an upstream MCP server.
#[must_use]
pub fn classify_server_frame(raw: &str) -> ServerFrame {
    let Ok(msg) = serde_json::from_str::<Value>(raw) else {
        return ServerFrame::Malformed;
    };
    let Some(obj) = msg.as_object() else {
        return ServerFrame::Malformed;
    };

    if let Some(method_val) = obj.get("method") {
        let Some(method) = method_val.as_str() else {
            return ServerFrame::Malformed;
        };
        if let Some(id) = obj.get("id") {
            if !(id.is_string() || id.is_number() || id.is_null()) {
                return ServerFrame::Malformed;
            }
            return ServerFrame::Request {
                id: id.clone(),
                method: method.to_owned(),
                raw: msg,
            };
        }
        return ServerFrame::Notification {
            method: method.to_owned(),
            raw: msg,
        };
    }

    let Some(id) = obj.get("id") else {
        return ServerFrame::Malformed;
    };
    if !(id.is_string() || id.is_number() || id.is_null()) {
        return ServerFrame::Malformed;
    }
    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    if !(has_result ^ has_error) {
        return ServerFrame::Malformed;
    }

    let is_mcp_error = obj
        .get("result")
        .and_then(|r| r.get("isError"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rpc_error_code = obj
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_i64);
    let rpc_error_message = obj
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    ServerFrame::Response {
        id: id.clone(),
        is_mcp_error,
        rpc_error_code,
        rpc_error_message,
        raw: msg,
    }
}

/// Clamps a client `roots/list` JSON-RPC response so only `allowed_roots` `file://` URIs are exposed.
///
/// Returns `None` if `frame` is not a `roots/list` response containing `result.roots`.
#[must_use]
pub fn clamp_roots_list_response(frame: &Value, allowed_roots: &[PathBuf]) -> Option<Value> {
    let result = frame.get("result")?.as_object()?;
    if !result.get("roots")?.is_array() {
        return None;
    }

    let clamped_roots: Vec<Value> = allowed_roots
        .iter()
        .map(|root| {
            let resolved = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            let uri = format!("file://{}", resolved.display());
            let name = resolved
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| resolved.display().to_string());
            json!({
                "uri": uri,
                "name": name,
            })
        })
        .collect();

    let mut out = frame.clone();
    if let Some(out_roots) = out.get_mut("result").and_then(|r| r.get_mut("roots")) {
        *out_roots = Value::Array(clamped_roots);
    }
    Some(out)
}

/// Filters a server `tools/list` JSON-RPC response using `keep_tool`, preserving `nextCursor` and tool schemas.
///
/// Returns `None` if `frame` is not a `tools/list` response containing `result.tools`.
#[must_use]
pub fn filter_tools_list_response(
    frame: &Value,
    keep_tool: impl Fn(&str) -> bool,
) -> Option<Value> {
    let tools = frame.get("result")?.get("tools")?.as_array()?;
    let filtered: Vec<Value> = tools
        .iter()
        .filter(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(&keep_tool)
        })
        .cloned()
        .collect();

    let mut out = frame.clone();
    if let Some(out_tools) = out.get_mut("result").and_then(|r| r.get_mut("tools")) {
        *out_tools = Value::Array(filtered);
    }
    Some(out)
}

/// Returns a deterministic string key for a JSON-RPC `id` value.
#[must_use]
pub fn rpc_id_key(id: &Value) -> String {
    match id {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        Value::Null => "null".to_owned(),
        other => format!("other:{other}"),
    }
}

/// Constructs a JSON-RPC 2.0 timeout error payload with secret-redacted reason text.
#[must_use]
pub fn timeout_jsonrpc_error(rpc_id: Value, reason: &str) -> Value {
    jsonrpc_error(
        rpc_id,
        -32004,
        "Tool call timed out",
        json!({
            "decision": "timeout",
            "reason": redact_secret_text(reason),
        }),
    )
}

/// Constructs a JSON-RPC 2.0 error payload when the upstream child process is lost.
#[must_use]
pub fn child_lost_jsonrpc_error(rpc_id: Value, reason: &str) -> Value {
    jsonrpc_error(
        rpc_id,
        -32005,
        "Upstream MCP server connection lost",
        json!({
            "decision": "child_lost",
            "reason": redact_secret_text(reason),
        }),
    )
}

/// Maps a blocked `PipelineOutcome` into its JSON-RPC 2.0 error payload, returning `None` for `Executed`.
#[must_use]
pub fn outcome_to_jsonrpc_error<T>(rpc_id: Value, outcome: &PipelineOutcome<T>) -> Option<Value> {
    match outcome {
        PipelineOutcome::Executed { .. } => None,
        PipelineOutcome::Denied { decision, trace } => Some(jsonrpc_error(
            rpc_id,
            -32001,
            "Tool call denied by agent-guard policy",
            json!({
                "decision": "deny",
                "reason_code": decision.reason_code,
                "reason": redact_secret_text(&decision.reason),
                "rule_id": decision.deciding_rule_id,
                "canonical_digest": trace.canonical_digest,
            }),
        )),
        PipelineOutcome::ApprovalRequired {
            decision,
            trace,
            reason,
        } => Some(jsonrpc_error(
            rpc_id,
            -32002,
            "Tool call requires explicit approval",
            json!({
                "decision": "require_approval",
                "reason": redact_secret_text(reason),
                "rule_id": decision.deciding_rule_id,
                "canonical_digest": trace.canonical_digest,
            }),
        )),
        PipelineOutcome::RuntimeBlocked {
            decision,
            trace,
            reason,
        } => Some(jsonrpc_error(
            rpc_id,
            -32003,
            "Tool call blocked by runtime verification",
            json!({
                "decision": "runtime_blocked",
                "reason": redact_secret_text(reason),
                "rule_id": decision.deciding_rule_id,
                "canonical_digest": trace.canonical_digest,
            }),
        )),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{ClassifiedRpc, SAFE_CONTROL_METHODS, classify_jsonrpc_message};

    #[test]
    fn rejects_invalid_json_non_object_and_non_string_method()
    -> Result<(), Box<dyn std::error::Error>> {
        let err_parse = classify_jsonrpc_message("{bad")
            .err()
            .ok_or("expected parse error")?;
        assert_eq!(
            err_parse
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_i64),
            Some(-32700)
        );

        for raw in [
            "[]",
            "123",
            r#"{"jsonrpc":"2.0","id":1,"method":42}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}"#,
        ] {
            let err = classify_jsonrpc_message(raw)
                .err()
                .ok_or("expected -32600 error")?;
            assert_eq!(
                err.get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(Value::as_i64),
                Some(-32600),
                "unexpected error code for `{raw}`"
            );
        }

        let missing_name = classify_jsonrpc_message(
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{}}"#,
        )
        .err()
        .ok_or("expected -32602 error")?;
        assert_eq!(
            missing_name
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_i64),
            Some(-32602)
        );

        Ok(())
    }

    #[test]
    fn classifies_server_frames_and_malformed_inputs() -> Result<(), Box<dyn std::error::Error>> {
        use super::{ServerFrame, classify_server_frame};

        assert_eq!(classify_server_frame("{not-json"), ServerFrame::Malformed);
        assert_eq!(classify_server_frame("[]"), ServerFrame::Malformed);
        assert_eq!(
            classify_server_frame(r#"{"jsonrpc":"2.0","id":1}"#),
            ServerFrame::Malformed
        );

        let ok_resp = classify_server_frame(
            r#"{"jsonrpc":"2.0","id":"r1","result":{"content":[{"type":"text","text":"ok"}]}}"#,
        );
        assert!(matches!(
            ok_resp,
            ServerFrame::Response {
                is_mcp_error: false,
                rpc_error_code: None,
                ..
            }
        ));

        let mcp_err = classify_server_frame(
            r#"{"jsonrpc":"2.0","id":2,"result":{"isError":true,"content":[]}}"#,
        );
        assert!(matches!(
            mcp_err,
            ServerFrame::Response {
                is_mcp_error: true,
                rpc_error_code: None,
                ..
            }
        ));

        let rpc_err = classify_server_frame(
            r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32601,"message":"Method not found"}}"#,
        );
        assert!(matches!(
            rpc_err,
            ServerFrame::Response {
                is_mcp_error: false,
                rpc_error_code: Some(-32601),
                rpc_error_message: Some(_),
                ..
            }
        ));

        let req = classify_server_frame(r#"{"jsonrpc":"2.0","id":10,"method":"roots/list"}"#);
        assert!(matches!(req, ServerFrame::Request { method, .. } if method == "roots/list"));

        let notif = classify_server_frame(
            r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#,
        );
        assert!(matches!(
            notif,
            ServerFrame::Notification { method, .. } if method == "notifications/tools/list_changed"
        ));

        Ok(())
    }

    #[test]
    fn clamps_roots_and_filters_tools_list_preserving_cursor()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::path::PathBuf;

        use super::{clamp_roots_list_response, filter_tools_list_response};

        let roots_resp = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "result": {
                "roots": [
                    { "uri": "file:///", "name": "root" },
                    { "uri": "file:///etc", "name": "etc" }
                ]
            }
        });
        let clamped = clamp_roots_list_response(&roots_resp, &[PathBuf::from("/tmp")])
            .ok_or("expected clamped roots")?;
        let roots = clamped
            .get("result")
            .and_then(|r| r.get("roots"))
            .and_then(Value::as_array)
            .ok_or("expected roots array")?;
        assert_eq!(roots.len(), 1);
        let uri = roots
            .first()
            .and_then(|r| r.get("uri"))
            .and_then(Value::as_str)
            .ok_or("expected uri")?;
        assert!(uri.starts_with("file:///"));
        assert!(!uri.ends_with("file:///"));

        let tools_resp = json!({
            "jsonrpc": "2.0",
            "id": 8,
            "result": {
                "nextCursor": "cursor-2",
                "tools": [
                    { "name": "read_file", "inputSchema": { "type": "object" } },
                    { "name": "shell_exec", "inputSchema": { "type": "object" } }
                ]
            }
        });
        let filtered = filter_tools_list_response(&tools_resp, |name| name == "read_file")
            .ok_or("expected filtered tools")?;
        assert_eq!(
            filtered
                .get("result")
                .and_then(|r| r.get("nextCursor"))
                .and_then(Value::as_str),
            Some("cursor-2")
        );
        let tools = filtered
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array)
            .ok_or("expected tools array")?;
        assert_eq!(tools.len(), 1);
        assert_eq!(
            tools
                .first()
                .and_then(|t| t.get("name"))
                .and_then(Value::as_str),
            Some("read_file")
        );

        Ok(())
    }

    #[test]
    fn redacts_secrets_in_outcome_and_helper_errors() -> Result<(), Box<dyn std::error::Error>> {
        use agent_guard_core::{
            ActorContext, DecisionKind, EvaluationStrategy, FixedClock, PolicyContext,
            PolicyDecision, PolicyEngine, ReasonCode, RequestId, ToolRequest,
        };

        use super::{
            child_lost_jsonrpc_error, outcome_to_jsonrpc_error, rpc_id_key, timeout_jsonrpc_error,
        };
        use crate::pipeline::PipelineOutcome;

        assert_eq!(rpc_id_key(&json!("abc")), "s:abc");
        assert_eq!(rpc_id_key(&json!(42)), "n:42");
        assert_eq!(rpc_id_key(&Value::Null), "null");

        let req = ToolRequest::new(
            RequestId::new("r1"),
            "echo",
            json!({}),
            ActorContext::new("a1"),
        );
        let ctx = PolicyContext::new("local");
        let engine = PolicyEngine::new(vec![], EvaluationStrategy::ShortCircuitOnDeny);
        let eval = engine.evaluate(&req, &ctx, &FixedClock::new(0))?;
        let decision = PolicyDecision {
            kind: DecisionKind::Deny,
            reason_code: ReasonCode::DeniedByRule,
            reason: "blocked token=sk-supersecret123456".to_owned(),
            deciding_rule_id: Some("r".to_owned()),
        };
        let err_payload = outcome_to_jsonrpc_error(
            json!(1),
            &PipelineOutcome::<()>::Denied {
                decision,
                trace: eval.trace,
            },
        )
        .ok_or("expected error payload")?;
        let rendered = err_payload.to_string();
        assert!(!rendered.contains("sk-supersecret123456"));

        let timeout_err = timeout_jsonrpc_error(json!(2), "failed with Bearer ghp_secret123456");
        assert!(!timeout_err.to_string().contains("ghp_secret123456"));

        let child_err = child_lost_jsonrpc_error(json!(3), "crashed with password=hunter2");
        assert!(!child_err.to_string().contains("hunter2"));

        Ok(())
    }

    #[test]
    fn classifies_safe_methods_responses_tools_call_and_guarded_mcp_methods()
    -> Result<(), Box<dyn std::error::Error>> {
        for method in SAFE_CONTROL_METHODS {
            let raw = serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": {}
            }))?;
            assert!(matches!(
                classify_jsonrpc_message(&raw),
                Ok(ClassifiedRpc::ControlPassthrough { .. })
            ));
        }

        for resp_raw in [
            r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#,
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32601,"message":"not found"}}"#,
        ] {
            assert!(matches!(
                classify_jsonrpc_message(resp_raw),
                Ok(ClassifiedRpc::ControlPassthrough { .. })
            ));
        }

        let call = classify_jsonrpc_message(
            r#"{"jsonrpc":"2.0","id":"c1","method":"tools/call","params":{"name":"read_file"}}"#,
        )
        .map_err(|_| "expected tools/call to classify")?;
        match call {
            ClassifiedRpc::GuardedTool {
                namespace,
                tool_name,
                arguments,
                ..
            } => {
                assert_eq!(namespace, None);
                assert_eq!(tool_name, "read_file");
                assert_eq!(arguments, json!({}));
            }
            ClassifiedRpc::ControlPassthrough { .. } => {
                return Err("tools/call must not passthrough".into());
            }
        }

        let discover = classify_jsonrpc_message(
            r#"{"jsonrpc":"2.0","id":9,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#,
        )
        .map_err(|_| "expected server/discover to classify")?;
        assert!(matches!(discover, ClassifiedRpc::ControlPassthrough { .. }));

        let unknown = classify_jsonrpc_message(
            r#"{"jsonrpc":"2.0","id":10,"method":"server/unknown","params":{}}"#,
        )
        .map_err(|_| "expected server/unknown to classify")?;
        match unknown {
            ClassifiedRpc::GuardedTool {
                namespace,
                tool_name,
                ..
            } => {
                assert_eq!(namespace, Some("mcp"));
                assert_eq!(tool_name, "server/unknown");
            }
            ClassifiedRpc::ControlPassthrough { .. } => {
                return Err("server/unknown must not passthrough".into());
            }
        }

        let res_read = classify_jsonrpc_message(
            r#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}"#,
        )
        .map_err(|_| "expected resources/read to classify")?;
        match res_read {
            ClassifiedRpc::GuardedTool {
                namespace,
                tool_name,
                arguments,
                ..
            } => {
                assert_eq!(namespace, Some("mcp"));
                assert_eq!(tool_name, "resources/read");
                assert_eq!(arguments, json!({"uri": "file:///etc/passwd"}));
            }
            ClassifiedRpc::ControlPassthrough { .. } => {
                return Err("resources/read must not passthrough".into());
            }
        }

        Ok(())
    }
}
