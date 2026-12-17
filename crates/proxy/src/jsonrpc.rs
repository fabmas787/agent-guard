use serde_json::{Value, json};

use crate::pipeline::PipelineOutcome;

/// Safe, read-only/control MCP JSON-RPC methods permitted to pass through without
/// tool execution policy evaluation.
pub const SAFE_CONTROL_METHODS: [&str; 9] = [
    "initialize",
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
                "reason": decision.reason,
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
                "reason": reason,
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
                "reason": reason,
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
