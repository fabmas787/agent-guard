use agent_guard_core::{
    ActorContext, FixedClock, PolicyContext, PolicyRule, ReasonCode, RequestId, RuleVerdict,
    ToolRequest,
};
use agent_guard_policies::ToolListRule;
use serde_json::json;

fn req_with_tool(tool_name: &str, namespace: Option<&str>) -> ToolRequest {
    let mut req = ToolRequest::new(
        RequestId::new("req-tool-list"),
        tool_name,
        json!({}),
        ActorContext::new("agent"),
    );
    if let Some(ns) = namespace {
        req = req.with_namespace(ns);
    }
    req
}

#[test]
fn tool_list_positive_allow_and_abstain() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("prod");
    let rule = ToolListRule::new(
        "tool-list",
        &["fs::read_*".to_owned(), "echo".to_owned()],
        &["shell::*".to_owned(), "rm".to_owned()],
        &["db::drop_*".to_owned()],
        true,
    )?;

    assert!(matches!(
        rule.evaluate(&req_with_tool("read_file", Some("fs")), &ctx, &clock)?,
        RuleVerdict::Allow { .. }
    ));
    assert!(matches!(
        rule.evaluate(&req_with_tool("ECHO", None), &ctx, &clock)?,
        RuleVerdict::Allow { .. }
    ));
    assert!(matches!(
        rule.evaluate(&req_with_tool("unknown_tool", None), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    Ok(())
}

#[test]
fn tool_list_negative_deny_and_require_approval() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("prod");
    let rule = ToolListRule::new(
        "tool-list",
        &["*".to_owned()],
        &["rm".to_owned(), "shell::exec".to_owned()],
        &["db::migrate".to_owned()],
        true,
    )?;

    let denied = rule.evaluate(&req_with_tool("exec", Some("shell")), &ctx, &clock)?;
    assert!(matches!(
        denied,
        RuleVerdict::Deny {
            reason_code: ReasonCode::DeniedByRule,
            ..
        }
    ));

    let approval = rule.evaluate(&req_with_tool("migrate", Some("db")), &ctx, &clock)?;
    assert!(matches!(approval, RuleVerdict::RequireApproval { .. }));
    Ok(())
}

#[test]
fn tool_list_evasion_namespace_prefix_zero_width_and_whitespace()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("prod");
    let rule = ToolListRule::new(
        "tool-list",
        &["*".to_owned()],
        &["rm".to_owned()],
        &[],
        true,
    )?;

    // Namespace prefixing cannot bypass bare tool denylist.
    let ns_bypass = rule.evaluate(&req_with_tool("rm", Some("safe_ns")), &ctx, &clock)?;
    assert!(matches!(ns_bypass, RuleVerdict::Deny { .. }));

    // Zero-width space and BOM in tool_name must be denied.
    let zwsp = rule.evaluate(&req_with_tool("ec\u{200B}ho", None), &ctx, &clock)?;
    assert!(matches!(zwsp, RuleVerdict::Deny { .. }));

    let bom = rule.evaluate(&req_with_tool("\u{FEFF}echo", None), &ctx, &clock)?;
    assert!(matches!(bom, RuleVerdict::Deny { .. }));

    // Leading/trailing whitespace or control characters must be denied.
    let padded = rule.evaluate(&req_with_tool(" echo ", None), &ctx, &clock)?;
    assert!(matches!(padded, RuleVerdict::Deny { .. }));

    let ctrl = rule.evaluate(&req_with_tool("echo\n", None), &ctx, &clock)?;
    assert!(matches!(ctrl, RuleVerdict::Deny { .. }));

    // Empty namespace must be denied.
    let empty_ns = rule.evaluate(&req_with_tool("echo", Some("")), &ctx, &clock)?;
    assert!(matches!(empty_ns, RuleVerdict::Deny { .. }));

    // `ns::tool` packed inside `tool_name` with `namespace = None` (MCP style) must still match denylist.
    let packed_ns = rule.evaluate(&req_with_tool("safe::rm", None), &ctx, &clock)?;
    assert!(matches!(packed_ns, RuleVerdict::Deny { .. }));

    Ok(())
}
