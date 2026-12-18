use agent_guard_core::{
    ActorContext, FixedClock, PolicyContext, PolicyRule, RequestId, RuleVerdict, ToolRequest,
};
use agent_guard_policies::{BudgetScope, RateBudgetConfig, RateBudgetRule};
use serde_json::json;

fn make_req(actor: &str, cost: Option<serde_json::Value>) -> ToolRequest {
    let mut req = ToolRequest::new(
        RequestId::new("req-budget"),
        "llm_call",
        json!({}),
        ActorContext::new(actor),
    );
    if let Some(c) = cost {
        req = req.with_metadata("cost_units", c);
    }
    req
}

#[test]
fn rate_budget_positive_and_window_reset_via_fixed_clock() -> Result<(), Box<dyn std::error::Error>>
{
    let clock = FixedClock::new(10_000);
    let ctx = PolicyContext::new("prod");

    let mut cfg = RateBudgetConfig::new("rate-1", 1_000);
    cfg.max_calls_per_window = Some(2);
    cfg.max_total_calls = Some(4);
    cfg.scope = BudgetScope::PerActor;
    let rule = RateBudgetRule::from_config(cfg)?;

    assert!(matches!(
        rule.evaluate(&make_req("alice", None), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        rule.evaluate(&make_req("alice", None), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));

    // 3rd call in same window is denied, and does not block a different actor.
    assert!(matches!(
        rule.evaluate(&make_req("alice", None), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));
    assert!(matches!(
        rule.evaluate(&make_req("bob", None), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));

    // Advance clock by window_ns -> alice's window resets deterministically.
    clock.advance_ns(1_000);
    assert!(matches!(
        rule.evaluate(&make_req("alice", None), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));

    Ok(())
}

#[test]
fn rate_budget_negative_cost_budget_and_total_cap() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(5_000);
    let ctx = PolicyContext::new("prod");

    let mut cfg = RateBudgetConfig::new("cost-1", 10_000);
    cfg.max_total_cost_units = Some(10);
    cfg.default_cost_per_call = 3;
    let rule = RateBudgetRule::from_config(cfg)?;

    assert!(matches!(
        rule.evaluate(&make_req("a", Some(json!(6))), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    // 6 + 5 = 11 > 10 -> denied without consuming the remaining 4 units.
    assert!(matches!(
        rule.evaluate(&make_req("a", Some(json!(5))), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));
    // Default cost 3 fits in remaining 4 units (6 + 3 = 9 <= 10).
    assert!(matches!(
        rule.evaluate(&make_req("a", None), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));

    Ok(())
}

#[test]
fn rate_budget_evasion_overflow_negative_cost_and_clock_regression()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(10_000);
    let ctx = PolicyContext::new("prod");

    let mut cfg = RateBudgetConfig::new("evasion-1", 1_000);
    cfg.max_total_cost_units = Some(u64::MAX);
    let rule = RateBudgetRule::from_config(cfg)?;

    // Negative / non-integer cost_units must fail closed.
    assert!(matches!(
        rule.evaluate(&make_req("a", Some(json!(-5))), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));
    assert!(matches!(
        rule.evaluate(&make_req("a", Some(json!("100"))), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // Overflowing cost_units must fail closed.
    assert!(matches!(
        rule.evaluate(&make_req("a", Some(json!(u64::MAX - 1))), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        rule.evaluate(&make_req("a", Some(json!(10))), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // Clock regression must fail closed.
    clock.set_ns(9_999);
    assert!(matches!(
        rule.evaluate(&make_req("a", Some(json!(0))), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    Ok(())
}

#[test]
fn rate_budget_bounds_tracked_buckets_and_evicts_expired_windows()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("prod");

    let mut cfg = RateBudgetConfig::new("bounded", 500);
    cfg.scope = BudgetScope::PerActor;
    cfg.max_tracked_buckets = 2;
    let rule = RateBudgetRule::from_config(cfg)?;

    assert!(matches!(
        rule.evaluate(&make_req("actor-1", None), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        rule.evaluate(&make_req("actor-2", None), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    // 3rd distinct actor inside active window hits bucket cap (fail-closed).
    assert!(matches!(
        rule.evaluate(&make_req("actor-3", None), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // Once window expires and no lifetime caps exist, expired buckets are pruned deterministically.
    clock.advance_ns(500);
    assert!(matches!(
        rule.evaluate(&make_req("actor-3", None), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    Ok(())
}

fn make_tool_req(actor: &str, namespace: Option<&str>, tool: &str) -> ToolRequest {
    let mut req = ToolRequest::new(
        RequestId::new("req-budget-scope"),
        tool,
        json!({}),
        ActorContext::new(actor),
    );
    if let Some(ns) = namespace {
        req = req.with_namespace(ns);
    }
    req
}

#[test]
fn rate_budget_canonicalizes_tool_case_and_avoids_actor_tool_delimiter_collision()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("prod");

    // PerTool: `read_file`, `Read_File`, and `READ_FILE` share a single bucket.
    let mut per_tool_cfg = RateBudgetConfig::new("per-tool", 1_000);
    per_tool_cfg.scope = BudgetScope::PerTool;
    per_tool_cfg.max_calls_per_window = Some(2);
    let per_tool = RateBudgetRule::from_config(per_tool_cfg)?;

    assert!(matches!(
        per_tool.evaluate(&make_tool_req("a", None, "read_file"), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        per_tool.evaluate(&make_tool_req("b", None, "Read_File"), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        per_tool.evaluate(&make_tool_req("c", None, "READ_FILE"), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // Namespace prefix is preserved and canonicalized as lowercase.
    assert!(matches!(
        per_tool.evaluate(&make_tool_req("a", Some("FS"), "Read_File"), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        per_tool.evaluate(&make_tool_req("b", Some("fs"), "read_file"), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        per_tool.evaluate(&make_tool_req("c", Some("Fs"), "READ_FILE"), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // PerActorAndTool: tool casing shares a bucket, while `actor = "a:tool:b"` cannot collide
    // with `actor = "a"` + `tool = "b:tool:..."`.
    let mut per_actor_tool_cfg = RateBudgetConfig::new("per-actor-tool", 1_000);
    per_actor_tool_cfg.scope = BudgetScope::PerActorAndTool;
    per_actor_tool_cfg.max_calls_per_window = Some(2);
    let per_actor_tool = RateBudgetRule::from_config(per_actor_tool_cfg)?;

    assert!(matches!(
        per_actor_tool.evaluate(&make_tool_req("alice", None, "read_file"), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        per_actor_tool.evaluate(&make_tool_req("alice", None, "Read_File"), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        per_actor_tool.evaluate(&make_tool_req("alice", None, "READ_FILE"), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // Exhaust `(actor="a:tool:b", tool="c")` and verify `(actor="a", tool="b:tool:c")` is unaffected.
    assert!(matches!(
        per_actor_tool.evaluate(&make_tool_req("a:tool:b", None, "c"), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        per_actor_tool.evaluate(&make_tool_req("a:tool:b", None, "C"), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        per_actor_tool.evaluate(&make_tool_req("a:tool:b", None, "c"), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));
    assert!(matches!(
        per_actor_tool.evaluate(&make_tool_req("a", None, "b:tool:c"), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));

    Ok(())
}
