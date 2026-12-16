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
