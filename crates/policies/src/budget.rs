use std::collections::BTreeMap;
use std::sync::Mutex;

use agent_guard_core::{
    Clock, CoreError, PolicyContext, PolicyRule, ReasonCode, RuleVerdict, ToolRequest,
};
use serde::{Deserialize, Serialize};

use crate::error::PolicyError;
use crate::tool_list::{ToolPatternMatcher, push_fp_bytes, push_fp_strs};

const DEFAULT_MAX_TRACKED_BUCKETS: usize = 10_000;

/// Aggregation scope for `RateBudgetRule` counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetScope {
    #[default]
    Global,
    PerActor,
    PerTool,
    PerActorAndTool,
}

/// Configuration for `RateBudgetRule`.
#[derive(Debug, Clone)]
pub struct RateBudgetConfig {
    pub id: String,
    pub tool_patterns: Vec<String>,
    pub window_ns: i64,
    pub max_calls_per_window: Option<u64>,
    pub max_total_calls: Option<u64>,
    pub max_total_cost_units: Option<u64>,
    pub default_cost_per_call: u64,
    pub scope: BudgetScope,
    pub max_tracked_buckets: usize,
}

impl RateBudgetConfig {
    #[must_use]
    pub fn new(id: impl Into<String>, window_ns: i64) -> Self {
        Self {
            id: id.into(),
            tool_patterns: Vec::new(),
            window_ns,
            max_calls_per_window: None,
            max_total_calls: None,
            max_total_cost_units: None,
            default_cost_per_call: 1,
            scope: BudgetScope::Global,
            max_tracked_buckets: DEFAULT_MAX_TRACKED_BUCKETS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum BucketKey {
    Global,
    PerActor(String),
    PerTool(String),
    PerActorAndTool { actor: String, tool: String },
}

#[derive(Debug, Clone, Copy)]
struct BucketState {
    window_start_ns: i64,
    window_calls: u64,
    total_calls: u64,
    total_cost: u64,
}

/// Deterministic rate-limit and cost-budget rule driven exclusively by injected `&dyn Clock`.
#[derive(Debug)]
pub struct RateBudgetRule {
    id: String,
    tool_matcher: ToolPatternMatcher,
    window_ns: i64,
    max_calls_per_window: Option<u64>,
    max_total_calls: Option<u64>,
    max_total_cost_units: Option<u64>,
    default_cost_per_call: u64,
    scope: BudgetScope,
    max_tracked_buckets: usize,
    buckets: Mutex<BTreeMap<BucketKey, BucketState>>,
    fingerprint: Vec<u8>,
}

impl RateBudgetRule {
    /// Constructs a `RateBudgetRule` from `RateBudgetConfig`.
    pub fn from_config(cfg: RateBudgetConfig) -> Result<Self, PolicyError> {
        if cfg.id.trim().is_empty() {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "id".to_owned(),
                message: "rule id must not be empty".to_owned(),
            });
        }
        if cfg.window_ns <= 0 {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "window_ns".to_owned(),
                message: "window_ns must be > 0".to_owned(),
            });
        }
        if cfg.max_tracked_buckets == 0 {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "max_tracked_buckets".to_owned(),
                message: "max_tracked_buckets must be > 0".to_owned(),
            });
        }

        let tool_matcher = ToolPatternMatcher::from_patterns(&cfg.tool_patterns)?;

        let mut fingerprint = Vec::new();
        push_fp_bytes(&mut fingerprint, b"rate_budget");
        push_fp_strs(&mut fingerprint, &cfg.tool_patterns);
        fingerprint.extend_from_slice(&cfg.window_ns.to_le_bytes());
        for opt in [
            cfg.max_calls_per_window,
            cfg.max_total_calls,
            cfg.max_total_cost_units,
        ] {
            fingerprint.push(u8::from(opt.is_some()));
            if let Some(v) = opt {
                fingerprint.extend_from_slice(&v.to_le_bytes());
            }
        }
        fingerprint.extend_from_slice(&cfg.default_cost_per_call.to_le_bytes());
        let scope_byte = match cfg.scope {
            BudgetScope::Global => 0u8,
            BudgetScope::PerActor => 1,
            BudgetScope::PerTool => 2,
            BudgetScope::PerActorAndTool => 3,
        };
        fingerprint.push(scope_byte);
        fingerprint.extend_from_slice(&(cfg.max_tracked_buckets as u64).to_le_bytes());

        Ok(Self {
            id: cfg.id,
            tool_matcher,
            window_ns: cfg.window_ns,
            max_calls_per_window: cfg.max_calls_per_window,
            max_total_calls: cfg.max_total_calls,
            max_total_cost_units: cfg.max_total_cost_units,
            default_cost_per_call: cfg.default_cost_per_call,
            scope: cfg.scope,
            max_tracked_buckets: cfg.max_tracked_buckets,
            buckets: Mutex::new(BTreeMap::new()),
            fingerprint,
        })
    }

    fn scope_key(&self, req: &ToolRequest) -> BucketKey {
        match self.scope {
            BudgetScope::Global => BucketKey::Global,
            BudgetScope::PerActor => BucketKey::PerActor(req.actor.agent_id.clone()),
            BudgetScope::PerTool => BucketKey::PerTool(canonical_tool_key(req)),
            BudgetScope::PerActorAndTool => BucketKey::PerActorAndTool {
                actor: req.actor.agent_id.clone(),
                tool: canonical_tool_key(req),
            },
        }
    }

    fn request_cost(&self, req: &ToolRequest) -> Result<u64, String> {
        let Some(val) = req.metadata.get("cost_units") else {
            return Ok(self.default_cost_per_call);
        };
        val.as_u64()
            .ok_or_else(|| "metadata `cost_units` must be a non-negative integer".to_owned())
    }
}

impl PolicyRule for RateBudgetRule {
    fn id(&self) -> &str {
        &self.id
    }

    fn evaluate(
        &self,
        req: &ToolRequest,
        _ctx: &PolicyContext,
        clock: &dyn Clock,
    ) -> Result<RuleVerdict, CoreError> {
        if !self.tool_matcher.matches_request(req) {
            return Ok(RuleVerdict::Abstain);
        }

        let cost = match self.request_cost(req) {
            Ok(c) => c,
            Err(reason) => {
                return Ok(RuleVerdict::Deny {
                    reason_code: ReasonCode::DeniedByRule,
                    reason,
                });
            }
        };

        let now_ns = clock.now_ns();
        let key = self.scope_key(req);

        let mut guard = self.buckets.lock().map_err(|_| CoreError::RuleEvaluation {
            rule_id: self.id.clone(),
            message: "rate/budget mutex poisoned".to_owned(),
        })?;

        let existing = guard.get(&key).copied();
        if existing.is_none() && guard.len() >= self.max_tracked_buckets {
            if self.max_total_calls.is_none() && self.max_total_cost_units.is_none() {
                guard.retain(|_, st| {
                    now_ns
                        .checked_sub(st.window_start_ns)
                        .is_some_and(|elapsed| elapsed < self.window_ns)
                });
            }
            if guard.len() >= self.max_tracked_buckets {
                return Ok(RuleVerdict::Deny {
                    reason_code: ReasonCode::DeniedByRule,
                    reason: "rate/budget tracked bucket limit exceeded (fail-closed)".to_owned(),
                });
            }
        }
        let (next_window_start, window_calls_base, total_calls_base, total_cost_base) =
            if let Some(state) = existing {
                if now_ns < state.window_start_ns {
                    return Ok(RuleVerdict::Deny {
                        reason_code: ReasonCode::DeniedByRule,
                        reason: "clock regression detected in rate/budget rule (fail-closed)"
                            .to_owned(),
                    });
                }
                let Some(elapsed) = now_ns.checked_sub(state.window_start_ns) else {
                    return Ok(RuleVerdict::Deny {
                        reason_code: ReasonCode::DeniedByRule,
                        reason: "timestamp arithmetic overflow in rate/budget rule".to_owned(),
                    });
                };
                if elapsed >= self.window_ns {
                    (now_ns, 0, state.total_calls, state.total_cost)
                } else {
                    (
                        state.window_start_ns,
                        state.window_calls,
                        state.total_calls,
                        state.total_cost,
                    )
                }
            } else {
                (now_ns, 0, 0, 0)
            };

        let Some(next_window_calls) = window_calls_base.checked_add(1) else {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason: "window call counter overflow (fail-closed)".to_owned(),
            });
        };
        let Some(next_total_calls) = total_calls_base.checked_add(1) else {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason: "total call counter overflow (fail-closed)".to_owned(),
            });
        };
        let Some(next_total_cost) = total_cost_base.checked_add(cost) else {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason: "total cost budget overflow (fail-closed)".to_owned(),
            });
        };

        if let Some(limit) = self.max_calls_per_window
            && next_window_calls > limit
        {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason: format!("rate limit exceeded: {next_window_calls} > {limit} calls/window"),
            });
        }
        if let Some(limit) = self.max_total_calls
            && next_total_calls > limit
        {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason: format!("total call budget exceeded: {next_total_calls} > {limit}"),
            });
        }
        if let Some(limit) = self.max_total_cost_units
            && next_total_cost > limit
        {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason: format!("total cost budget exceeded: {next_total_cost} > {limit}"),
            });
        }

        guard.insert(
            key,
            BucketState {
                window_start_ns: next_window_start,
                window_calls: next_window_calls,
                total_calls: next_total_calls,
                total_cost: next_total_cost,
            },
        );

        Ok(RuleVerdict::Abstain)
    }

    fn config_fingerprint(&self) -> Vec<u8> {
        self.fingerprint.clone()
    }
}

fn canonical_tool_key(req: &ToolRequest) -> String {
    let bare = req.tool_name.to_ascii_lowercase();
    match &req.namespace {
        Some(ns) => format!("{}::{}", ns.to_ascii_lowercase(), bare),
        None => bare,
    }
}
