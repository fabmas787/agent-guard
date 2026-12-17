use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use agent_guard_core::{CoreError, PolicyRule, PolicySource};
use serde::Deserialize;

use crate::arg_matcher::{ArgMatcherConfig, ArgMatcherRule};
use crate::budget::{BudgetScope, RateBudgetConfig, RateBudgetRule};
use crate::error::PolicyError;
use crate::path_guard::{
    DEFAULT_MAX_DECODE_PASSES, DEFAULT_PATH_FIELDS, PathTraversalConfig, PathTraversalGuardRule,
};
use crate::tool_list::ToolListRule;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    rules: Vec<RuleConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RuleConfig {
    ToolList {
        id: String,
        #[serde(default)]
        allowlist: Vec<String>,
        #[serde(default)]
        denylist: Vec<String>,
        #[serde(default)]
        require_approval: Vec<String>,
        #[serde(default = "default_true")]
        case_insensitive: bool,
    },
    ArgMatcher {
        id: String,
        #[serde(default)]
        tool_patterns: Vec<String>,
        #[serde(default)]
        target_fields: BTreeSet<String>,
        #[serde(default)]
        inspect_shell_fields: BTreeSet<String>,
        #[serde(default)]
        denied_commands: BTreeSet<String>,
        #[serde(default)]
        deny_regexes: Vec<String>,
        #[serde(default = "default_true")]
        block_shell_metacharacters: bool,
        #[serde(default = "default_max_depth")]
        max_json_depth: usize,
        #[serde(default = "default_max_bytes")]
        max_value_bytes: usize,
    },
    PathTraversal {
        id: String,
        #[serde(default)]
        tool_patterns: Vec<String>,
        allowed_roots: Vec<String>,
        #[serde(default)]
        path_fields: BTreeSet<String>,
        #[serde(default = "default_decode_passes")]
        max_decode_passes: usize,
        #[serde(default = "default_max_depth")]
        max_json_depth: usize,
    },
    RateBudget {
        id: String,
        #[serde(default)]
        tool_patterns: Vec<String>,
        window_ns: i64,
        #[serde(default)]
        max_calls_per_window: Option<u64>,
        #[serde(default)]
        max_total_calls: Option<u64>,
        #[serde(default)]
        max_total_cost_units: Option<u64>,
        #[serde(default = "default_cost")]
        default_cost_per_call: u64,
        #[serde(default)]
        scope: BudgetScope,
        #[serde(default = "default_max_buckets")]
        max_tracked_buckets: usize,
    },
}

const fn default_true() -> bool {
    true
}

const fn default_max_depth() -> usize {
    32
}

const fn default_max_bytes() -> usize {
    65_536
}

const fn default_decode_passes() -> usize {
    DEFAULT_MAX_DECODE_PASSES
}

const fn default_cost() -> u64 {
    1
}

const fn default_max_buckets() -> usize {
    10_000
}

/// Loads declarative deterministic `PolicyRule` instances from a `policies.toml` document.
#[derive(Debug, Clone)]
pub struct LocalTomlPolicySource {
    parsed: PolicyFile,
}

impl LocalTomlPolicySource {
    /// Parses a `policies.toml` string into a `LocalTomlPolicySource`.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, PolicyError> {
        let parsed: PolicyFile =
            toml::from_str(toml_str).map_err(|e| PolicyError::InvalidConfig {
                message: e.to_string(),
            })?;
        Ok(Self { parsed })
    }

    /// Reads and parses a `policies.toml` file from disk once at construction time.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let content = fs::read_to_string(path.as_ref()).map_err(|e| PolicyError::Io {
            message: format!("failed to read `{}`: {e}", path.as_ref().display()),
        })?;
        Self::from_toml_str(&content)
    }

    /// Returns `(tool_patterns, path_fields)` aggregated from `path_traversal` rules so the
    /// runtime verifier matches the exact same tools and argument fields as the policy.
    #[must_use]
    pub fn runtime_path_scope(&self) -> (Vec<String>, BTreeSet<String>) {
        let mut has_path_rule = false;
        let mut match_all_tools = false;
        let mut tool_patterns = BTreeSet::new();
        let mut path_fields = BTreeSet::new();

        for rule in &self.parsed.rules {
            if let RuleConfig::PathTraversal {
                tool_patterns: rule_tools,
                path_fields: rule_fields,
                ..
            } = rule
            {
                has_path_rule = true;
                if rule_tools.is_empty() {
                    match_all_tools = true;
                } else {
                    tool_patterns.extend(rule_tools.iter().cloned());
                }
                if rule_fields.is_empty() {
                    path_fields.extend(DEFAULT_PATH_FIELDS.iter().map(|s| (*s).to_owned()));
                } else {
                    path_fields.extend(rule_fields.iter().cloned());
                }
            }
        }

        if !has_path_rule {
            return (
                Vec::new(),
                DEFAULT_PATH_FIELDS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            );
        }

        let tools = if match_all_tools {
            Vec::new()
        } else {
            tool_patterns.into_iter().collect()
        };
        (tools, path_fields)
    }

    /// Returns the deduplicated union of `allowed_roots` configured across all `path_traversal`
    /// rules, in deterministic sorted order.
    #[must_use]
    pub fn runtime_allowed_roots(&self) -> Vec<String> {
        let mut roots = BTreeSet::new();
        for rule in &self.parsed.rules {
            if let RuleConfig::PathTraversal { allowed_roots, .. } = rule {
                roots.extend(allowed_roots.iter().cloned());
            }
        }
        roots.into_iter().collect()
    }

    /// Returns the maximum `max_decode_passes` configured across `path_traversal` rules,
    /// defaulting to `DEFAULT_MAX_DECODE_PASSES` when no `path_traversal` rules are present.
    #[must_use]
    pub fn runtime_max_decode_passes(&self) -> usize {
        self.parsed
            .rules
            .iter()
            .filter_map(|rule| match rule {
                RuleConfig::PathTraversal {
                    max_decode_passes, ..
                } => Some(*max_decode_passes),
                _ => None,
            })
            .max()
            .unwrap_or(DEFAULT_MAX_DECODE_PASSES)
    }

    /// Returns `true` if the policy source declares at least one `path_traversal` rule.
    #[must_use]
    pub fn has_path_traversal_rules(&self) -> bool {
        self.parsed
            .rules
            .iter()
            .any(|rule| matches!(rule, RuleConfig::PathTraversal { .. }))
    }
}

impl PolicySource for LocalTomlPolicySource {
    fn load_rules(&self) -> Result<Vec<Box<dyn PolicyRule>>, CoreError> {
        let mut rules: Vec<Box<dyn PolicyRule>> = Vec::with_capacity(self.parsed.rules.len());
        for cfg in &self.parsed.rules {
            let rule: Box<dyn PolicyRule> = match cfg {
                RuleConfig::ToolList {
                    id,
                    allowlist,
                    denylist,
                    require_approval,
                    case_insensitive,
                } => Box::new(ToolListRule::new(
                    id.clone(),
                    allowlist,
                    denylist,
                    require_approval,
                    *case_insensitive,
                )?),
                RuleConfig::ArgMatcher {
                    id,
                    tool_patterns,
                    target_fields,
                    inspect_shell_fields,
                    denied_commands,
                    deny_regexes,
                    block_shell_metacharacters,
                    max_json_depth,
                    max_value_bytes,
                } => Box::new(ArgMatcherRule::from_config(ArgMatcherConfig {
                    id: id.clone(),
                    tool_patterns: tool_patterns.clone(),
                    target_fields: target_fields.clone(),
                    inspect_shell_fields: inspect_shell_fields.clone(),
                    denied_commands: denied_commands.clone(),
                    deny_regex_patterns: deny_regexes.clone(),
                    block_shell_metacharacters: *block_shell_metacharacters,
                    max_json_depth: *max_json_depth,
                    max_value_bytes: *max_value_bytes,
                })?),
                RuleConfig::PathTraversal {
                    id,
                    tool_patterns,
                    allowed_roots,
                    path_fields,
                    max_decode_passes,
                    max_json_depth,
                } => Box::new(PathTraversalGuardRule::from_config(PathTraversalConfig {
                    id: id.clone(),
                    tool_patterns: tool_patterns.clone(),
                    allowed_roots: allowed_roots.clone(),
                    path_fields: path_fields.clone(),
                    max_decode_passes: *max_decode_passes,
                    max_json_depth: *max_json_depth,
                })?),
                RuleConfig::RateBudget {
                    id,
                    tool_patterns,
                    window_ns,
                    max_calls_per_window,
                    max_total_calls,
                    max_total_cost_units,
                    default_cost_per_call,
                    scope,
                    max_tracked_buckets,
                } => Box::new(RateBudgetRule::from_config(RateBudgetConfig {
                    id: id.clone(),
                    tool_patterns: tool_patterns.clone(),
                    window_ns: *window_ns,
                    max_calls_per_window: *max_calls_per_window,
                    max_total_calls: *max_total_calls,
                    max_total_cost_units: *max_total_cost_units,
                    default_cost_per_call: *default_cost_per_call,
                    scope: *scope,
                    max_tracked_buckets: *max_tracked_buckets,
                })?),
            };
            rules.push(rule);
        }
        Ok(rules)
    }
}
