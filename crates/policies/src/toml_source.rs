use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use agent_guard_core::{CoreError, PolicyRule, PolicySource};
use serde::{Deserialize, Serialize};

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
        #[serde(default)]
        allowed_non_path_fields: BTreeSet<String>,
        #[serde(default)]
        deny_unknown_fields: bool,
        #[serde(default = "default_decode_passes")]
        max_decode_passes: usize,
        #[serde(default = "default_max_depth")]
        max_json_depth: usize,
        #[serde(default)]
        reserved_paths: Vec<String>,
        #[serde(default)]
        reserved_patterns: Vec<String>,
        #[serde(default)]
        protect_control_files: bool,
        #[serde(default = "default_true")]
        case_insensitive_reserved: bool,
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

/// Per-rule runtime path configuration extracted from `LocalTomlPolicySource`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePathRuleSpec {
    pub tool_patterns: Vec<String>,
    pub allowed_roots: Vec<String>,
    pub path_fields: BTreeSet<String>,
    pub allowed_non_path_fields: BTreeSet<String>,
    pub deny_unknown_fields: bool,
    pub max_decode_passes: usize,
    pub reserved_paths: Vec<String>,
    pub reserved_patterns: Vec<String>,
    pub protect_control_files: bool,
    pub case_insensitive_reserved: bool,
}

/// Inspection summary of a `tool_list` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolListInspection {
    pub id: String,
    pub allowlist: Vec<String>,
    pub denylist: Vec<String>,
    pub require_approval: Vec<String>,
    pub case_insensitive: bool,
}

/// Inspection summary of a `path_traversal` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathRuleInspection {
    pub id: String,
    pub tool_patterns: Vec<String>,
    pub allowed_roots: Vec<String>,
    pub path_fields: BTreeSet<String>,
    pub allowed_non_path_fields: BTreeSet<String>,
    pub deny_unknown_fields: bool,
    pub max_decode_passes: usize,
    pub max_json_depth: usize,
    pub reserved_paths: Vec<String>,
    pub reserved_patterns: Vec<String>,
    pub protect_control_files: bool,
    pub case_insensitive_reserved: bool,
}

/// Inspection summary of an `arg_matcher` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArgMatcherInspection {
    pub id: String,
    pub tool_patterns: Vec<String>,
    pub target_fields: BTreeSet<String>,
    pub inspect_shell_fields: BTreeSet<String>,
    pub denied_commands: BTreeSet<String>,
    pub deny_regexes: Vec<String>,
    pub block_shell_metacharacters: bool,
    pub max_json_depth: usize,
    pub max_value_bytes: usize,
}

/// Inspection summary of a `rate_budget` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RateBudgetInspection {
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

/// Structured inspection view of all rules in a `LocalTomlPolicySource`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct PolicyInspection {
    pub total_rules: usize,
    pub tool_lists: Vec<ToolListInspection>,
    pub path_rules: Vec<PathRuleInspection>,
    pub arg_matchers: Vec<ArgMatcherInspection>,
    pub rate_budgets: Vec<RateBudgetInspection>,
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

    /// Returns per-rule path traversal specifications for runtime path verification.
    #[must_use]
    pub fn runtime_path_specs(&self) -> Vec<RuntimePathRuleSpec> {
        let mut specs = Vec::new();
        for rule in &self.parsed.rules {
            if let RuleConfig::PathTraversal {
                tool_patterns,
                allowed_roots,
                path_fields,
                allowed_non_path_fields,
                deny_unknown_fields,
                max_decode_passes,
                reserved_paths,
                reserved_patterns,
                protect_control_files,
                case_insensitive_reserved,
                ..
            } = rule
            {
                let effective_fields = if path_fields.is_empty() {
                    DEFAULT_PATH_FIELDS
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect()
                } else {
                    path_fields.clone()
                };
                specs.push(RuntimePathRuleSpec {
                    tool_patterns: tool_patterns.clone(),
                    allowed_roots: allowed_roots.clone(),
                    path_fields: effective_fields,
                    allowed_non_path_fields: allowed_non_path_fields.clone(),
                    deny_unknown_fields: *deny_unknown_fields,
                    max_decode_passes: *max_decode_passes,
                    reserved_paths: reserved_paths.clone(),
                    reserved_patterns: reserved_patterns.clone(),
                    protect_control_files: *protect_control_files,
                    case_insensitive_reserved: *case_insensitive_reserved,
                });
            }
        }
        specs
    }

    /// Returns a structured inspection summary of all configured rules for diagnostics (`doctor`).
    #[must_use]
    pub fn inspect(&self) -> PolicyInspection {
        let mut inspection = PolicyInspection {
            total_rules: self.parsed.rules.len(),
            ..PolicyInspection::default()
        };

        for rule in &self.parsed.rules {
            match rule {
                RuleConfig::ToolList {
                    id,
                    allowlist,
                    denylist,
                    require_approval,
                    case_insensitive,
                } => inspection.tool_lists.push(ToolListInspection {
                    id: id.clone(),
                    allowlist: allowlist.clone(),
                    denylist: denylist.clone(),
                    require_approval: require_approval.clone(),
                    case_insensitive: *case_insensitive,
                }),
                RuleConfig::PathTraversal {
                    id,
                    tool_patterns,
                    allowed_roots,
                    path_fields,
                    allowed_non_path_fields,
                    deny_unknown_fields,
                    max_decode_passes,
                    max_json_depth,
                    reserved_paths,
                    reserved_patterns,
                    protect_control_files,
                    case_insensitive_reserved,
                } => {
                    let effective_fields = if path_fields.is_empty() {
                        DEFAULT_PATH_FIELDS
                            .iter()
                            .map(|s| (*s).to_owned())
                            .collect()
                    } else {
                        path_fields.clone()
                    };
                    inspection.path_rules.push(PathRuleInspection {
                        id: id.clone(),
                        tool_patterns: tool_patterns.clone(),
                        allowed_roots: allowed_roots.clone(),
                        path_fields: effective_fields,
                        allowed_non_path_fields: allowed_non_path_fields.clone(),
                        deny_unknown_fields: *deny_unknown_fields,
                        max_decode_passes: *max_decode_passes,
                        max_json_depth: *max_json_depth,
                        reserved_paths: reserved_paths.clone(),
                        reserved_patterns: reserved_patterns.clone(),
                        protect_control_files: *protect_control_files,
                        case_insensitive_reserved: *case_insensitive_reserved,
                    });
                }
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
                } => inspection.arg_matchers.push(ArgMatcherInspection {
                    id: id.clone(),
                    tool_patterns: tool_patterns.clone(),
                    target_fields: target_fields.clone(),
                    inspect_shell_fields: inspect_shell_fields.clone(),
                    denied_commands: denied_commands.clone(),
                    deny_regexes: deny_regexes.clone(),
                    block_shell_metacharacters: *block_shell_metacharacters,
                    max_json_depth: *max_json_depth,
                    max_value_bytes: *max_value_bytes,
                }),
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
                } => inspection.rate_budgets.push(RateBudgetInspection {
                    id: id.clone(),
                    tool_patterns: tool_patterns.clone(),
                    window_ns: *window_ns,
                    max_calls_per_window: *max_calls_per_window,
                    max_total_calls: *max_total_calls,
                    max_total_cost_units: *max_total_cost_units,
                    default_cost_per_call: *default_cost_per_call,
                    scope: *scope,
                    max_tracked_buckets: *max_tracked_buckets,
                }),
            }
        }

        inspection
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
                    allowed_non_path_fields,
                    deny_unknown_fields,
                    max_decode_passes,
                    max_json_depth,
                    reserved_paths,
                    reserved_patterns,
                    protect_control_files,
                    case_insensitive_reserved,
                } => Box::new(PathTraversalGuardRule::from_config(PathTraversalConfig {
                    id: id.clone(),
                    tool_patterns: tool_patterns.clone(),
                    allowed_roots: allowed_roots.clone(),
                    path_fields: path_fields.clone(),
                    allowed_non_path_fields: allowed_non_path_fields.clone(),
                    deny_unknown_fields: *deny_unknown_fields,
                    max_decode_passes: *max_decode_passes,
                    max_json_depth: *max_json_depth,
                    reserved_paths: reserved_paths.clone(),
                    reserved_patterns: reserved_patterns.clone(),
                    protect_control_files: *protect_control_files,
                    case_insensitive_reserved: *case_insensitive_reserved,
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
