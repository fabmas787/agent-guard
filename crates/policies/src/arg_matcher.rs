use std::collections::BTreeSet;

use agent_guard_core::{
    Clock, CoreError, PolicyContext, PolicyRule, ReasonCode, RuleVerdict, ToolRequest,
};
use regex::Regex;
use serde_json::Value;

use crate::error::PolicyError;
use crate::tool_list::{ToolPatternMatcher, push_fp_bytes, push_fp_strs};

const DEFAULT_MAX_JSON_DEPTH: usize = 32;
const DEFAULT_MAX_VALUE_BYTES: usize = 65_536;
const WRAPPER_COMMANDS: [&str; 9] = [
    "env", "sudo", "nohup", "command", "exec", "nice", "time", "timeout", "xargs",
];

/// Configuration builder for `ArgMatcherRule`.
#[derive(Debug, Clone)]
pub struct ArgMatcherConfig {
    pub id: String,
    pub tool_patterns: Vec<String>,
    pub target_fields: BTreeSet<String>,
    pub inspect_shell_fields: BTreeSet<String>,
    pub denied_commands: BTreeSet<String>,
    pub deny_regex_patterns: Vec<String>,
    pub block_shell_metacharacters: bool,
    pub max_json_depth: usize,
    pub max_value_bytes: usize,
}

impl ArgMatcherConfig {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            tool_patterns: Vec::new(),
            target_fields: BTreeSet::new(),
            inspect_shell_fields: BTreeSet::new(),
            denied_commands: BTreeSet::new(),
            deny_regex_patterns: Vec::new(),
            block_shell_metacharacters: true,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
            max_value_bytes: DEFAULT_MAX_VALUE_BYTES,
        }
    }
}

/// Deterministic argument inspector using linear regexes (`regex` NFA) and `shlex` tokenization.
#[derive(Debug)]
pub struct ArgMatcherRule {
    id: String,
    tool_matcher: ToolPatternMatcher,
    target_fields: BTreeSet<String>,
    inspect_shell_fields: BTreeSet<String>,
    denied_commands: BTreeSet<String>,
    deny_regexes: Vec<Regex>,
    block_shell_metacharacters: bool,
    max_json_depth: usize,
    max_value_bytes: usize,
    fingerprint: Vec<u8>,
}

impl ArgMatcherRule {
    /// Constructs an `ArgMatcherRule` from `ArgMatcherConfig`.
    pub fn from_config(cfg: ArgMatcherConfig) -> Result<Self, PolicyError> {
        if cfg.id.trim().is_empty() {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "id".to_owned(),
                message: "rule id must not be empty".to_owned(),
            });
        }
        if cfg.max_json_depth == 0 {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "max_json_depth".to_owned(),
                message: "max_json_depth must be > 0".to_owned(),
            });
        }
        if cfg.max_value_bytes == 0 {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "max_value_bytes".to_owned(),
                message: "max_value_bytes must be > 0".to_owned(),
            });
        }

        let tool_matcher = ToolPatternMatcher::from_patterns(&cfg.tool_patterns)?;

        let mut deny_regexes = Vec::with_capacity(cfg.deny_regex_patterns.len());
        for pattern in &cfg.deny_regex_patterns {
            let compiled = Regex::new(pattern).map_err(|e| PolicyError::InvalidPattern {
                pattern: pattern.clone(),
                message: e.to_string(),
            })?;
            deny_regexes.push(compiled);
        }

        let denied_commands: BTreeSet<String> = cfg
            .denied_commands
            .into_iter()
            .map(|c| c.to_ascii_lowercase())
            .collect();

        let mut fingerprint = Vec::new();
        push_fp_bytes(&mut fingerprint, b"arg_matcher");
        push_fp_strs(&mut fingerprint, &cfg.tool_patterns);
        push_fp_strs(&mut fingerprint, &cfg.target_fields);
        push_fp_strs(&mut fingerprint, &cfg.inspect_shell_fields);
        push_fp_strs(&mut fingerprint, &denied_commands);
        push_fp_strs(&mut fingerprint, &cfg.deny_regex_patterns);
        fingerprint.push(u8::from(cfg.block_shell_metacharacters));
        fingerprint.extend_from_slice(&(cfg.max_json_depth as u64).to_le_bytes());
        fingerprint.extend_from_slice(&(cfg.max_value_bytes as u64).to_le_bytes());

        Ok(Self {
            id: cfg.id,
            tool_matcher,
            target_fields: cfg.target_fields,
            inspect_shell_fields: cfg.inspect_shell_fields,
            denied_commands,
            deny_regexes,
            block_shell_metacharacters: cfg.block_shell_metacharacters,
            max_json_depth: cfg.max_json_depth,
            max_value_bytes: cfg.max_value_bytes,
            fingerprint,
        })
    }

    fn inspect_value(
        &self,
        value: &Value,
        field_name: Option<&str>,
        depth: usize,
    ) -> Result<(), String> {
        if depth > self.max_json_depth {
            return Err(format!(
                "JSON nesting depth {} exceeds maximum {}",
                depth, self.max_json_depth
            ));
        }

        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
            Value::String(text) => self.inspect_string(text, field_name),
            Value::Array(items) => {
                for item in items {
                    self.inspect_value(item, field_name, depth.saturating_add(1))?;
                }
                Ok(())
            }
            Value::Object(map) => {
                for (k, v) in map {
                    self.inspect_value(v, Some(k.as_str()), depth.saturating_add(1))?;
                }
                Ok(())
            }
        }
    }

    fn inspect_string(&self, text: &str, field_name: Option<&str>) -> Result<(), String> {
        if text.contains('\0') {
            return Err("argument contains forbidden NUL byte".to_owned());
        }
        if text.len() > self.max_value_bytes {
            return Err(format!(
                "argument length {} exceeds maximum {} bytes",
                text.len(),
                self.max_value_bytes
            ));
        }

        let is_shell_field = field_name.is_some_and(|f| self.inspect_shell_fields.contains(f));
        let is_target_field = self.target_fields.is_empty()
            || field_name.is_some_and(|f| self.target_fields.contains(f));

        if is_target_field || is_shell_field {
            self.check_regexes(text)?;
        }

        if is_shell_field {
            self.inspect_shell_command(text)?;
        }

        Ok(())
    }

    fn check_regexes(&self, text: &str) -> Result<(), String> {
        for re in &self.deny_regexes {
            if re.is_match(text) {
                return Err(format!("argument matched denied pattern `{}`", re.as_str()));
            }
        }
        Ok(())
    }

    fn inspect_shell_command(&self, raw: &str) -> Result<(), String> {
        if self.block_shell_metacharacters && contains_shell_metacharacters(raw) {
            return Err("shell argument contains forbidden metacharacters or chaining".to_owned());
        }

        let segments: Vec<&str> = if self.block_shell_metacharacters {
            vec![raw]
        } else {
            raw.split([';', '|', '&', '\n', '\r', '(', ')'])
                .filter(|seg| !seg.trim().is_empty())
                .collect()
        };

        for segment in segments {
            self.inspect_shell_segment(segment)?;
        }
        Ok(())
    }

    fn inspect_shell_segment(&self, segment: &str) -> Result<(), String> {
        let Some(tokens) = shlex::split(segment) else {
            return Err("malformed shell quoting in argument (fail-closed)".to_owned());
        };

        if tokens.is_empty() {
            return Ok(());
        }

        let joined = tokens.join(" ");
        self.check_regexes(&joined)?;

        for token in &tokens {
            self.check_regexes(token)?;
        }

        let mut expect_command = true;
        let mut after_wrapper = false;
        for token in &tokens {
            if !expect_command && !after_wrapper {
                continue;
            }
            if expect_command && is_env_assignment(token) {
                continue;
            }
            let cmd = extract_command_basename(token);
            if self.denied_commands.contains(&cmd) {
                return Err(format!("denied command `{cmd}` detected in shell argument"));
            }
            if WRAPPER_COMMANDS.contains(&cmd.as_str()) {
                after_wrapper = true;
                continue;
            }
            if token.starts_with('-') {
                continue;
            }
            expect_command = false;
        }

        Ok(())
    }
}

impl PolicyRule for ArgMatcherRule {
    fn id(&self) -> &str {
        &self.id
    }

    fn evaluate(
        &self,
        req: &ToolRequest,
        _ctx: &PolicyContext,
        _clock: &dyn Clock,
    ) -> Result<RuleVerdict, CoreError> {
        if !self.tool_matcher.matches_request(req) {
            return Ok(RuleVerdict::Abstain);
        }

        if let Err(reason) = self.inspect_value(&req.arguments, None, 0) {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason,
            });
        }

        Ok(RuleVerdict::Abstain)
    }

    fn config_fingerprint(&self) -> Vec<u8> {
        self.fingerprint.clone()
    }
}

fn contains_shell_metacharacters(s: &str) -> bool {
    if s.contains("$(") || s.contains("<(") || s.contains(">(") {
        return true;
    }
    s.chars().any(|c| {
        matches!(
            c,
            ';' | '|'
                | '&'
                | '`'
                | '>'
                | '<'
                | '\n'
                | '\r'
                | '#'
                | '('
                | ')'
                | '$'
                | '{'
                | '}'
                | '*'
                | '?'
                | '['
                | '~'
        )
    })
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn extract_command_basename(token: &str) -> String {
    let base = token.rsplit(['/', '\\']).next().unwrap_or(token);
    base.to_ascii_lowercase()
}
