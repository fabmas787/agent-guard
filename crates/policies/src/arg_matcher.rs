use std::collections::BTreeSet;

use agent_guard_core::{
    Clock, CoreError, PolicyContext, PolicyRule, ReasonCode, RuleVerdict, ToolRequest,
};
use regex::{Regex, RegexSet};
use serde_json::Value;

use crate::error::PolicyError;
use crate::tool_list::{ToolPatternMatcher, push_fp_bytes, push_fp_strs};

const DEFAULT_MAX_JSON_DEPTH: usize = 32;
const DEFAULT_MAX_VALUE_BYTES: usize = 65_536;
const MAX_SHELL_NESTING_DEPTH: usize = 4;
const WRAPPER_COMMANDS: [&str; 21] = [
    "env", "sudo", "nohup", "command", "exec", "nice", "time", "timeout", "xargs", "busybox",
    "setsid", "stdbuf", "ionice", "chrt", "taskset", "doas", "su", "runuser", "watch", "strace",
    "ltrace",
];
const SHELL_INTERPRETERS: [&str; 13] = [
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "ash",
    "fish",
    "csh",
    "tcsh",
    "eval",
    "cmd",
    "pwsh",
    "powershell",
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
    deny_regex_set: RegexSet,
    deny_regex_patterns: Vec<String>,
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

        let deny_regex_set = match RegexSet::new(&cfg.deny_regex_patterns) {
            Ok(set) => set,
            Err(set_err) => {
                for pattern in &cfg.deny_regex_patterns {
                    Regex::new(pattern).map_err(|e| PolicyError::InvalidPattern {
                        pattern: pattern.clone(),
                        message: e.to_string(),
                    })?;
                }
                return Err(PolicyError::InvalidPattern {
                    pattern: "<regex_set>".to_owned(),
                    message: set_err.to_string(),
                });
            }
        };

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
            deny_regex_set,
            deny_regex_patterns: cfg.deny_regex_patterns,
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
            self.inspect_shell_command(text, 0)?;
        }

        Ok(())
    }

    fn check_regexes(&self, text: &str) -> Result<(), String> {
        if let Some(first_idx) = self.deny_regex_set.matches(text).iter().next() {
            let pattern = self
                .deny_regex_patterns
                .get(first_idx)
                .map_or("<unknown>", String::as_str);
            return Err(format!("argument matched denied pattern `{pattern}`"));
        }
        Ok(())
    }

    fn inspect_shell_command(&self, raw: &str, depth: usize) -> Result<(), String> {
        if depth > MAX_SHELL_NESTING_DEPTH {
            return Err(format!(
                "shell nesting depth {depth} exceeds maximum {MAX_SHELL_NESTING_DEPTH}"
            ));
        }

        if self.block_shell_metacharacters && contains_shell_metacharacters(raw) {
            return Err("shell argument contains forbidden metacharacters or chaining".to_owned());
        }

        let segments: Vec<&str> = if self.block_shell_metacharacters {
            vec![raw]
        } else {
            raw.split([';', '|', '&', '\n', '\r', '(', ')', '`'])
                .filter(|seg| !seg.trim().is_empty())
                .collect()
        };

        for segment in segments {
            self.inspect_shell_segment(segment, depth)?;
        }
        Ok(())
    }

    fn inspect_shell_segment(&self, segment: &str, depth: usize) -> Result<(), String> {
        if depth > MAX_SHELL_NESTING_DEPTH {
            return Err(format!(
                "shell nesting depth {depth} exceeds maximum {MAX_SHELL_NESTING_DEPTH}"
            ));
        }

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
        let mut idx = 0usize;
        while let Some(token) = tokens.get(idx) {
            if !expect_command && !after_wrapper {
                idx = idx.saturating_add(1);
                continue;
            }
            if expect_command && is_env_assignment(token) {
                idx = idx.saturating_add(1);
                continue;
            }
            let cmd = extract_command_basename(token);
            if self.denied_commands.contains(&cmd) {
                return Err(format!("denied command `{cmd}` detected in shell argument"));
            }
            if cmd == "eval" {
                let remaining = tokens.get(idx.saturating_add(1)..).unwrap_or(&[]);
                let eval_script = remaining.join(" ");
                self.inspect_shell_command(&eval_script, depth.saturating_add(1))?;
                break;
            }
            if SHELL_INTERPRETERS.contains(&cmd.as_str()) {
                let rest = tokens.get(idx.saturating_add(1)..).unwrap_or(&[]);
                self.inspect_shell_interpreter_args(&cmd, rest, depth)?;
                break;
            }
            if WRAPPER_COMMANDS.contains(&cmd.as_str()) {
                after_wrapper = true;
                idx = idx.saturating_add(1);
                continue;
            }
            if token.starts_with('-') {
                idx = idx.saturating_add(1);
                continue;
            }
            expect_command = false;
            idx = idx.saturating_add(1);
        }

        Ok(())
    }

    fn inspect_shell_interpreter_args(
        &self,
        interpreter: &str,
        rest: &[String],
        depth: usize,
    ) -> Result<(), String> {
        let mut pending_command_arg = false;
        for arg in rest {
            if pending_command_arg {
                if arg == "--" {
                    continue;
                }
                self.inspect_shell_command(arg, depth.saturating_add(1))?;
                pending_command_arg = false;
                continue;
            }

            let lower = arg.to_ascii_lowercase();
            if let Some(inline_script) = extract_inline_command_script(&lower, arg) {
                self.inspect_shell_command(inline_script, depth.saturating_add(1))?;
                continue;
            }
            if is_shell_command_flag(interpreter, arg) {
                pending_command_arg = true;
                continue;
            }
            if arg.starts_with('-') {
                continue;
            }

            let arg_cmd = extract_command_basename(arg);
            if self.denied_commands.contains(&arg_cmd) {
                return Err(format!(
                    "denied command `{arg_cmd}` detected in shell interpreter argument"
                ));
            }
        }

        if pending_command_arg {
            return Err(format!(
                "shell interpreter `{interpreter}` command flag missing command argument (fail-closed)"
            ));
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

fn is_shell_command_flag(interpreter: &str, token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "-c" | "-lc" | "-ec" | "-xc" | "--command" | "-command" | "/c" | "/k"
    ) {
        return true;
    }
    if matches!(interpreter, "pwsh" | "powershell" | "cmd") {
        return false;
    }
    if let Some(flags) = token.strip_prefix('-') {
        !flags.is_empty()
            && !flags.starts_with('-')
            && flags.chars().all(|c| c.is_ascii_lowercase())
            && flags.contains('c')
    } else {
        false
    }
}

fn extract_inline_command_script<'a>(lower: &str, raw: &'a str) -> Option<&'a str> {
    if lower.starts_with("--command=") || lower.starts_with("-command=") {
        raw.split_once('=').map(|(_, script)| script)
    } else {
        None
    }
}
