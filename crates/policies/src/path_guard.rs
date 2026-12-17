use std::collections::BTreeSet;

use agent_guard_core::{
    Clock, CoreError, PolicyContext, PolicyRule, ReasonCode, RuleVerdict, ToolRequest,
};
use serde_json::Value;

use crate::error::PolicyError;
use crate::tool_list::{ToolPatternMatcher, push_fp_bytes, push_fp_strs};

pub const DEFAULT_MAX_DECODE_PASSES: usize = 4;
const DEFAULT_MAX_JSON_DEPTH: usize = 32;

pub const DEFAULT_PATH_FIELDS: [&str; 17] = [
    "path",
    "file",
    "file_path",
    "filepath",
    "target",
    "dir",
    "directory",
    "dest",
    "destination",
    "src",
    "source",
    "paths",
    "uri",
    "cwd",
    "working_directory",
    "filename",
    "root",
];

/// Configuration for `PathTraversalGuardRule`.
#[derive(Debug, Clone)]
pub struct PathTraversalConfig {
    pub id: String,
    pub tool_patterns: Vec<String>,
    pub allowed_roots: Vec<String>,
    pub path_fields: BTreeSet<String>,
    pub max_decode_passes: usize,
    pub max_json_depth: usize,
}

impl PathTraversalConfig {
    #[must_use]
    pub fn new(id: impl Into<String>, allowed_roots: Vec<String>) -> Self {
        Self {
            id: id.into(),
            tool_patterns: Vec::new(),
            allowed_roots,
            path_fields: DEFAULT_PATH_FIELDS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            max_decode_passes: DEFAULT_MAX_DECODE_PASSES,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
        }
    }
}

/// Pure lexical path traversal & root-jail guard (zero filesystem I/O).
///
/// Runtime anti-TOCTOU and symlink-escape verification is performed later by
/// `GuardedExecutor` in `crates/proxy`.
#[derive(Debug)]
pub struct PathTraversalGuardRule {
    id: String,
    tool_matcher: ToolPatternMatcher,
    normalized_roots: Vec<Vec<String>>,
    path_fields: BTreeSet<String>,
    max_decode_passes: usize,
    max_json_depth: usize,
    fingerprint: Vec<u8>,
}

impl PathTraversalGuardRule {
    /// Constructs a `PathTraversalGuardRule` from `PathTraversalConfig`.
    pub fn from_config(cfg: PathTraversalConfig) -> Result<Self, PolicyError> {
        if cfg.id.trim().is_empty() {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "id".to_owned(),
                message: "rule id must not be empty".to_owned(),
            });
        }
        if cfg.allowed_roots.is_empty() {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "allowed_roots".to_owned(),
                message: "at least one allowed root must be configured".to_owned(),
            });
        }
        if cfg.max_decode_passes == 0 {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "max_decode_passes".to_owned(),
                message: "max_decode_passes must be > 0".to_owned(),
            });
        }
        if cfg.max_json_depth == 0 {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "max_json_depth".to_owned(),
                message: "max_json_depth must be > 0".to_owned(),
            });
        }

        let tool_matcher = ToolPatternMatcher::from_patterns(&cfg.tool_patterns)?;

        let mut normalized_roots = Vec::with_capacity(cfg.allowed_roots.len());
        for root in &cfg.allowed_roots {
            if !root.starts_with('/') {
                return Err(PolicyError::InvalidRuleParameter {
                    parameter: "allowed_roots".to_owned(),
                    message: format!("allowed root `{root}` must be an absolute path"),
                });
            }
            check_raw_chars(root).map_err(|msg| PolicyError::InvalidRuleParameter {
                parameter: "allowed_roots".to_owned(),
                message: msg,
            })?;
            let comps = normalize_abs_components(root).map_err(|msg| {
                PolicyError::InvalidRuleParameter {
                    parameter: "allowed_roots".to_owned(),
                    message: msg,
                }
            })?;
            normalized_roots.push(comps);
        }

        let path_fields = if cfg.path_fields.is_empty() {
            DEFAULT_PATH_FIELDS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            cfg.path_fields
        };

        let mut fingerprint = Vec::new();
        push_fp_bytes(&mut fingerprint, b"path_traversal");
        push_fp_strs(&mut fingerprint, &cfg.tool_patterns);
        push_fp_strs(&mut fingerprint, &cfg.allowed_roots);
        push_fp_strs(&mut fingerprint, &path_fields);
        fingerprint.extend_from_slice(&(cfg.max_decode_passes as u64).to_le_bytes());
        fingerprint.extend_from_slice(&(cfg.max_json_depth as u64).to_le_bytes());

        Ok(Self {
            id: cfg.id,
            tool_matcher,
            normalized_roots,
            path_fields,
            max_decode_passes: cfg.max_decode_passes,
            max_json_depth: cfg.max_json_depth,
            fingerprint,
        })
    }

    fn inspect_value(
        &self,
        value: &Value,
        field_name: Option<&str>,
        ctx: &PolicyContext,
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
            Value::String(text) => {
                if field_name.is_some_and(|f| self.path_fields.contains(f)) {
                    self.validate_path(text, ctx)?;
                }
                Ok(())
            }
            Value::Array(items) => {
                for item in items {
                    self.inspect_value(item, field_name, ctx, depth.saturating_add(1))?;
                }
                Ok(())
            }
            Value::Object(map) => {
                for (k, v) in map {
                    self.inspect_value(v, Some(k.as_str()), ctx, depth.saturating_add(1))?;
                }
                Ok(())
            }
        }
    }

    fn validate_path(&self, raw: &str, ctx: &PolicyContext) -> Result<(), String> {
        if raw.trim().is_empty() {
            return Err("path argument must not be empty".to_owned());
        }

        let current = decode_path_percent_layers(raw, self.max_decode_passes)?;
        if current.trim().is_empty() {
            return Err("path argument must not be empty".to_owned());
        }

        let resolved_components = if current.starts_with('/') {
            normalize_abs_components(&current)?
        } else {
            let base = self.resolve_relative_base(ctx)?;
            let mut combined = base;
            for seg in current.split('/') {
                if seg.is_empty() || seg == "." {
                    continue;
                }
                if seg == ".." {
                    return Err("path contains forbidden `..` traversal segment".to_owned());
                }
                combined.push(seg.to_owned());
            }
            combined
        };

        if !self.is_within_allowed_roots(&resolved_components) {
            return Err(format!(
                "path `{}` escapes configured allowed_roots",
                format_components(&resolved_components)
            ));
        }

        Ok(())
    }

    fn resolve_relative_base(&self, ctx: &PolicyContext) -> Result<Vec<String>, String> {
        let Some(workspace_root) = &ctx.workspace_root else {
            return Err("relative path rejected: workspace_root is not configured".to_owned());
        };
        if !workspace_root.starts_with('/') {
            return Err("workspace_root must be an absolute path".to_owned());
        }
        check_raw_chars(workspace_root)?;
        let comps = normalize_abs_components(workspace_root)?;
        if !self.is_within_allowed_roots(&comps) {
            return Err("workspace_root is outside configured allowed_roots".to_owned());
        }
        Ok(comps)
    }

    fn is_within_allowed_roots(&self, path: &[String]) -> bool {
        self.normalized_roots
            .iter()
            .any(|root| root.len() <= path.len() && path.iter().take(root.len()).eq(root.iter()))
    }
}

impl PolicyRule for PathTraversalGuardRule {
    fn id(&self) -> &str {
        &self.id
    }

    fn evaluate(
        &self,
        req: &ToolRequest,
        ctx: &PolicyContext,
        _clock: &dyn Clock,
    ) -> Result<RuleVerdict, CoreError> {
        if !self.tool_matcher.matches_request(req) {
            return Ok(RuleVerdict::Abstain);
        }

        if let Err(reason) = self.inspect_value(&req.arguments, None, ctx, 0) {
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

/// Validates raw path characters and iteratively percent-decodes up to `max_decode_passes` layers.
///
/// Fails closed on forbidden characters, URI schemes, tilde expansion, `..` traversal segments,
/// malformed percent escapes, or encodings deeper than `max_decode_passes`.
pub fn decode_path_percent_layers(raw: &str, max_decode_passes: usize) -> Result<String, String> {
    check_raw_chars(raw)?;
    check_path_scheme_or_tilde(raw)?;
    if has_parent_segment(raw) {
        return Err("path contains forbidden `..` traversal segment".to_owned());
    }

    let mut current = raw.to_owned();
    for _ in 0..max_decode_passes {
        let (decoded, changed) = percent_decode_once(&current)?;
        if !changed {
            break;
        }
        check_raw_chars(&decoded)?;
        check_path_scheme_or_tilde(&decoded)?;
        if has_parent_segment(&decoded) {
            return Err("decoded path contains forbidden `..` traversal segment".to_owned());
        }
        current = decoded;
    }

    if current.contains('%') {
        let (_, still_decodable) = percent_decode_once(&current)?;
        if still_decodable {
            return Err(format!(
                "path exceeds maximum {max_decode_passes} percent-encoding passes"
            ));
        }
    }

    Ok(current)
}

fn check_path_scheme_or_tilde(s: &str) -> Result<(), String> {
    if s.starts_with('~') {
        return Err("path must not use tilde `~` home expansion".to_owned());
    }
    if s.contains("://") {
        return Err("path must not contain a URI scheme `://`".to_owned());
    }
    Ok(())
}

fn check_raw_chars(s: &str) -> Result<(), String> {
    for c in s.chars() {
        if c == '\0' {
            return Err("path contains forbidden NUL byte".to_owned());
        }
        if c.is_control() {
            return Err("path contains forbidden control character".to_owned());
        }
        if c == '\\' {
            return Err("path contains forbidden backslash `\\` separator".to_owned());
        }
        if is_homoglyph_or_format_char(c) {
            return Err(
                "path contains forbidden Unicode homoglyph or invisible character".to_owned(),
            );
        }
    }
    Ok(())
}

const fn is_homoglyph_or_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{FF0E}' // Fullwidth full stop
            | '\u{2024}' // One dot leader
            | '\u{FE52}' // Small full stop
            | '\u{FF0F}' // Fullwidth solidus
            | '\u{2215}' // Division slash
            | '\u{29F8}' // Big solidus
            | '\u{2044}' // Fraction slash
            | '\u{FF3C}' // Fullwidth reverse solidus
            | '\u{200B}' // Zero-width space
            | '\u{200C}' // Zero-width non-joiner
            | '\u{200D}' // Zero-width joiner
            | '\u{2060}' // Word joiner
            | '\u{FEFF}' // BOM / zero-width no-break space
    )
}

fn has_parent_segment(s: &str) -> bool {
    s.split(['/', '\\']).any(|seg| seg == "..")
}

fn normalize_abs_components(path: &str) -> Result<Vec<String>, String> {
    let mut components = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("path contains forbidden `..` traversal segment".to_owned());
        }
        components.push(seg.to_owned());
    }
    Ok(components)
}

fn format_components(components: &[String]) -> String {
    if components.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", components.join("/"))
    }
}

fn percent_decode_once(input: &str) -> Result<(String, bool), String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;

    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let Some(&hi) = bytes.get(i.saturating_add(1)) else {
                return Err("malformed percent-encoding in path".to_owned());
            };
            let Some(&lo) = bytes.get(i.saturating_add(2)) else {
                return Err("malformed percent-encoding in path".to_owned());
            };
            let hi_val =
                hex_val(hi).ok_or_else(|| "malformed percent-encoding in path".to_owned())?;
            let lo_val =
                hex_val(lo).ok_or_else(|| "malformed percent-encoding in path".to_owned())?;
            out.push((hi_val << 4) | lo_val);
            changed = true;
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }

    let decoded =
        String::from_utf8(out).map_err(|_| "invalid UTF-8 sequence in decoded path".to_owned())?;
    Ok((decoded, changed))
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
