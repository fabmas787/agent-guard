use std::collections::BTreeSet;

use agent_guard_core::{
    Clock, CoreError, PolicyContext, PolicyRule, ReasonCode, RuleVerdict, ToolRequest,
};
use globset::GlobSet;
use serde_json::Value;

use crate::error::PolicyError;
use crate::tool_list::{ToolPatternMatcher, build_globset, push_fp_bytes, push_fp_strs};

pub const DEFAULT_MAX_DECODE_PASSES: usize = 4;
const DEFAULT_MAX_JSON_DEPTH: usize = 32;

/// Default glob patterns for agent-guard control, policy, audit, and approval files.
pub const DEFAULT_CONTROL_FILE_PATTERNS: &[&str] = &[
    ".agent-guard",
    ".agent-guard/**",
    "**/policies.toml",
    "**/*.policy.toml",
    "**/audit.jsonl",
    "**/*.audit.jsonl",
    "**/audit.db",
    "**/audit.db-wal",
    "**/audit.db-shm",
    "**/audit.db-journal",
    "**/*.sqlite",
    "**/*.sqlite-wal",
    "**/*.sqlite-shm",
    "**/*.sqlite-journal",
    "**/*.sqlite3",
    "**/*.sqlite3-wal",
    "**/*.sqlite3-shm",
    "**/*.sqlite3-journal",
    "**/*.checkpoint",
    "**/*.checkpoint.tmp",
    "**/*.hmac",
    "**/hmac.key",
    "**/approval.sock",
    "**/approval.sock.token",
];

pub const DEFAULT_PATH_FIELDS: [&str; 18] = [
    "path",
    "file",
    "file_path",
    "filepath",
    "filePath",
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
    pub allowed_non_path_fields: BTreeSet<String>,
    pub deny_unknown_fields: bool,
    pub max_decode_passes: usize,
    pub max_json_depth: usize,
    pub reserved_paths: Vec<String>,
    pub reserved_patterns: Vec<String>,
    pub protect_control_files: bool,
    pub case_insensitive_reserved: bool,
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
            allowed_non_path_fields: BTreeSet::new(),
            deny_unknown_fields: false,
            max_decode_passes: DEFAULT_MAX_DECODE_PASSES,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
            reserved_paths: Vec::new(),
            reserved_patterns: Vec::new(),
            protect_control_files: false,
            case_insensitive_reserved: true,
        }
    }
}

/// Pure lexical path traversal & root-jail guard (zero filesystem I/O).
///
/// Pre-forward runtime symlink/root verification is performed in `crates/proxy`
/// (`RuntimePathVerifier`), and enforceable handle-relative access is provided by
/// `GuardedFsExecutor` (or an external OS sandbox).
#[derive(Debug)]
pub struct PathTraversalGuardRule {
    id: String,
    tool_matcher: ToolPatternMatcher,
    normalized_roots: Vec<Vec<String>>,
    path_fields: BTreeSet<String>,
    allowed_non_path_fields: BTreeSet<String>,
    deny_unknown_fields: bool,
    max_decode_passes: usize,
    max_json_depth: usize,
    normalized_reserved_paths: Vec<Vec<String>>,
    reserved_globset: Option<GlobSet>,
    case_insensitive_reserved: bool,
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

        let mut normalized_reserved_paths = Vec::with_capacity(cfg.reserved_paths.len());
        for reserved in &cfg.reserved_paths {
            if !reserved.starts_with('/') {
                return Err(PolicyError::InvalidRuleParameter {
                    parameter: "reserved_paths".to_owned(),
                    message: "reserved path must be an absolute path".to_owned(),
                });
            }
            check_raw_chars(reserved).map_err(|msg| PolicyError::InvalidRuleParameter {
                parameter: "reserved_paths".to_owned(),
                message: msg,
            })?;
            let comps = normalize_abs_components(reserved).map_err(|msg| {
                PolicyError::InvalidRuleParameter {
                    parameter: "reserved_paths".to_owned(),
                    message: msg,
                }
            })?;
            normalized_reserved_paths.push(comps);
        }

        let mut all_reserved_patterns = cfg.reserved_patterns.clone();
        if cfg.protect_control_files {
            all_reserved_patterns.extend(
                DEFAULT_CONTROL_FILE_PATTERNS
                    .iter()
                    .map(|pattern| (*pattern).to_owned()),
            );
        }
        let reserved_globset = if all_reserved_patterns.is_empty() {
            None
        } else {
            Some(build_globset(
                &all_reserved_patterns,
                cfg.case_insensitive_reserved,
            )?)
        };

        let mut fingerprint = Vec::new();
        push_fp_bytes(&mut fingerprint, b"path_traversal");
        push_fp_strs(&mut fingerprint, &cfg.tool_patterns);
        push_fp_strs(&mut fingerprint, &cfg.allowed_roots);
        push_fp_strs(&mut fingerprint, &path_fields);
        push_fp_strs(&mut fingerprint, &cfg.allowed_non_path_fields);
        fingerprint.push(u8::from(cfg.deny_unknown_fields));
        fingerprint.extend_from_slice(&(cfg.max_decode_passes as u64).to_le_bytes());
        fingerprint.extend_from_slice(&(cfg.max_json_depth as u64).to_le_bytes());
        push_fp_strs(&mut fingerprint, &cfg.reserved_paths);
        push_fp_strs(&mut fingerprint, &cfg.reserved_patterns);
        fingerprint.push(u8::from(cfg.protect_control_files));
        fingerprint.push(u8::from(cfg.case_insensitive_reserved));

        Ok(Self {
            id: cfg.id,
            tool_matcher,
            normalized_roots,
            path_fields,
            allowed_non_path_fields: cfg.allowed_non_path_fields,
            deny_unknown_fields: cfg.deny_unknown_fields,
            max_decode_passes: cfg.max_decode_passes,
            max_json_depth: cfg.max_json_depth,
            normalized_reserved_paths,
            reserved_globset,
            case_insensitive_reserved: cfg.case_insensitive_reserved,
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
                    if self.deny_unknown_fields
                        && !self.path_fields.contains(k.as_str())
                        && !self.allowed_non_path_fields.contains(k.as_str())
                    {
                        return Err(format!(
                            "unconfigured argument field `{k}` rejected by strict path schema (fail-closed)"
                        ));
                    }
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

        if self.is_reserved_path(&resolved_components) {
            return Err("path targets a reserved or protected control path".to_owned());
        }

        Ok(())
    }

    fn is_reserved_path(&self, components: &[String]) -> bool {
        let matches_reserved_prefix = self.normalized_reserved_paths.iter().any(|reserved| {
            reserved.len() <= components.len()
                && reserved.iter().zip(components.iter()).all(|(r, c)| {
                    if self.case_insensitive_reserved {
                        r.eq_ignore_ascii_case(c)
                    } else {
                        r == c
                    }
                })
        });
        if matches_reserved_prefix {
            return true;
        }

        let Some(globset) = &self.reserved_globset else {
            return false;
        };

        let full_path = format_components(components);
        if globset.is_match(&full_path) {
            return true;
        }

        for idx in 0..components.len() {
            if let Some(suffix) = components.get(idx..) {
                let rel = suffix.join("/");
                if globset.is_match(&rel) {
                    return true;
                }
            }
        }

        false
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
