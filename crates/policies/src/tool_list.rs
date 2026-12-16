use agent_guard_core::{
    Clock, CoreError, PolicyContext, PolicyRule, ReasonCode, RuleVerdict, ToolRequest,
};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::error::PolicyError;

/// Shared case-insensitive tool-pattern matcher used by rules and runtime verifiers.
#[derive(Debug, Clone)]
pub struct ToolPatternMatcher(Option<GlobSet>);

impl ToolPatternMatcher {
    /// Builds a matcher from glob patterns; an empty slice matches every tool.
    pub fn from_patterns(patterns: &[String]) -> Result<Self, PolicyError> {
        if patterns.is_empty() {
            Ok(Self(None))
        } else {
            Ok(Self(Some(build_globset(patterns, true)?)))
        }
    }

    #[must_use]
    pub fn matches_request(&self, req: &ToolRequest) -> bool {
        let Some(globset) = &self.0 else {
            return true;
        };
        let bare = req.tool_name.to_ascii_lowercase();
        let canonical = match &req.namespace {
            Some(ns) => format!("{}::{}", ns.to_ascii_lowercase(), bare),
            None => bare.clone(),
        };
        if globset.is_match(&canonical) || globset.is_match(&bare) {
            return true;
        }
        if req.namespace.is_none()
            && let Some((_, suffix)) = bare.rsplit_once("::")
        {
            return globset.is_match(suffix);
        }
        false
    }
}

pub(crate) fn push_fp_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

pub(crate) fn push_fp_strs<'a>(buf: &mut Vec<u8>, items: impl IntoIterator<Item = &'a String>) {
    let items: Vec<&String> = items.into_iter().collect();
    buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
    for item in items {
        push_fp_bytes(buf, item.as_bytes());
    }
}

/// Deterministic allowlist/denylist/approval rule matching tool names and namespaces.
#[derive(Debug)]
pub struct ToolListRule {
    id: String,
    allowlist: GlobSet,
    denylist: GlobSet,
    require_approval: GlobSet,
    case_insensitive: bool,
    fingerprint: Vec<u8>,
}

impl ToolListRule {
    /// Builds a `ToolListRule` from glob pattern slices.
    pub fn new(
        id: impl Into<String>,
        allow_patterns: &[String],
        deny_patterns: &[String],
        approval_patterns: &[String],
        case_insensitive: bool,
    ) -> Result<Self, PolicyError> {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(PolicyError::InvalidRuleParameter {
                parameter: "id".to_owned(),
                message: "rule id must not be empty".to_owned(),
            });
        }

        let mut fingerprint = Vec::new();
        push_fp_bytes(&mut fingerprint, b"tool_list");
        push_fp_strs(&mut fingerprint, allow_patterns);
        push_fp_strs(&mut fingerprint, deny_patterns);
        push_fp_strs(&mut fingerprint, approval_patterns);
        fingerprint.push(u8::from(case_insensitive));

        Ok(Self {
            id,
            allowlist: build_globset(allow_patterns, case_insensitive)?,
            denylist: build_globset(deny_patterns, case_insensitive)?,
            require_approval: build_globset(approval_patterns, case_insensitive)?,
            case_insensitive,
            fingerprint,
        })
    }

    fn normalize_for_match(&self, value: &str) -> String {
        if self.case_insensitive {
            value.to_ascii_lowercase()
        } else {
            value.to_owned()
        }
    }
}

impl PolicyRule for ToolListRule {
    fn id(&self) -> &str {
        &self.id
    }

    fn evaluate(
        &self,
        req: &ToolRequest,
        _ctx: &PolicyContext,
        _clock: &dyn Clock,
    ) -> Result<RuleVerdict, CoreError> {
        if has_suspicious_identifier(&req.tool_name) {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason:
                    "tool_name contains forbidden control, zero-width, or whitespace characters"
                        .to_owned(),
            });
        }
        if let Some(ns) = &req.namespace
            && (ns.is_empty() || has_suspicious_identifier(ns))
        {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason:
                    "namespace contains forbidden control, zero-width, or whitespace characters"
                        .to_owned(),
            });
        }

        let bare = self.normalize_for_match(&req.tool_name);
        let canonical = match &req.namespace {
            Some(ns) => format!("{}::{}", self.normalize_for_match(ns), bare),
            None => bare.clone(),
        };
        let bare_suffix = if req.namespace.is_none() {
            bare.rsplit_once("::").map(|(_, s)| s)
        } else {
            None
        };

        // Denylist checks canonical (`ns::tool`), bare (`tool`), and `::` suffix to prevent
        // namespace-prefix bypasses even when MCP sends `ns::tool` in `tool_name`.
        if self.denylist.is_match(&canonical)
            || self.denylist.is_match(&bare)
            || bare_suffix.is_some_and(|s| self.denylist.is_match(s))
        {
            return Ok(RuleVerdict::Deny {
                reason_code: ReasonCode::DeniedByRule,
                reason: format!("tool `{canonical}` is explicitly denied"),
            });
        }

        if self.require_approval.is_match(&canonical)
            || self.require_approval.is_match(&bare)
            || bare_suffix.is_some_and(|s| self.require_approval.is_match(s))
        {
            return Ok(RuleVerdict::RequireApproval {
                reason: format!("tool `{canonical}` requires explicit approval"),
            });
        }

        if self.allowlist.is_match(&canonical) {
            return Ok(RuleVerdict::Allow {
                reason: Some(format!("tool `{canonical}` is in allowlist")),
            });
        }

        Ok(RuleVerdict::Abstain)
    }

    fn config_fingerprint(&self) -> Vec<u8> {
        self.fingerprint.clone()
    }
}

pub(crate) fn build_globset(
    patterns: &[String],
    case_insensitive: bool,
) -> Result<GlobSet, PolicyError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = GlobBuilder::new(pattern)
            .case_insensitive(case_insensitive)
            .build()
            .map_err(|e| PolicyError::InvalidPattern {
                pattern: pattern.clone(),
                message: e.to_string(),
            })?;
        builder.add(glob);
    }
    builder.build().map_err(|e| PolicyError::InvalidPattern {
        pattern: "<globset>".to_owned(),
        message: e.to_string(),
    })
}

fn has_suspicious_identifier(s: &str) -> bool {
    if s.trim() != s {
        return true;
    }
    s.chars().any(is_forbidden_identifier_char)
}

fn is_forbidden_identifier_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}'
        )
}
