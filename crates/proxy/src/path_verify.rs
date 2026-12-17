use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use agent_guard_core::ToolRequest;
use agent_guard_policies::{
    DEFAULT_MAX_DECODE_PASSES, DEFAULT_PATH_FIELDS, ToolPatternMatcher, decode_path_percent_layers,
};
use anyhow::{Context, bail};
use serde_json::Value;

const MAX_JSON_DEPTH: usize = 32;

/// Runtime anti-TOCTOU and anti-symlink-escape verifier executed inside `GuardedExecutor`.
///
/// Canonicalizes real filesystem paths and verifies containment within canonicalized
/// `allowed_roots` immediately before forwarding or executing a permitted tool call.
#[derive(Debug, Clone)]
pub struct RuntimePathVerifier {
    allowed_roots: Vec<PathBuf>,
    path_fields: BTreeSet<String>,
    tool_matcher: ToolPatternMatcher,
    max_decode_passes: usize,
}

impl RuntimePathVerifier {
    /// Canonicalizes all configured `allowed_roots` on disk.
    ///
    /// Fails closed if any root does not exist or cannot be canonicalized.
    pub fn new(allowed_roots: &[PathBuf]) -> anyhow::Result<Self> {
        let mut canonical_roots = Vec::with_capacity(allowed_roots.len());
        for root in allowed_roots {
            let canonical = fs::canonicalize(root).with_context(|| {
                format!("failed to canonicalize allowed root `{}`", root.display())
            })?;
            canonical_roots.push(canonical);
        }

        Ok(Self {
            allowed_roots: canonical_roots,
            path_fields: DEFAULT_PATH_FIELDS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            tool_matcher: ToolPatternMatcher::from_patterns(&[])?,
            max_decode_passes: DEFAULT_MAX_DECODE_PASSES,
        })
    }

    /// Restricts runtime path verification to tools matching `patterns` (empty = all tools).
    pub fn with_tool_patterns(mut self, patterns: &[String]) -> anyhow::Result<Self> {
        self.tool_matcher = ToolPatternMatcher::from_patterns(patterns)?;
        Ok(self)
    }

    /// Overrides the inspected JSON field names (empty falls back to `DEFAULT_PATH_FIELDS`).
    #[must_use]
    pub fn with_path_fields(mut self, fields: BTreeSet<String>) -> Self {
        if !fields.is_empty() {
            self.path_fields = fields;
        }
        self
    }

    /// Sets the maximum number of percent-decoding passes performed before filesystem checks.
    #[must_use]
    pub fn with_max_decode_passes(mut self, passes: usize) -> Self {
        self.max_decode_passes = passes;
        self
    }

    #[must_use]
    pub fn allowed_roots(&self) -> &[PathBuf] {
        &self.allowed_roots
    }

    /// Verifies all path-like arguments in `req.arguments` against the real filesystem.
    pub fn verify_request_paths(
        &self,
        req: &ToolRequest,
        workspace_root: Option<&Path>,
    ) -> anyhow::Result<()> {
        if !self.tool_matcher.matches_request(req) {
            return Ok(());
        }
        self.inspect_value(&req.arguments, None, workspace_root, 0)
    }

    fn inspect_value(
        &self,
        value: &Value,
        field_name: Option<&str>,
        workspace_root: Option<&Path>,
        depth: usize,
    ) -> anyhow::Result<()> {
        if depth > MAX_JSON_DEPTH {
            bail!(
                "JSON nesting depth {depth} exceeds maximum {MAX_JSON_DEPTH} in runtime verifier"
            );
        }

        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
            Value::String(text) => {
                if field_name.is_some_and(|f| self.path_fields.contains(f)) {
                    self.verify_single_path(text, workspace_root)?;
                }
                Ok(())
            }
            Value::Array(items) => {
                for item in items {
                    self.inspect_value(item, field_name, workspace_root, depth.saturating_add(1))?;
                }
                Ok(())
            }
            Value::Object(map) => {
                for (k, v) in map {
                    self.inspect_value(
                        v,
                        Some(k.as_str()),
                        workspace_root,
                        depth.saturating_add(1),
                    )?;
                }
                Ok(())
            }
        }
    }

    fn verify_single_path(&self, raw: &str, workspace_root: Option<&Path>) -> anyhow::Result<()> {
        if self.allowed_roots.is_empty() {
            bail!("runtime path verification failed: no allowed_roots configured");
        }
        if raw.trim().is_empty() {
            bail!("runtime path verification rejected empty path");
        }

        let decoded =
            decode_path_percent_layers(raw, self.max_decode_passes).map_err(|reason| {
                anyhow::anyhow!("runtime path verification rejected path `{raw}`: {reason}")
            })?;
        if decoded.trim().is_empty() {
            bail!("runtime path verification rejected empty decoded path `{raw}`");
        }

        self.verify_resolved_path(raw, workspace_root)?;
        if decoded != raw {
            self.verify_resolved_path(&decoded, workspace_root)?;
        }
        Ok(())
    }

    fn verify_resolved_path(
        &self,
        path_str: &str,
        workspace_root: Option<&Path>,
    ) -> anyhow::Result<()> {
        let candidate = Path::new(path_str);
        let resolved = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else if let Some(ws) = workspace_root {
            ws.join(candidate)
        } else {
            bail!(
                "runtime path verification rejected relative path `{path_str}` without workspace_root"
            );
        };

        // Check `symlink_metadata` rather than `exists()` so dangling symlinks are also caught.
        if fs::symlink_metadata(&resolved).is_ok() {
            let canonical = fs::canonicalize(&resolved).with_context(|| {
                format!(
                    "runtime path canonicalization failed for `{}`",
                    resolved.display()
                )
            })?;
            if !self.is_within_roots(&canonical) {
                bail!(
                    "runtime anti-TOCTOU check blocked path `{}` (resolved to `{}`) outside allowed_roots",
                    path_str,
                    canonical.display()
                );
            }
            return Ok(());
        }

        // For non-existent targets (e.g. file creation), canonicalize the deepest existing
        // ancestor and verify the remaining relative components are clean.
        for ancestor in resolved.ancestors() {
            if fs::symlink_metadata(ancestor).is_ok() {
                let canonical_ancestor = fs::canonicalize(ancestor).with_context(|| {
                    format!(
                        "runtime ancestor canonicalization failed for `{}`",
                        ancestor.display()
                    )
                })?;
                if !self.is_within_roots(&canonical_ancestor) {
                    bail!(
                        "runtime anti-TOCTOU check blocked ancestor `{}` outside allowed_roots",
                        canonical_ancestor.display()
                    );
                }
                let suffix = resolved.strip_prefix(ancestor).with_context(|| {
                    format!("failed to strip ancestor `{}`", ancestor.display())
                })?;
                for comp in suffix.components() {
                    if !matches!(comp, Component::Normal(_)) {
                        bail!(
                            "runtime path verification rejected non-normal component in `{path_str}`"
                        );
                    }
                }
                return Ok(());
            }
        }

        bail!("runtime path verification found no existing ancestor for `{path_str}`");
    }

    fn is_within_roots(&self, canonical_path: &Path) -> bool {
        self.allowed_roots
            .iter()
            .any(|root| canonical_path.starts_with(root))
    }
}
