use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use agent_guard_core::ToolRequest;
use agent_guard_policies::{
    DEFAULT_CONTROL_FILE_PATTERNS, DEFAULT_MAX_DECODE_PASSES, DEFAULT_PATH_FIELDS,
    RuntimePathRuleSpec, ToolPatternMatcher, decode_path_percent_layers,
};
use anyhow::{Context, bail};
use serde_json::Value;

const MAX_JSON_DEPTH: usize = 32;

const RESERVED_SIBLING_SUFFIXES: [&str; 5] =
    ["-wal", "-shm", "-journal", ".checkpoint.tmp", ".token"];

/// Matches candidate filesystem paths against configured reserved paths, control-file patterns,
/// canonicalized ancestors, case-folded variants, and Unix `(dev, ino)` pairs.
#[derive(Debug, Clone, Default)]
pub struct ReservedPathMatcher {
    lexical_paths: Vec<PathBuf>,
    canonical_paths: Vec<PathBuf>,
    folded_lexical: BTreeSet<String>,
    folded_canonical: BTreeSet<String>,
    patterns: Vec<String>,
    case_insensitive: bool,
    #[cfg(unix)]
    dev_inos: BTreeSet<(u64, u64)>,
}

impl ReservedPathMatcher {
    /// Builds a `ReservedPathMatcher` from explicit reserved paths, glob patterns, and
    /// optional built-in control-file protection.
    pub fn new(
        reserved_paths: &[PathBuf],
        reserved_patterns: &[String],
        protect_control_files: bool,
        case_insensitive: bool,
    ) -> anyhow::Result<Self> {
        let mut matcher = Self {
            lexical_paths: Vec::new(),
            canonical_paths: Vec::new(),
            folded_lexical: BTreeSet::new(),
            folded_canonical: BTreeSet::new(),
            patterns: Vec::new(),
            case_insensitive,
            #[cfg(unix)]
            dev_inos: BTreeSet::new(),
        };

        matcher.add_paths(reserved_paths)?;
        matcher.add_patterns(reserved_patterns);
        if protect_control_files {
            let defaults: Vec<String> = DEFAULT_CONTROL_FILE_PATTERNS
                .iter()
                .map(|p| (*p).to_owned())
                .collect();
            matcher.add_patterns(&defaults);
        }
        Ok(matcher)
    }

    /// Returns `true` if no reserved paths or patterns are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lexical_paths.is_empty() && self.canonical_paths.is_empty() && self.patterns.is_empty()
    }

    fn add_patterns(&mut self, patterns: &[String]) {
        for pat in patterns {
            let trimmed = pat.trim();
            if !trimmed.is_empty() && !self.patterns.iter().any(|existing| existing == trimmed) {
                self.patterns.push(trimmed.to_owned());
            }
        }
    }

    fn add_paths(&mut self, paths: &[PathBuf]) -> anyhow::Result<()> {
        for raw in paths {
            self.register_single_reserved_path(raw)?;
            for suffix in RESERVED_SIBLING_SUFFIXES {
                let mut os = OsString::from(raw.as_os_str());
                os.push(suffix);
                self.register_single_reserved_path(&PathBuf::from(os))?;
            }
        }
        Ok(())
    }

    fn register_single_reserved_path(&mut self, raw: &Path) -> anyhow::Result<()> {
        let lexical = normalize_lexical_path(raw)?;
        self.folded_lexical.insert(fold_path(&lexical));
        self.lexical_paths.push(lexical.clone());

        if let Some(canonical) = canonicalize_or_ancestor(&lexical)? {
            self.folded_canonical.insert(fold_path(&canonical));
            self.canonical_paths.push(canonical.clone());
            self.collect_dev_ino(&canonical);
        }
        self.collect_dev_ino(&lexical);
        Ok(())
    }

    fn collect_dev_ino(&mut self, path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = fs::symlink_metadata(path) {
                self.dev_inos.insert((meta.dev(), meta.ino()));
            }
            if let Ok(meta) = fs::metadata(path) {
                self.dev_inos.insert((meta.dev(), meta.ino()));
            }
        }
        #[cfg(not(unix))]
        let _ = path;
    }

    fn merge_from(&mut self, other: &Self) {
        for p in &other.lexical_paths {
            if !self.lexical_paths.contains(p) {
                self.lexical_paths.push(p.clone());
            }
        }
        for p in &other.canonical_paths {
            if !self.canonical_paths.contains(p) {
                self.canonical_paths.push(p.clone());
            }
        }
        self.folded_lexical
            .extend(other.folded_lexical.iter().cloned());
        self.folded_canonical
            .extend(other.folded_canonical.iter().cloned());
        self.add_patterns(&other.patterns);
        self.case_insensitive = self.case_insensitive || other.case_insensitive;
        #[cfg(unix)]
        self.dev_inos.extend(other.dev_inos.iter().copied());
    }

    /// Checks whether `meta` matches any known reserved `(dev, ino)` pair on Unix.
    pub fn check_metadata(&self, meta: &fs::Metadata) -> anyhow::Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            self.check_dev_ino(meta.dev(), meta.ino())?;
        }
        #[cfg(not(unix))]
        let _ = meta;
        Ok(())
    }

    /// Checks whether a Unix `(dev, ino)` pair matches any known reserved file or directory.
    pub fn check_dev_ino(&self, dev: u64, ino: u64) -> anyhow::Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let key = (dev, ino);
            if self.dev_inos.contains(&key) {
                bail!("access to reserved path is blocked (inode match)");
            }
            for reserved in &self.canonical_paths {
                if let Ok(rmeta) = fs::symlink_metadata(reserved)
                    && (rmeta.dev(), rmeta.ino()) == key
                {
                    bail!("access to reserved path is blocked (inode match)");
                }
            }
        }
        #[cfg(not(unix))]
        let _ = (dev, ino);
        Ok(())
    }

    /// Verifies that `candidate_abs` (and its ancestors, symlinks, canonical target, and Unix
    /// `(dev, ino)` if existing) does not refer to or reside within any reserved path or pattern.
    ///
    /// Fails closed if confinement cannot be guaranteed. Never echoes secret file contents.
    pub fn check_path(&self, candidate_abs: &Path) -> anyhow::Result<()> {
        if self.is_empty() {
            return Ok(());
        }

        let lexical = normalize_lexical_path(candidate_abs)
            .context("access to reserved path check failed: invalid path")?;
        self.check_single_resolved_path(&lexical)?;

        match fs::symlink_metadata(&lexical) {
            Ok(sym_meta) => {
                self.check_metadata(&sym_meta)?;
                if sym_meta.file_type().is_symlink() {
                    let link_target = fs::read_link(&lexical)
                        .context("access to reserved path check failed: unreadable symlink")?;
                    let resolved_target = if link_target.is_absolute() {
                        link_target
                    } else if let Some(parent) = lexical.parent() {
                        parent.join(link_target)
                    } else {
                        bail!("access to reserved path check failed: symlink has no parent");
                    };
                    if let Ok(norm_target) = normalize_lexical_path(&resolved_target) {
                        self.check_single_resolved_path(&norm_target)?;
                    }
                }
                let canonical = fs::canonicalize(&lexical)
                    .context("access to reserved path check failed: cannot canonicalize target")?;
                self.check_single_resolved_path(&canonical)?;
                if let Ok(target_meta) = fs::metadata(&canonical) {
                    self.check_metadata(&target_meta)?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Non-existent target: check every existing ancestor and its canonicalized form
                // joined with the remaining suffix.
                let mut found_ancestor = false;
                for ancestor in lexical.ancestors() {
                    match fs::symlink_metadata(ancestor) {
                        Ok(anc_meta) => {
                            found_ancestor = true;
                            self.check_metadata(&anc_meta)?;
                            let canonical_ancestor = fs::canonicalize(ancestor).context(
                                "access to reserved path check failed: cannot canonicalize ancestor",
                            )?;
                            let suffix = lexical.strip_prefix(ancestor).context(
                                "access to reserved path check failed: ancestor mismatch",
                            )?;
                            let reconstructed = canonical_ancestor.join(suffix);
                            self.check_single_resolved_path(&reconstructed)?;
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(_) => {
                            bail!("access to reserved path check failed: unreadable ancestor");
                        }
                    }
                }
                if !found_ancestor {
                    bail!("access to reserved path check failed: no existing ancestor");
                }
            }
            Err(_) => {
                bail!("access to reserved path check failed: unreadable path metadata");
            }
        }

        Ok(())
    }

    /// Returns `true` if `abs_path` is a reserved file/directory and should be omitted from
    /// directory listings, trees, and search results.
    #[must_use]
    pub fn is_reserved_entry(&self, abs_path: &Path) -> bool {
        if self.is_empty() {
            return false;
        }
        self.check_path(abs_path).is_err()
    }

    fn check_single_resolved_path(&self, path: &Path) -> anyhow::Result<()> {
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            if self.matches_exact_or_folded(ancestor) {
                bail!("access to reserved path is blocked");
            }
            if self.matches_patterns(ancestor) {
                bail!("access to reserved path is blocked (matches reserved pattern)");
            }
        }
        Ok(())
    }

    fn matches_exact_or_folded(&self, path: &Path) -> bool {
        if self.lexical_paths.iter().any(|reserved| reserved == path)
            || self.canonical_paths.iter().any(|reserved| reserved == path)
        {
            return true;
        }
        if self.case_insensitive {
            let folded = fold_path(path);
            if self.folded_lexical.contains(&folded) || self.folded_canonical.contains(&folded) {
                return true;
            }
        }
        false
    }

    fn matches_patterns(&self, path: &Path) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        let full = path.to_string_lossy();
        let trimmed = full.trim_start_matches('/');

        // Collect all relative suffixes (e.g. "a/b/c", "b/c", "c") so patterns like
        // ".agent-guard" or ".agent-guard/**" match at any directory depth.
        let mut suffixes: Vec<String> = Vec::new();
        let mut components: Vec<String> = Vec::new();
        for comp in path.components() {
            if let Component::Normal(seg) = comp {
                components.push(seg.to_string_lossy().into_owned());
            }
        }
        for start in 0..components.len() {
            if let Some(slice) = components.get(start..) {
                suffixes.push(slice.join("/"));
            }
        }

        for pat in &self.patterns {
            if glob_match(pat, &full, self.case_insensitive)
                || (!trimmed.is_empty() && glob_match(pat, trimmed, self.case_insensitive))
            {
                return true;
            }
            if !pat.starts_with('/')
                && suffixes
                    .iter()
                    .any(|s| glob_match(pat, s, self.case_insensitive))
            {
                return true;
            }
        }
        false
    }
}

fn fold_path(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

fn normalize_lexical_path(path: &Path) -> anyhow::Result<PathBuf> {
    let mut out = PathBuf::new();
    let mut has_root = false;
    let mut segs: Vec<OsString> = Vec::new();

    for comp in path.components() {
        match comp {
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::Normal(seg) => {
                segs.push(seg.to_os_string());
            }
            Component::ParentDir => {
                if segs.pop().is_none() && !has_root {
                    bail!("path contains escaping `..` component");
                }
            }
            Component::Prefix(_) => {
                bail!("unsupported path prefix");
            }
        }
    }

    if has_root {
        out.push("/");
    }
    for seg in segs {
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    Ok(out)
}

fn canonicalize_or_ancestor(path: &Path) -> anyhow::Result<Option<PathBuf>> {
    match fs::canonicalize(path) {
        Ok(c) => Ok(Some(c)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            for ancestor in path.ancestors() {
                if ancestor.as_os_str().is_empty() {
                    continue;
                }
                match fs::canonicalize(ancestor) {
                    Ok(ca) => {
                        let suffix = path
                            .strip_prefix(ancestor)
                            .unwrap_or_else(|_| Path::new(""));
                        return Ok(Some(ca.join(suffix)));
                    }
                    Err(ae) if ae.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(ae) => return Err(ae.into()),
                }
            }
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// Pure safe-Rust glob matcher supporting `*`, `**`, `?`, `[abc]`, `[!abc]`, and `{a,b}`.
pub(crate) fn glob_match(pattern: &str, candidate: &str, case_insensitive: bool) -> bool {
    let pat = if case_insensitive {
        pattern.to_lowercase()
    } else {
        pattern.to_owned()
    };
    let text = if case_insensitive {
        candidate.to_lowercase()
    } else {
        candidate.to_owned()
    };

    if let Some((prefix, rest)) = pat.split_once('{')
        && let Some((alts, suffix)) = rest.split_once('}')
        && !alts.contains('{')
    {
        return alts.split(',').any(|alt| {
            let expanded = format!("{prefix}{alt}{suffix}");
            glob_match(&expanded, &text, false)
        });
    }

    let pat_segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
    let txt_segs: Vec<&str> = text.split('/').filter(|s| !s.is_empty()).collect();
    match_segments(&pat_segs, &txt_segs)
}

fn match_segments(pat_segs: &[&str], txt_segs: &[&str]) -> bool {
    match (pat_segs.first(), txt_segs.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            if let Some(rest_pat) = pat_segs.get(1..) {
                if match_segments(rest_pat, txt_segs) {
                    return true;
                }
                if let Some(rest_txt) = txt_segs.get(1..) {
                    return match_segments(pat_segs, rest_txt);
                }
            }
            false
        }
        (Some(_), None) | (None, Some(_)) => false,
        (Some(p), Some(t)) => {
            if match_segment(p, t)
                && let (Some(rp), Some(rt)) = (pat_segs.get(1..), txt_segs.get(1..))
            {
                return match_segments(rp, rt);
            }
            false
        }
    }
}

fn match_segment(pat: &str, txt: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = txt.chars().collect();
    match_chars(&p, &t)
}

fn match_chars(pat: &[char], txt: &[char]) -> bool {
    match (pat.first(), txt.first()) {
        (None, None) => true,
        (Some('*'), _) => {
            if let Some(rp) = pat.get(1..)
                && match_chars(rp, txt)
            {
                return true;
            }
            if let Some(rt) = txt.get(1..) {
                return match_chars(pat, rt);
            }
            false
        }
        (Some(_), None) | (None, Some(_)) => false,
        (Some('?'), Some(_)) => {
            if let (Some(rp), Some(rt)) = (pat.get(1..), txt.get(1..)) {
                match_chars(rp, rt)
            } else {
                false
            }
        }
        (Some('['), Some(&tc)) => {
            if let Some(close_idx) = pat.iter().skip(1).position(|&c| c == ']') {
                let class_end = close_idx + 1;
                if let (Some(class_slice), Some(rp), Some(rt)) = (
                    pat.get(1..class_end),
                    pat.get(class_end + 1..),
                    txt.get(1..),
                ) && char_in_class(tc, class_slice)
                {
                    return match_chars(rp, rt);
                }
                false
            } else if let (Some(rp), Some(rt)) = (pat.get(1..), txt.get(1..)) {
                tc == '[' && match_chars(rp, rt)
            } else {
                false
            }
        }
        (Some(&pc), Some(&tc)) => {
            if pc == tc
                && let (Some(rp), Some(rt)) = (pat.get(1..), txt.get(1..))
            {
                match_chars(rp, rt)
            } else {
                false
            }
        }
    }
}

fn char_in_class(ch: char, class: &[char]) -> bool {
    let (negated, body) = match class.first() {
        Some('!' | '^') => (true, class.get(1..).unwrap_or(&[])),
        _ => (false, class),
    };
    let mut matched = false;
    let mut idx = 0;
    while idx < body.len() {
        if let (Some(&start), Some('-'), Some(&end)) =
            (body.get(idx), body.get(idx + 1), body.get(idx + 2))
        {
            if ch >= start && ch <= end {
                matched = true;
            }
            idx += 3;
        } else if let Some(&c) = body.get(idx) {
            if ch == c {
                matched = true;
            }
            idx += 1;
        } else {
            break;
        }
    }
    if negated { !matched } else { matched }
}

#[derive(Debug, Clone)]
struct CompiledPathRule {
    allowed_roots: Vec<PathBuf>,
    path_fields: BTreeSet<String>,
    allowed_non_path_fields: BTreeSet<String>,
    deny_unknown_fields: bool,
    tool_matcher: ToolPatternMatcher,
    max_decode_passes: usize,
    reserved: ReservedPathMatcher,
}

/// Pre-forward runtime path and symlink-containment verifier executed inside `GuardedExecutor`.
///
/// Canonicalizes real filesystem paths and verifies containment within canonicalized
/// `allowed_roots` before forwarding a permitted tool call. When forwarding to an
/// unconstrained child process, pre-forward verification alone cannot prevent TOCTOU races;
/// enforceable filesystem confinement is provided by `GuardedFsExecutor` or an OS sandbox.
#[derive(Debug, Clone)]
pub struct RuntimePathVerifier {
    allowed_roots: Vec<PathBuf>,
    path_fields: BTreeSet<String>,
    allowed_non_path_fields: BTreeSet<String>,
    deny_unknown_fields: bool,
    tool_matcher: ToolPatternMatcher,
    max_decode_passes: usize,
    reserved: ReservedPathMatcher,
    rule_specs: Vec<CompiledPathRule>,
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
            allowed_non_path_fields: BTreeSet::new(),
            deny_unknown_fields: false,
            tool_matcher: ToolPatternMatcher::from_patterns(&[])?,
            max_decode_passes: DEFAULT_MAX_DECODE_PASSES,
            reserved: ReservedPathMatcher::default(),
            rule_specs: Vec::new(),
        })
    }

    /// Configures per-rule path specifications so each tool is checked against its own
    /// schema (`path_fields`, `allowed_non_path_fields`, `deny_unknown_fields`, `allowed_roots`,
    /// and reserved-path rules).
    pub fn with_rule_specs(mut self, specs: &[RuntimePathRuleSpec]) -> anyhow::Result<Self> {
        let mut compiled = Vec::with_capacity(specs.len());
        for spec in specs {
            let mut canonical_roots = Vec::with_capacity(spec.allowed_roots.len());
            for root in &spec.allowed_roots {
                let canonical = fs::canonicalize(root)
                    .with_context(|| format!("failed to canonicalize allowed root `{root}`"))?;
                canonical_roots.push(canonical);
            }
            let spec_reserved_paths: Vec<PathBuf> =
                spec.reserved_paths.iter().map(PathBuf::from).collect();
            let spec_reserved = ReservedPathMatcher::new(
                &spec_reserved_paths,
                &spec.reserved_patterns,
                spec.protect_control_files,
                spec.case_insensitive_reserved,
            )?;
            self.reserved.merge_from(&spec_reserved);
            compiled.push(CompiledPathRule {
                allowed_roots: canonical_roots,
                path_fields: spec.path_fields.clone(),
                allowed_non_path_fields: spec.allowed_non_path_fields.clone(),
                deny_unknown_fields: spec.deny_unknown_fields,
                tool_matcher: ToolPatternMatcher::from_patterns(&spec.tool_patterns)?,
                max_decode_passes: spec.max_decode_passes,
                reserved: spec_reserved,
            });
        }
        self.rule_specs = compiled;
        Ok(self)
    }

    /// Configures explicit reserved paths and optional control-file protection on this verifier.
    pub fn with_reserved_paths(
        mut self,
        reserved_paths: &[PathBuf],
        protect_control_files: bool,
    ) -> anyhow::Result<Self> {
        let matcher = ReservedPathMatcher::new(reserved_paths, &[], protect_control_files, true)?;
        self.reserved.merge_from(&matcher);
        Ok(self)
    }

    /// Replaces or merges a custom `ReservedPathMatcher` into this verifier.
    #[must_use]
    pub fn with_reserved_matcher(mut self, matcher: ReservedPathMatcher) -> Self {
        self.reserved.merge_from(&matcher);
        self
    }

    /// Returns the combined `ReservedPathMatcher` enforced by this verifier.
    #[must_use]
    pub const fn reserved_matcher(&self) -> &ReservedPathMatcher {
        &self.reserved
    }

    /// Enables strict unknown-field rejection on this verifier.
    #[must_use]
    pub fn with_strict_unknown_fields(
        mut self,
        deny_unknown_fields: bool,
        allowed_non_path_fields: BTreeSet<String>,
    ) -> Self {
        self.deny_unknown_fields = deny_unknown_fields;
        self.allowed_non_path_fields = allowed_non_path_fields;
        self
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

    #[must_use]
    pub fn path_fields(&self) -> &BTreeSet<String> {
        &self.path_fields
    }

    #[must_use]
    pub const fn max_decode_passes(&self) -> usize {
        self.max_decode_passes
    }

    #[must_use]
    pub fn has_configured_roots(&self) -> bool {
        !self.allowed_roots.is_empty()
    }

    #[must_use]
    pub fn matches_request(&self, req: &ToolRequest) -> bool {
        if self.rule_specs.is_empty() {
            self.tool_matcher.matches_request(req)
        } else {
            self.rule_specs
                .iter()
                .any(|spec| spec.tool_matcher.matches_request(req))
        }
    }

    /// Verifies all path-like arguments in `req.arguments` against the real filesystem.
    pub fn verify_request_paths(
        &self,
        req: &ToolRequest,
        workspace_root: Option<&Path>,
    ) -> anyhow::Result<()> {
        if self.rule_specs.is_empty() {
            if !self.tool_matcher.matches_request(req) {
                return Ok(());
            }
            return inspect_value_with_spec(
                &req.arguments,
                None,
                workspace_root,
                0,
                &self.allowed_roots,
                &self.path_fields,
                &self.allowed_non_path_fields,
                self.deny_unknown_fields,
                self.max_decode_passes,
                &self.reserved,
            );
        }

        for spec in &self.rule_specs {
            if !spec.tool_matcher.matches_request(req) {
                continue;
            }
            let effective_roots = if spec.allowed_roots.is_empty() {
                &self.allowed_roots
            } else {
                &spec.allowed_roots
            };
            let mut combined_reserved = spec.reserved.clone();
            combined_reserved.merge_from(&self.reserved);
            inspect_value_with_spec(
                &req.arguments,
                None,
                workspace_root,
                0,
                effective_roots,
                &spec.path_fields,
                &spec.allowed_non_path_fields,
                spec.deny_unknown_fields,
                spec.max_decode_passes,
                &combined_reserved,
            )?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_value_with_spec(
    value: &Value,
    field_name: Option<&str>,
    workspace_root: Option<&Path>,
    depth: usize,
    allowed_roots: &[PathBuf],
    path_fields: &BTreeSet<String>,
    allowed_non_path_fields: &BTreeSet<String>,
    deny_unknown_fields: bool,
    max_decode_passes: usize,
    reserved: &ReservedPathMatcher,
) -> anyhow::Result<()> {
    if depth > MAX_JSON_DEPTH {
        bail!("JSON nesting depth {depth} exceeds maximum {MAX_JSON_DEPTH} in runtime verifier");
    }

    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(text) => {
            if field_name.is_some_and(|f| path_fields.contains(f)) {
                verify_single_path_with_roots(
                    text,
                    workspace_root,
                    allowed_roots,
                    max_decode_passes,
                    reserved,
                )?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                inspect_value_with_spec(
                    item,
                    field_name,
                    workspace_root,
                    depth.saturating_add(1),
                    allowed_roots,
                    path_fields,
                    allowed_non_path_fields,
                    deny_unknown_fields,
                    max_decode_passes,
                    reserved,
                )?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                if deny_unknown_fields
                    && !path_fields.contains(k.as_str())
                    && !allowed_non_path_fields.contains(k.as_str())
                {
                    bail!(
                        "runtime path verification rejected unconfigured field `{k}` (strict schema)"
                    );
                }
                inspect_value_with_spec(
                    v,
                    Some(k.as_str()),
                    workspace_root,
                    depth.saturating_add(1),
                    allowed_roots,
                    path_fields,
                    allowed_non_path_fields,
                    deny_unknown_fields,
                    max_decode_passes,
                    reserved,
                )?;
            }
            Ok(())
        }
    }
}

fn verify_single_path_with_roots(
    raw: &str,
    workspace_root: Option<&Path>,
    allowed_roots: &[PathBuf],
    max_decode_passes: usize,
    reserved: &ReservedPathMatcher,
) -> anyhow::Result<()> {
    if allowed_roots.is_empty() {
        bail!("runtime path verification failed: no allowed_roots configured");
    }
    if raw.trim().is_empty() {
        bail!("runtime path verification rejected empty path");
    }

    let decoded = decode_path_percent_layers(raw, max_decode_passes).map_err(|reason| {
        anyhow::anyhow!("runtime path verification rejected path `{raw}`: {reason}")
    })?;
    if decoded.trim().is_empty() {
        bail!("runtime path verification rejected empty decoded path `{raw}`");
    }

    verify_resolved_path_with_roots(raw, workspace_root, allowed_roots, reserved)?;
    if decoded != raw {
        verify_resolved_path_with_roots(&decoded, workspace_root, allowed_roots, reserved)?;
    }
    Ok(())
}

fn verify_resolved_path_with_roots(
    path_str: &str,
    workspace_root: Option<&Path>,
    allowed_roots: &[PathBuf],
    reserved: &ReservedPathMatcher,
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
        if !allowed_roots.iter().any(|root| canonical.starts_with(root)) {
            bail!(
                "runtime path check blocked `{}` (resolved to `{}`) outside allowed_roots",
                path_str,
                canonical.display()
            );
        }
        reserved.check_path(&resolved)?;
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
            if !allowed_roots
                .iter()
                .any(|root| canonical_ancestor.starts_with(root))
            {
                bail!(
                    "runtime path check blocked ancestor `{}` outside allowed_roots",
                    canonical_ancestor.display()
                );
            }
            let suffix = resolved
                .strip_prefix(ancestor)
                .with_context(|| format!("failed to strip ancestor `{}`", ancestor.display()))?;
            for comp in suffix.components() {
                if !matches!(comp, Component::Normal(_)) {
                    bail!(
                        "runtime path verification rejected non-normal component in `{path_str}`"
                    );
                }
            }
            reserved.check_path(&resolved)?;
            return Ok(());
        }
    }

    bail!("runtime path verification found no existing ancestor for `{path_str}`");
}
