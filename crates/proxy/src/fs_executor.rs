use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use agent_guard_core::{
    ExecutionPermit, ExecutionTrace, GuardedExecutor, PolicyContext, ToolRequest,
};
use agent_guard_policies::fs_registry::{FsToolSpec, is_supported_strict_fs_tool, lookup_fs_tool};
use agent_guard_policies::{
    DEFAULT_MAX_DECODE_PASSES, DEFAULT_PATH_FIELDS, decode_path_percent_layers,
};
use anyhow::{Context, bail};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use serde_json::{Value, json};

use crate::path_verify::{ReservedPathMatcher, RuntimePathVerifier, glob_match};
use crate::pipeline::{GuardPipeline, PipelineOutcome};

/// Resource and traversal bounds enforced by `GuardedFsExecutor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsLimits {
    pub max_read_bytes: u64,
    pub max_write_bytes: u64,
    pub max_depth: usize,
    pub max_multi_files: usize,
    pub max_entries: usize,
    pub max_results: usize,
}

impl Default for FsLimits {
    fn default() -> Self {
        Self {
            max_read_bytes: 4 * 1024 * 1024,
            max_write_bytes: 4 * 1024 * 1024,
            max_depth: 32,
            max_multi_files: 64,
            max_entries: 1000,
            max_results: 1000,
        }
    }
}

/// Optional hook invoked right before a mutating filesystem operation executes.
pub type PreconditionCheckFn = Arc<dyn Fn(&ToolRequest) -> anyhow::Result<()> + Send + Sync>;

/// Controls how path-sensitive tools are bounded at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FsBoundaryMode {
    /// Enforce handle-relative filesystem operations inside `GuardedFsExecutor` for all
    /// supported strict-mode filesystem tools and fail closed for unverified path-sensitive tools.
    #[default]
    Strict,
    /// Forward validated requests to an external downstream server that is itself confined
    /// by an OS-level sandbox (configured by the operator via `--external-fs-sandbox`).
    ExternalSandbox,
}

#[derive(Debug, Clone)]
struct RootHandle {
    lexical: PathBuf,
    canonical: PathBuf,
    dir: Arc<Dir>,
}

struct ResolvedTarget {
    dir: Arc<Dir>,
    rel: PathBuf,
    canonical_abs: PathBuf,
}

/// Handle-relative capability filesystem executor backed by `cap-std` directory handles.
pub struct GuardedFsExecutor {
    roots: Vec<RootHandle>,
    workspace_root: Option<PathBuf>,
    ctx: PolicyContext,
    path_fields: BTreeSet<String>,
    max_decode_passes: usize,
    reserved: ReservedPathMatcher,
    limits: FsLimits,
    precondition_check: Option<PreconditionCheckFn>,
}

impl GuardedFsExecutor {
    pub fn new(
        allowed_roots: &[PathBuf],
        workspace_root: Option<PathBuf>,
        ctx: PolicyContext,
        path_fields: BTreeSet<String>,
        max_decode_passes: usize,
    ) -> anyhow::Result<Self> {
        let mut roots = Vec::with_capacity(allowed_roots.len());
        for root in allowed_roots {
            let canonical = std::fs::canonicalize(root).with_context(|| {
                format!("failed to canonicalize allowed root `{}`", root.display())
            })?;
            let lexical = normalize_lexical_abs(root).unwrap_or_else(|| canonical.clone());
            let dir =
                Dir::open_ambient_dir(&canonical, ambient_authority()).with_context(|| {
                    format!(
                        "failed to open capability handle for allowed root `{}`",
                        canonical.display()
                    )
                })?;
            roots.push(RootHandle {
                lexical,
                canonical,
                dir: Arc::new(dir),
            });
        }

        let effective_fields = if path_fields.is_empty() {
            DEFAULT_PATH_FIELDS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            path_fields
        };

        Ok(Self {
            roots,
            workspace_root,
            ctx,
            path_fields: effective_fields,
            max_decode_passes: if max_decode_passes == 0 {
                DEFAULT_MAX_DECODE_PASSES
            } else {
                max_decode_passes
            },
            reserved: ReservedPathMatcher::default(),
            limits: FsLimits::default(),
            precondition_check: None,
        })
    }

    #[must_use]
    pub fn with_reserved(mut self, reserved: ReservedPathMatcher) -> Self {
        self.reserved = reserved;
        self
    }

    #[must_use]
    pub const fn with_limits(mut self, limits: FsLimits) -> Self {
        self.limits = limits;
        self
    }

    #[must_use]
    pub fn with_precondition_check(mut self, check: PreconditionCheckFn) -> Self {
        self.precondition_check = Some(check);
        self
    }

    #[must_use]
    pub fn supports_tool(tool_name: &str) -> bool {
        is_supported_strict_fs_tool(tool_name)
    }

    fn validate_args_against_spec(
        &self,
        spec: &FsToolSpec,
        args: &serde_json::Map<String, Value>,
    ) -> anyhow::Result<Option<String>> {
        // For single-path tools whose canonical field is `"path"`, allow a single configured alias
        // from `self.path_fields` (e.g. `filePath`) when `"path"` is not present.
        let mut single_path_alias: Option<String> = None;
        if spec.path_fields.len() == 1
            && let Some(pf) = spec.path_fields.first()
            && !pf.is_array
            && pf.field == "path"
            && !args.contains_key("path")
        {
            for k in args.keys() {
                if self.path_fields.contains(k.as_str()) {
                    if single_path_alias.is_some() {
                        bail!("multiple path fields in filesystem tool request (fail-closed)");
                    }
                    single_path_alias = Some(k.clone());
                }
            }
        }

        for k in args.keys() {
            let is_spec_path = spec.path_fields.iter().any(|pf| pf.field == k.as_str());
            let is_alias = single_path_alias.as_deref() == Some(k.as_str());
            let is_extra = spec.allowed_extra_fields.contains(&k.as_str());
            if !is_spec_path && !is_alias && !is_extra {
                bail!(
                    "unexpected argument field `{k}` for `{}` (fail-closed)",
                    spec.name
                );
            }
        }

        for pf in spec.path_fields {
            let key = if pf.field == "path" {
                single_path_alias.as_deref().unwrap_or(pf.field)
            } else {
                pf.field
            };
            match args.get(key) {
                None => {
                    if pf.required {
                        bail!("missing required field `{key}` for `{}`", spec.name);
                    }
                }
                Some(val) => {
                    if pf.is_array {
                        let Some(arr) = val.as_array() else {
                            bail!("field `{key}` for `{}` must be an array", spec.name);
                        };
                        if arr.is_empty() {
                            bail!("field `{key}` for `{}` must not be empty", spec.name);
                        }
                        if arr.len() > self.limits.max_multi_files {
                            bail!(
                                "field `{key}` exceeds max_multi_files ({})",
                                self.limits.max_multi_files
                            );
                        }
                        for item in arr {
                            if !item.is_string() {
                                bail!("all items in `{key}` for `{}` must be strings", spec.name);
                            }
                        }
                    } else if !val.is_string() {
                        bail!("field `{key}` for `{}` must be a string", spec.name);
                    }
                }
            }
        }

        Ok(single_path_alias)
    }

    fn resolve_within_root(&self, raw_path: &str) -> anyhow::Result<ResolvedTarget> {
        if self.roots.is_empty() {
            bail!("GuardedFsExecutor has no configured allowed_roots");
        }
        let decoded = decode_path_percent_layers(raw_path, self.max_decode_passes)
            .map_err(|reason| anyhow::anyhow!("invalid path `{raw_path}`: {reason}"))?;
        if decoded.trim().is_empty() {
            bail!("path must not be empty");
        }

        let candidate = Path::new(&decoded);
        let abs_candidate = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else if let Some(ws) = &self.workspace_root {
            ws.join(candidate)
        } else {
            bail!("relative path `{raw_path}` rejected without workspace_root");
        };

        let mut normalized_components: Vec<String> = Vec::new();
        for comp in abs_candidate.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(seg) => {
                    normalized_components.push(seg.to_string_lossy().into_owned());
                }
                Component::ParentDir | Component::Prefix(_) => {
                    bail!("non-normal path component in `{raw_path}`");
                }
            }
        }

        let mut clean_abs = PathBuf::from("/");
        for seg in &normalized_components {
            clean_abs.push(seg);
        }

        self.reserved.check_path(&clean_abs)?;

        for root in &self.roots {
            if let Ok(rel) = clean_abs
                .strip_prefix(&root.canonical)
                .or_else(|_| clean_abs.strip_prefix(&root.lexical))
            {
                let rel_path = if rel.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    rel.to_path_buf()
                };
                let canonical_abs = if rel_path == Path::new(".") {
                    root.canonical.clone()
                } else {
                    root.canonical.join(&rel_path)
                };
                self.reserved.check_path(&canonical_abs)?;
                return Ok(ResolvedTarget {
                    dir: Arc::clone(&root.dir),
                    rel: rel_path,
                    canonical_abs,
                });
            }
        }

        bail!("path `{raw_path}` is outside configured allowed_roots");
    }

    fn check_cap_metadata(&self, meta: &cap_std::fs::Metadata) -> anyhow::Result<()> {
        #[cfg(unix)]
        {
            use cap_std::fs::MetadataExt;
            self.reserved.check_dev_ino(meta.dev(), meta.ino())?;
        }
        #[cfg(not(unix))]
        let _ = meta;
        Ok(())
    }

    fn read_bounded_bytes(&self, target: &ResolvedTarget) -> anyhow::Result<Vec<u8>> {
        let file = target.dir.open(&target.rel).with_context(|| {
            format!(
                "failed to open `{}` within capability root",
                target.rel.display()
            )
        })?;
        let meta = file.metadata()?;
        self.check_cap_metadata(&meta)?;
        let mut buf = Vec::new();
        file.take(self.limits.max_read_bytes.saturating_add(1))
            .read_to_end(&mut buf)?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > self.limits.max_read_bytes {
            bail!(
                "file exceeds maximum readable size of {} bytes",
                self.limits.max_read_bytes
            );
        }
        Ok(buf)
    }

    fn read_bounded_utf8(&self, target: &ResolvedTarget) -> anyhow::Result<String> {
        let buf = self.read_bounded_bytes(target)?;
        String::from_utf8(buf).map_err(|_| anyhow::anyhow!("file is not valid UTF-8"))
    }

    fn ensure_parent_dirs(&self, target: &ResolvedTarget) -> anyhow::Result<()> {
        if let Some(parent) = target.rel.parent()
            && !parent.as_os_str().is_empty()
            && parent != Path::new(".")
        {
            if let Some(abs_parent) = target.canonical_abs.parent() {
                self.reserved.check_path(abs_parent)?;
            }
            target.dir.create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create parent directory `{}` within capability root",
                    parent.display()
                )
            })?;
        }
        Ok(())
    }

    fn run_precondition(&self, spec: &FsToolSpec, req: &ToolRequest) -> anyhow::Result<()> {
        if spec.is_mutating
            && let Some(check) = &self.precondition_check
        {
            check(req)?;
        }
        Ok(())
    }

    fn exec_read_text(
        &self,
        target: &ResolvedTarget,
        args: &serde_json::Map<String, Value>,
        allow_encoding: bool,
    ) -> anyhow::Result<Value> {
        if allow_encoding
            && let Some(enc) = args.get("encoding")
            && enc.as_str() != Some("utf-8")
        {
            bail!("unsupported encoding in read_file");
        }
        let head = parse_non_negative_usize_opt(args.get("head"), "head")?;
        let tail = parse_non_negative_usize_opt(args.get("tail"), "tail")?;
        if head.is_some() && tail.is_some() {
            bail!("`head` and `tail` are mutually exclusive");
        }

        let text = self.read_bounded_utf8(target)?;
        let sliced = if head == Some(0) || tail == Some(0) {
            String::new()
        } else if let Some(n) = head {
            text.lines().take(n).collect::<Vec<_>>().join("\n")
        } else if let Some(n) = tail {
            let lines: Vec<&str> = text.lines().collect();
            let start = lines.len().saturating_sub(n);
            lines.get(start..).unwrap_or(&[]).join("\n")
        } else {
            text
        };

        Ok(text_tool_result(sliced))
    }

    fn exec_read_multiple(&self, args: &serde_json::Map<String, Value>) -> anyhow::Result<Value> {
        let Some(arr) = args.get("paths").and_then(Value::as_array) else {
            bail!("read_multiple_files requires `paths` array");
        };

        // Phase 1: validate, resolve, check reserved, and read ALL files before returning anything.
        let mut results: Vec<(String, String)> = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(raw) = item.as_str() else {
                bail!("read_multiple_files `paths` items must be strings");
            };
            let target = self.resolve_within_root(raw)?;
            let text = self.read_bounded_utf8(&target)?;
            results.push((raw.to_owned(), text));
        }

        // Phase 2: format output deterministically.
        let sections: Vec<String> = results
            .into_iter()
            .map(|(p, text)| format!("=== {p} ===\n{text}"))
            .collect();
        Ok(text_tool_result(sections.join("\n\n")))
    }

    fn open_target_dir(&self, target: &ResolvedTarget) -> anyhow::Result<Arc<Dir>> {
        if target.rel == Path::new(".") {
            let meta = target.dir.dir_metadata()?;
            self.check_cap_metadata(&meta)?;
            return Ok(Arc::clone(&target.dir));
        }
        let meta = target.dir.symlink_metadata(&target.rel).with_context(|| {
            format!(
                "failed to stat dir `{}` within capability root",
                target.rel.display()
            )
        })?;
        self.check_cap_metadata(&meta)?;
        let sub = target.dir.open_dir(&target.rel).with_context(|| {
            format!(
                "failed to open dir `{}` within capability root",
                target.rel.display()
            )
        })?;
        Ok(Arc::new(sub))
    }

    fn exec_list_dir(
        &self,
        target: &ResolvedTarget,
        tool_name: &str,
        args: &serde_json::Map<String, Value>,
    ) -> anyhow::Result<Value> {
        let sort_by = match args.get("sortBy") {
            None => "name",
            Some(v) => match v.as_str() {
                Some("name") => "name",
                Some("size") => "size",
                _ => bail!("invalid `sortBy` value (expected \"name\" or \"size\")"),
            },
        };

        let sub = self.open_target_dir(target)?;
        struct DirEntryInfo {
            name: String,
            is_dir: bool,
            size: u64,
        }

        let mut items: Vec<DirEntryInfo> = Vec::new();
        for entry in sub.entries()? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let entry_abs = target.canonical_abs.join(&name);
            if self.reserved.is_reserved_entry(&entry_abs) {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if self.check_cap_metadata(&meta).is_err() {
                    continue;
                }
                items.push(DirEntryInfo {
                    name,
                    is_dir: meta.is_dir(),
                    size: meta.len(),
                });
            }
            if items.len() >= self.limits.max_entries {
                break;
            }
        }

        if sort_by == "size" {
            items.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
        } else {
            items.sort_by(|a, b| a.name.cmp(&b.name));
        }

        let lines: Vec<String> = items
            .into_iter()
            .map(|item| match tool_name {
                "list_dir" => item.name,
                "list_directory" => {
                    if item.is_dir {
                        format!("[DIR] {}", item.name)
                    } else {
                        format!("[FILE] {}", item.name)
                    }
                }
                "list_directory_with_sizes" => {
                    if item.is_dir {
                        format!("[DIR] {}", item.name)
                    } else {
                        format!("[FILE] {} ({} bytes)", item.name, item.size)
                    }
                }
                _ => item.name,
            })
            .collect();

        Ok(text_tool_result(lines.join("\n")))
    }

    fn exec_directory_tree(
        &self,
        target: &ResolvedTarget,
        args: &serde_json::Map<String, Value>,
    ) -> anyhow::Result<Value> {
        let excludes = parse_string_array_opt(args.get("excludePatterns"), "excludePatterns")?;
        let requested_depth = parse_positive_usize_opt(args.get("depth"), "depth")?;
        let effective_max_depth =
            requested_depth.map_or(self.limits.max_depth, |d| d.min(self.limits.max_depth));
        let sub = self.open_target_dir(target)?;
        let mut entry_count = 0usize;
        let children = self.build_tree_children(
            &sub,
            &target.canonical_abs,
            Path::new(""),
            1,
            effective_max_depth,
            &excludes,
            &mut entry_count,
        )?;
        let text = serde_json::to_string_pretty(&children)?;
        Ok(text_tool_result(text))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_tree_children(
        &self,
        dir: &Dir,
        abs_dir: &Path,
        rel_dir: &Path,
        level: usize,
        effective_max_depth: usize,
        excludes: &[String],
        entry_count: &mut usize,
    ) -> anyhow::Result<Vec<Value>> {
        if level > effective_max_depth || *entry_count >= self.limits.max_entries {
            return Ok(Vec::new());
        }

        let mut names_and_types: BTreeMap<String, bool> = BTreeMap::new();
        for entry in dir.entries()? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let entry_abs = abs_dir.join(&name);
            let entry_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel_dir.join(&name)
            };

            if self.reserved.is_reserved_entry(&entry_abs) {
                continue;
            }
            let ft = entry.file_type()?;
            // Never follow symlinks in directory_tree.
            if ft.is_symlink() {
                continue;
            }
            let is_dir = ft.is_dir();
            if matches_any_exclude(&entry_rel, &name, is_dir, excludes) {
                continue;
            }
            if let Ok(meta) = entry.metadata()
                && self.check_cap_metadata(&meta).is_err()
            {
                continue;
            }
            names_and_types.insert(name, is_dir);
        }

        let mut out = Vec::new();
        for (name, is_dir) in names_and_types {
            if *entry_count >= self.limits.max_entries {
                break;
            }
            *entry_count += 1;
            let entry_abs = abs_dir.join(&name);
            let entry_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel_dir.join(&name)
            };

            if is_dir {
                if level >= effective_max_depth {
                    out.push(json!({
                        "name": name,
                        "type": "directory",
                    }));
                } else {
                    let sub = dir.open_dir(&name)?;
                    let sub_children = self.build_tree_children(
                        &sub,
                        &entry_abs,
                        &entry_rel,
                        level + 1,
                        effective_max_depth,
                        excludes,
                        entry_count,
                    )?;
                    out.push(json!({
                        "name": name,
                        "type": "directory",
                        "children": sub_children,
                    }));
                }
            } else {
                out.push(json!({
                    "name": name,
                    "type": "file",
                }));
            }
        }
        Ok(out)
    }

    fn exec_search_files(
        &self,
        target: &ResolvedTarget,
        args: &serde_json::Map<String, Value>,
    ) -> anyhow::Result<Value> {
        let Some(pattern) = args.get("pattern").and_then(Value::as_str) else {
            bail!("search_files requires string `pattern`");
        };
        if pattern.trim().is_empty() {
            bail!("search_files `pattern` must not be empty");
        }
        let excludes = parse_string_array_opt(args.get("excludePatterns"), "excludePatterns")?;
        let sub = self.open_target_dir(target)?;

        let mut entries_visited = 0usize;
        let mut results: Vec<String> = Vec::new();
        self.search_recursive(
            &sub,
            &target.canonical_abs,
            Path::new(""),
            0,
            pattern,
            &excludes,
            &mut entries_visited,
            &mut results,
        )?;
        results.sort();
        Ok(text_tool_result(results.join("\n")))
    }

    #[allow(clippy::too_many_arguments)]
    fn search_recursive(
        &self,
        dir: &Dir,
        abs_dir: &Path,
        rel_dir: &Path,
        depth: usize,
        pattern: &str,
        excludes: &[String],
        entries_visited: &mut usize,
        results: &mut Vec<String>,
    ) -> anyhow::Result<()> {
        if depth >= self.limits.max_depth
            || *entries_visited >= self.limits.max_entries
            || results.len() >= self.limits.max_results
        {
            return Ok(());
        }

        let mut sorted_names: BTreeMap<String, bool> = BTreeMap::new();
        for entry in dir.entries()? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let entry_abs = abs_dir.join(&name);
            let entry_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel_dir.join(&name)
            };

            if self.reserved.is_reserved_entry(&entry_abs) {
                continue;
            }
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            let is_dir = ft.is_dir();
            if matches_any_exclude(&entry_rel, &name, is_dir, excludes) {
                continue;
            }
            if let Ok(meta) = entry.metadata()
                && self.check_cap_metadata(&meta).is_err()
            {
                continue;
            }
            sorted_names.insert(name, is_dir);
        }

        for (name, is_dir) in sorted_names {
            if *entries_visited >= self.limits.max_entries
                || results.len() >= self.limits.max_results
            {
                break;
            }
            *entries_visited += 1;

            let entry_abs = abs_dir.join(&name);
            let entry_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel_dir.join(&name)
            };
            let rel_str = entry_rel.to_string_lossy();

            let matched = glob_match(pattern, &rel_str, false);

            if matched {
                results.push(entry_abs.to_string_lossy().into_owned());
                if results.len() >= self.limits.max_results {
                    break;
                }
            }

            if is_dir {
                let sub = dir.open_dir(&name)?;
                self.search_recursive(
                    &sub,
                    &entry_abs,
                    &entry_rel,
                    depth + 1,
                    pattern,
                    excludes,
                    entries_visited,
                    results,
                )?;
            }
        }
        Ok(())
    }

    fn exec_get_file_info(&self, target: &ResolvedTarget) -> anyhow::Result<Value> {
        let meta = if target.rel == Path::new(".") {
            target.dir.dir_metadata()?
        } else {
            let sym_meta = target.dir.symlink_metadata(&target.rel).with_context(|| {
                format!(
                    "failed to stat `{}` within capability root",
                    target.rel.display()
                )
            })?;
            self.check_cap_metadata(&sym_meta)?;
            if sym_meta.is_symlink() {
                // Follow the symlink within `cap-std` confinement so escaping or
                // reserved-targeting symlinks are rejected.
                let resolved_meta = target.dir.metadata(&target.rel).with_context(|| {
                    format!(
                        "symlink `{}` escapes capability root or cannot be resolved",
                        target.rel.display()
                    )
                })?;
                self.check_cap_metadata(&resolved_meta)?;
            }
            sym_meta
        };

        let created = format_system_time_utc(meta.created());
        let modified = format_system_time_utc(meta.modified());
        let accessed = format_system_time_utc(meta.accessed());
        #[cfg(unix)]
        let permissions = {
            use cap_std::fs::MetadataExt;
            format!("{:04o}", meta.mode() & 0o777)
        };
        #[cfg(not(unix))]
        let permissions = if meta.permissions().readonly() {
            "readonly".to_owned()
        } else {
            "read-write".to_owned()
        };

        let text = format!(
            "size: {}\ncreated: {}\nmodified: {}\naccessed: {}\nisDirectory: {}\nisFile: {}\nisSymlink: {}\npermissions: {}\nreadonly: {}",
            meta.len(),
            created,
            modified,
            accessed,
            meta.is_dir(),
            meta.is_file(),
            meta.is_symlink(),
            permissions,
            meta.permissions().readonly()
        );
        Ok(text_tool_result(text))
    }

    fn exec_list_allowed_directories(
        &self,
        args: &serde_json::Map<String, Value>,
    ) -> anyhow::Result<Value> {
        if !args.is_empty() {
            bail!("list_allowed_directories requires an empty arguments object");
        }
        let dirs: Vec<String> = self
            .roots
            .iter()
            .map(|r| r.canonical.to_string_lossy().into_owned())
            .collect();
        Ok(text_tool_result(dirs.join("\n")))
    }

    fn exec_read_media_file(&self, target: &ResolvedTarget) -> anyhow::Result<Value> {
        let bytes = self.read_bounded_bytes(target)?;
        let mime = detect_mime_type(&target.canonical_abs);
        let b64 = base64_encode(&bytes);

        let content_item = if mime.starts_with("image/") {
            json!({
                "type": "image",
                "data": b64,
                "mimeType": mime
            })
        } else if mime.starts_with("audio/") {
            json!({
                "type": "audio",
                "data": b64,
                "mimeType": mime
            })
        } else {
            json!({
                "type": "resource",
                "resource": {
                    "uri": format!("file://{}", target.canonical_abs.display()),
                    "mimeType": mime,
                    "blob": b64
                }
            })
        };

        Ok(json!({
            "content": [content_item.clone()],
            "structuredContent": { "content": [content_item] }
        }))
    }

    fn exec_write_file(
        &self,
        target: &ResolvedTarget,
        args: &serde_json::Map<String, Value>,
        spec: &FsToolSpec,
        req: &ToolRequest,
    ) -> anyhow::Result<Value> {
        let Some(content) = args.get("content").and_then(Value::as_str) else {
            bail!("write_file requires string `content`");
        };
        if u64::try_from(content.len()).unwrap_or(u64::MAX) > self.limits.max_write_bytes {
            bail!(
                "write_file content exceeds max_write_bytes ({})",
                self.limits.max_write_bytes
            );
        }
        if let Ok(meta) = target.dir.symlink_metadata(&target.rel) {
            self.check_cap_metadata(&meta)?;
        }
        self.run_precondition(spec, req)?;
        self.ensure_parent_dirs(target)?;
        target
            .dir
            .write(&target.rel, content.as_bytes())
            .with_context(|| {
                format!(
                    "failed to write `{}` within capability root",
                    target.rel.display()
                )
            })?;
        Ok(text_tool_result("ok".to_owned()))
    }

    fn exec_append_file(
        &self,
        target: &ResolvedTarget,
        args: &serde_json::Map<String, Value>,
        spec: &FsToolSpec,
        req: &ToolRequest,
    ) -> anyhow::Result<Value> {
        let Some(content) = args.get("content").and_then(Value::as_str) else {
            bail!("append_file requires string `content`");
        };
        let add_len = u64::try_from(content.len()).unwrap_or(u64::MAX);
        if add_len > self.limits.max_write_bytes {
            bail!(
                "append_file content exceeds max_write_bytes ({})",
                self.limits.max_write_bytes
            );
        }
        if let Ok(meta) = target.dir.symlink_metadata(&target.rel) {
            self.check_cap_metadata(&meta)?;
            if meta.len().saturating_add(add_len) > self.limits.max_write_bytes {
                bail!(
                    "append_file resulting size exceeds max_write_bytes ({})",
                    self.limits.max_write_bytes
                );
            }
        }
        self.run_precondition(spec, req)?;
        self.ensure_parent_dirs(target)?;

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        let mut file = target.dir.open_with(&target.rel, &opts).with_context(|| {
            format!(
                "failed to open `{}` for append within capability root",
                target.rel.display()
            )
        })?;
        let meta = file.metadata()?;
        self.check_cap_metadata(&meta)?;
        file.write_all(content.as_bytes())?;
        Ok(text_tool_result("appended".to_owned()))
    }

    fn exec_edit_file(
        &self,
        target: &ResolvedTarget,
        args: &serde_json::Map<String, Value>,
        spec: &FsToolSpec,
        req: &ToolRequest,
    ) -> anyhow::Result<Value> {
        let Some(edits_val) = args.get("edits").and_then(Value::as_array) else {
            bail!("edit_file requires `edits` array");
        };
        if edits_val.is_empty() {
            bail!("edit_file `edits` must not be empty");
        }
        let dry_run = match args.get("dryRun") {
            None => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| anyhow::anyhow!("edit_file `dryRun` must be a boolean"))?,
        };

        let mut parsed_edits: Vec<(String, String)> = Vec::with_capacity(edits_val.len());
        for edit_item in edits_val {
            let Some(obj) = edit_item.as_object() else {
                bail!("each item in `edits` must be an object");
            };
            for k in obj.keys() {
                if k != "oldText" && k != "newText" {
                    bail!("unexpected key `{k}` in edit_file `edits` item");
                }
            }
            let Some(old_text) = obj.get("oldText").and_then(Value::as_str) else {
                bail!("edit_file edit item requires string `oldText`");
            };
            let Some(new_text) = obj.get("newText").and_then(Value::as_str) else {
                bail!("edit_file edit item requires string `newText`");
            };
            if old_text.is_empty() {
                bail!("edit_file `oldText` must not be empty");
            }
            parsed_edits.push((old_text.to_owned(), new_text.to_owned()));
        }

        let original = self.read_bounded_utf8(target)?;
        let mut updated = original.clone();
        for (old_text, new_text) in &parsed_edits {
            if !updated.contains(old_text.as_str()) {
                bail!("edit_file failed: target `oldText` not found");
            }
            updated = updated.replacen(old_text.as_str(), new_text.as_str(), 1);
        }

        if u64::try_from(updated.len()).unwrap_or(u64::MAX) > self.limits.max_write_bytes {
            bail!(
                "edit_file resulting size exceeds max_write_bytes ({})",
                self.limits.max_write_bytes
            );
        }

        if !dry_run {
            self.run_precondition(spec, req)?;
            target
                .dir
                .write(&target.rel, updated.as_bytes())
                .with_context(|| {
                    format!(
                        "failed to write edited `{}` within capability root",
                        target.rel.display()
                    )
                })?;
        }

        let path_label = target.rel.to_string_lossy();
        let diff = format_unified_diff(&path_label, &original, &updated, MAX_DIFF_BYTES);
        let summary = if dry_run {
            format!("(dryRun)\n{diff}")
        } else {
            diff
        };
        Ok(text_tool_result(summary))
    }

    fn exec_create_directory(
        &self,
        target: &ResolvedTarget,
        spec: &FsToolSpec,
        req: &ToolRequest,
    ) -> anyhow::Result<Value> {
        if target.rel != Path::new(".") {
            if let Ok(meta) = target.dir.symlink_metadata(&target.rel) {
                self.check_cap_metadata(&meta)?;
            }
            self.run_precondition(spec, req)?;
            target.dir.create_dir_all(&target.rel).with_context(|| {
                format!(
                    "failed to create directory `{}` within capability root",
                    target.rel.display()
                )
            })?;
        }
        Ok(text_tool_result("created".to_owned()))
    }

    fn check_dir_has_no_reserved_descendants(
        &self,
        dir: &Dir,
        abs_dir: &Path,
        depth: usize,
    ) -> anyhow::Result<()> {
        if self.reserved.is_empty() || depth >= self.limits.max_depth {
            return Ok(());
        }
        for entry in dir.entries()? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let entry_abs = abs_dir.join(&name);
            if self.reserved.is_reserved_entry(&entry_abs) {
                bail!("operation blocked: directory contains a reserved entry");
            }
            let ft = entry.file_type()?;
            if ft.is_dir() && !ft.is_symlink() {
                let sub = dir.open_dir(&name)?;
                self.check_dir_has_no_reserved_descendants(&sub, &entry_abs, depth + 1)?;
            }
        }
        Ok(())
    }

    fn exec_move_file(
        &self,
        args: &serde_json::Map<String, Value>,
        spec: &FsToolSpec,
        req: &ToolRequest,
    ) -> anyhow::Result<Value> {
        let Some(raw_src) = args.get("source").and_then(Value::as_str) else {
            bail!("move_file requires string `source`");
        };
        let Some(raw_dst) = args.get("destination").and_then(Value::as_str) else {
            bail!("move_file requires string `destination`");
        };
        let overwrite = parse_bool_opt(args.get("overwrite"), "overwrite")?;

        let src = self.resolve_within_root(raw_src)?;
        let dst = self.resolve_within_root(raw_dst)?;

        let src_meta = src.dir.symlink_metadata(&src.rel).with_context(|| {
            format!(
                "source `{}` does not exist within capability root",
                src.rel.display()
            )
        })?;
        self.check_cap_metadata(&src_meta)?;
        if src_meta.is_dir() {
            let sub = self.open_target_dir(&src)?;
            self.check_dir_has_no_reserved_descendants(&sub, &src.canonical_abs, 0)?;
        }

        if let Ok(dst_meta) = dst.dir.symlink_metadata(&dst.rel) {
            self.check_cap_metadata(&dst_meta)?;
            if !overwrite {
                bail!("destination `{raw_dst}` already exists and overwrite is false");
            }
        }

        self.run_precondition(spec, req)?;
        self.ensure_parent_dirs(&dst)?;
        src.dir
            .rename(&src.rel, &dst.dir, &dst.rel)
            .with_context(|| {
                format!(
                    "failed to move `{}` to `{}` within capability root",
                    src.rel.display(),
                    dst.rel.display()
                )
            })?;
        Ok(text_tool_result("moved".to_owned()))
    }

    fn exec_copy_file(
        &self,
        args: &serde_json::Map<String, Value>,
        spec: &FsToolSpec,
        req: &ToolRequest,
    ) -> anyhow::Result<Value> {
        let Some(raw_src) = args.get("source").and_then(Value::as_str) else {
            bail!("copy_file requires string `source`");
        };
        let Some(raw_dst) = args.get("destination").and_then(Value::as_str) else {
            bail!("copy_file requires string `destination`");
        };
        let overwrite = parse_bool_opt(args.get("overwrite"), "overwrite")?;

        let src = self.resolve_within_root(raw_src)?;
        let dst = self.resolve_within_root(raw_dst)?;

        let src_meta = src.dir.symlink_metadata(&src.rel).with_context(|| {
            format!(
                "source `{}` does not exist within capability root",
                src.rel.display()
            )
        })?;
        self.check_cap_metadata(&src_meta)?;
        if !src_meta.is_file() {
            bail!("copy_file source `{raw_src}` must be a regular file");
        }

        if let Ok(dst_meta) = dst.dir.symlink_metadata(&dst.rel) {
            self.check_cap_metadata(&dst_meta)?;
            if !overwrite {
                bail!("destination `{raw_dst}` already exists and overwrite is false");
            }
        }

        let bytes = self.read_bounded_bytes(&src)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > self.limits.max_write_bytes {
            bail!(
                "copy_file content exceeds max_write_bytes ({})",
                self.limits.max_write_bytes
            );
        }

        self.run_precondition(spec, req)?;
        self.ensure_parent_dirs(&dst)?;
        dst.dir.write(&dst.rel, &bytes).with_context(|| {
            format!(
                "failed to copy `{}` to `{}` within capability root",
                src.rel.display(),
                dst.rel.display()
            )
        })?;
        Ok(text_tool_result("copied".to_owned()))
    }

    fn exec_delete_file(
        &self,
        target: &ResolvedTarget,
        spec: &FsToolSpec,
        req: &ToolRequest,
    ) -> anyhow::Result<Value> {
        let meta = target.dir.symlink_metadata(&target.rel).with_context(|| {
            format!(
                "failed to stat `{}` within capability root",
                target.rel.display()
            )
        })?;
        self.check_cap_metadata(&meta)?;
        self.run_precondition(spec, req)?;
        target.dir.remove_file(&target.rel).with_context(|| {
            format!(
                "failed to delete `{}` within capability root",
                target.rel.display()
            )
        })?;
        Ok(text_tool_result("deleted".to_owned()))
    }
}

impl GuardedExecutor for GuardedFsExecutor {
    type Output = Value;
    type Error = anyhow::Error;

    fn execute(
        &self,
        permit: ExecutionPermit,
        req: &ToolRequest,
    ) -> Result<Self::Output, Self::Error> {
        if permit.request_id() != &req.id {
            bail!(
                "ExecutionPermit request_id `{}` does not match ToolRequest `{}`",
                permit.request_id(),
                req.id
            );
        }
        let expected_digest = ExecutionTrace::compute_canonical_digest(req, &self.ctx)?;
        if permit.canonical_digest() != expected_digest {
            bail!("ExecutionPermit canonical_digest mismatch");
        }
        if req.namespace.is_some() {
            bail!("GuardedFsExecutor only supports built-in non-namespaced filesystem tools");
        }
        let Some(args) = req.arguments.as_object() else {
            bail!("filesystem tool arguments must be a JSON object");
        };
        let Some(spec) = lookup_fs_tool(&req.tool_name) else {
            bail!(
                "unsupported filesystem tool `{}` in GuardedFsExecutor",
                req.tool_name
            );
        };

        let single_path_alias = self.validate_args_against_spec(spec, args)?;
        drop(permit);

        match spec.name {
            "read_file" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_read_text(&target, args, true)
            }
            "read_text_file" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_read_text(&target, args, false)
            }
            "read_multiple_files" => self.exec_read_multiple(args),
            "list_dir" | "list_directory" | "list_directory_with_sizes" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_list_dir(&target, spec.name, args)
            }
            "directory_tree" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_directory_tree(&target, args)
            }
            "search_files" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_search_files(&target, args)
            }
            "get_file_info" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_get_file_info(&target)
            }
            "list_allowed_directories" => self.exec_list_allowed_directories(args),
            "read_media_file" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_read_media_file(&target)
            }
            "write_file" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_write_file(&target, args, spec, req)
            }
            "append_file" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_append_file(&target, args, spec, req)
            }
            "edit_file" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_edit_file(&target, args, spec, req)
            }
            "create_directory" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_create_directory(&target, spec, req)
            }
            "move_file" => self.exec_move_file(args, spec, req),
            "copy_file" => self.exec_copy_file(args, spec, req),
            "delete_file" => {
                let raw = extract_single_path(args, single_path_alias.as_deref())?;
                let target = self.resolve_within_root(raw)?;
                self.exec_delete_file(&target, spec, req)
            }
            other => bail!("unsupported filesystem tool `{other}`"),
        }
    }
}

/// Fail-closed executor used when a path-sensitive tool is not supported by `GuardedFsExecutor`
/// and `--external-fs-sandbox` is not enabled.
pub struct FailClosedPathExecutor;

impl GuardedExecutor for FailClosedPathExecutor {
    type Output = Value;
    type Error = anyhow::Error;

    fn execute(
        &self,
        permit: ExecutionPermit,
        req: &ToolRequest,
    ) -> Result<Self::Output, Self::Error> {
        drop(permit);
        bail!(
            "path-sensitive tool `{}` cannot be safely forwarded without GuardedFsExecutor support or --external-fs-sandbox",
            req.tool_name
        )
    }
}

/// Returns `true` when `req` should be routed through the Strict FS pipeline instead of
/// forwarding to an external downstream server.
#[must_use]
pub fn should_handle_strict_fs(
    fs_boundary: FsBoundaryMode,
    verifier: &RuntimePathVerifier,
    req: &ToolRequest,
) -> bool {
    fs_boundary == FsBoundaryMode::Strict
        && verifier.has_configured_roots()
        && (verifier.matches_request(req)
            || (req.namespace.is_none() && GuardedFsExecutor::supports_tool(&req.tool_name)))
}

/// Shared Strict FS pipeline execution helper for both STDIO and HTTP transports.
pub fn execute_strict_fs_pipeline(
    pipeline: &GuardPipeline,
    verifier: &RuntimePathVerifier,
    req: &ToolRequest,
    ctx: &PolicyContext,
    workspace_root: Option<PathBuf>,
    limits: FsLimits,
    precondition_check: Option<PreconditionCheckFn>,
) -> anyhow::Result<PipelineOutcome<Value>> {
    if req.namespace.is_none() && GuardedFsExecutor::supports_tool(&req.tool_name) {
        let mut fs_exec = GuardedFsExecutor::new(
            verifier.allowed_roots(),
            workspace_root,
            ctx.clone(),
            verifier.path_fields().clone(),
            verifier.max_decode_passes(),
        )?
        .with_reserved(verifier.reserved_matcher().clone())
        .with_limits(limits);
        if let Some(check) = precondition_check {
            fs_exec = fs_exec.with_precondition_check(check);
        }
        pipeline.process(req, ctx, &fs_exec)
    } else {
        pipeline.process(req, ctx, &FailClosedPathExecutor)
    }
}

fn text_tool_result(text: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": { "content": text }
    })
}

fn extract_single_path<'a>(
    args: &'a serde_json::Map<String, Value>,
    alias: Option<&str>,
) -> anyhow::Result<&'a str> {
    let key = alias.unwrap_or("path");
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("missing string `{key}` argument"))
}

fn parse_non_negative_usize_opt(val: Option<&Value>, field: &str) -> anyhow::Result<Option<usize>> {
    let Some(v) = val else {
        return Ok(None);
    };
    let Some(n) = v.as_u64() else {
        bail!("`{field}` must be a non-negative integer");
    };
    let converted =
        usize::try_from(n).map_err(|_| anyhow::anyhow!("`{field}` exceeds platform usize"))?;
    Ok(Some(converted))
}

fn parse_positive_usize_opt(val: Option<&Value>, field: &str) -> anyhow::Result<Option<usize>> {
    let Some(v) = val else {
        return Ok(None);
    };
    let Some(n) = v.as_u64() else {
        bail!("`{field}` must be a positive integer");
    };
    if n == 0 {
        bail!("`{field}` must be > 0");
    }
    let converted =
        usize::try_from(n).map_err(|_| anyhow::anyhow!("`{field}` exceeds platform usize"))?;
    Ok(Some(converted))
}

fn parse_bool_opt(val: Option<&Value>, field: &str) -> anyhow::Result<bool> {
    match val {
        None => Ok(false),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| anyhow::anyhow!("`{field}` must be a boolean")),
    }
}

fn parse_string_array_opt(val: Option<&Value>, field: &str) -> anyhow::Result<Vec<String>> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let Some(arr) = v.as_array() else {
        bail!("`{field}` must be an array of strings");
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            bail!("all items in `{field}` must be strings");
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn matches_any_exclude(rel_path: &Path, name: &str, is_dir: bool, excludes: &[String]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let rel_str = rel_path.to_string_lossy();
    excludes.iter().any(|pat| {
        if pat.contains('*') {
            glob_match(pat, &rel_str, true)
                || (is_dir
                    && pat
                        .strip_suffix("/**")
                        .is_some_and(|prefix| glob_match(prefix, &rel_str, true)))
        } else {
            glob_match(pat, name, true)
                || glob_match(&format!("**/{pat}"), &rel_str, true)
                || glob_match(&format!("**/{pat}/**"), &rel_str, true)
        }
    })
}

fn detect_mime_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("bmp") => "image/bmp",
        Some("ico") => "image/x-icon",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("ogg") => "audio/ogg",
        Some("flac") => "audio/flac",
        Some("m4a") => "audio/mp4",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);

        let i0 = usize::from(b0 >> 2);
        let i1 = usize::from(((b0 & 0x03) << 4) | (b1 >> 4));
        let i2 = usize::from(((b1 & 0x0f) << 2) | (b2 >> 6));
        let i3 = usize::from(b2 & 0x3f);

        out.push(char::from(B64_ALPHABET.get(i0).copied().unwrap_or(b'=')));
        out.push(char::from(B64_ALPHABET.get(i1).copied().unwrap_or(b'=')));
        if chunk.len() > 1 {
            out.push(char::from(B64_ALPHABET.get(i2).copied().unwrap_or(b'=')));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(B64_ALPHABET.get(i3).copied().unwrap_or(b'=')));
        } else {
            out.push('=');
        }
    }
    out
}

fn normalize_lexical_abs(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::from("/");
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

const MAX_DIFF_BYTES: usize = 64 * 1024;

fn truncate_utf8(mut s: String, max_bytes: usize, suffix: &str) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let budget = max_bytes.saturating_sub(suffix.len());
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        let next = idx.saturating_add(ch.len_utf8());
        if next > budget {
            break;
        }
        end = next;
    }
    s.truncate(end);
    s.push_str(suffix);
    s
}

fn format_unified_diff(
    path_label: &str,
    original: &str,
    updated: &str,
    max_bytes: usize,
) -> String {
    if original == updated {
        return "(no changes)".to_owned();
    }
    let old_lines: Vec<&str> = original.lines().collect();
    let new_lines: Vec<&str> = updated.lines().collect();
    let min_len = old_lines.len().min(new_lines.len());
    let mut prefix = 0usize;
    while prefix < min_len && old_lines.get(prefix) == new_lines.get(prefix) {
        prefix = prefix.saturating_add(1);
    }
    let max_suffix = min_len.saturating_sub(prefix);
    let mut suffix = 0usize;
    while suffix < max_suffix
        && old_lines.get(old_lines.len().saturating_sub(suffix + 1))
            == new_lines.get(new_lines.len().saturating_sub(suffix + 1))
    {
        suffix = suffix.saturating_add(1);
    }
    let old_mid_end = old_lines.len().saturating_sub(suffix);
    let new_mid_end = new_lines.len().saturating_sub(suffix);
    if prefix == old_mid_end && prefix == new_mid_end {
        return format!("--- a/{path_label}\n+++ b/{path_label}\n(trailing newline changed)");
    }

    let ctx = 3usize;
    let old_start = prefix.saturating_sub(ctx);
    let old_end = old_mid_end.saturating_add(ctx).min(old_lines.len());
    let new_start = prefix.saturating_sub(ctx);
    let new_end = new_mid_end.saturating_add(ctx).min(new_lines.len());
    let old_count = old_end.saturating_sub(old_start);
    let new_count = new_end.saturating_sub(new_start);

    let mut out = format!(
        "--- a/{path_label}\n+++ b/{path_label}\n@@ -{},{} +{},{} @@\n",
        if old_count == 0 {
            old_start
        } else {
            old_start.saturating_add(1)
        },
        old_count,
        if new_count == 0 {
            new_start
        } else {
            new_start.saturating_add(1)
        },
        new_count
    );
    for line in old_lines.get(old_start..prefix).unwrap_or(&[]) {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    for line in old_lines.get(prefix..old_mid_end).unwrap_or(&[]) {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in new_lines.get(prefix..new_mid_end).unwrap_or(&[]) {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    for line in old_lines.get(old_mid_end..old_end).unwrap_or(&[]) {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    truncate_utf8(out, max_bytes, "\n... (diff truncated)")
}

fn format_system_time_utc(res: std::io::Result<cap_std::time::SystemTime>) -> String {
    let Ok(ts) = res else {
        return "unknown".to_owned();
    };
    let Ok(dur) = ts.into_std().duration_since(std::time::UNIX_EPOCH) else {
        return "unknown".to_owned();
    };
    let total_secs = dur.as_secs();
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = z.saturating_sub(era.saturating_mul(146_097)) as u64;
    let yoe = doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096)
        / 365;
    let y = (yoe as i64).saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        365u64
            .saturating_mul(yoe)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = (5u64.saturating_mul(doy).saturating_add(2)) / 153;
    let day = doy
        .saturating_sub((153u64.saturating_mul(mp).saturating_add(2)) / 5)
        .saturating_add(1);
    let month = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if month <= 2 { y.saturating_add(1) } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}
