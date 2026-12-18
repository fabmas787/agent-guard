use serde_json::Value;

use crate::path_guard::DEFAULT_PATH_FIELDS;

/// Capability category for a built-in filesystem tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FsToolCapability {
    Read,
    List,
    Metadata,
    Write,
    Edit,
    CreateDir,
    Move,
    Copy,
    Delete,
}

/// Semantic role of a path argument field in a filesystem tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FsPathRole {
    Read,
    Write,
    Source,
    Destination,
    Directory,
}

/// Execution mode for a registered filesystem tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FsExecutionMode {
    LocalGuarded,
}

/// Specification of a single path-bearing field on a filesystem tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsPathFieldSpec {
    pub field: &'static str,
    pub is_array: bool,
    pub required: bool,
    pub role: FsPathRole,
}

/// Canonical specification for a built-in or strict-mode filesystem tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsToolSpec {
    pub name: &'static str,
    pub legacy_replacement: Option<&'static str>,
    pub capability: FsToolCapability,
    pub is_mutating: bool,
    pub path_fields: &'static [FsPathFieldSpec],
    pub allowed_extra_fields: &'static [&'static str],
    pub execution_mode: FsExecutionMode,
    pub default_requires_approval: bool,
}

const PATH_READ_REQUIRED: &[FsPathFieldSpec] = &[FsPathFieldSpec {
    field: "path",
    is_array: false,
    required: true,
    role: FsPathRole::Read,
}];

const PATH_WRITE_REQUIRED: &[FsPathFieldSpec] = &[FsPathFieldSpec {
    field: "path",
    is_array: false,
    required: true,
    role: FsPathRole::Write,
}];

const PATH_DIR_REQUIRED: &[FsPathFieldSpec] = &[FsPathFieldSpec {
    field: "path",
    is_array: false,
    required: true,
    role: FsPathRole::Directory,
}];

const PATHS_READ_ARRAY_REQUIRED: &[FsPathFieldSpec] = &[FsPathFieldSpec {
    field: "paths",
    is_array: true,
    required: true,
    role: FsPathRole::Read,
}];

const SOURCE_DEST_REQUIRED: &[FsPathFieldSpec] = &[
    FsPathFieldSpec {
        field: "source",
        is_array: false,
        required: true,
        role: FsPathRole::Source,
    },
    FsPathFieldSpec {
        field: "destination",
        is_array: false,
        required: true,
        role: FsPathRole::Destination,
    },
];

const FS_TOOLS: [FsToolSpec; 18] = [
    // Legacy tools
    FsToolSpec {
        name: "read_file",
        legacy_replacement: None,
        capability: FsToolCapability::Read,
        is_mutating: false,
        path_fields: PATH_READ_REQUIRED,
        allowed_extra_fields: &["encoding", "head", "tail"],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    FsToolSpec {
        name: "write_file",
        legacy_replacement: None,
        capability: FsToolCapability::Write,
        is_mutating: true,
        path_fields: PATH_WRITE_REQUIRED,
        allowed_extra_fields: &["content"],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    FsToolSpec {
        name: "list_dir",
        legacy_replacement: Some("list_directory"),
        capability: FsToolCapability::List,
        is_mutating: false,
        path_fields: PATH_DIR_REQUIRED,
        allowed_extra_fields: &[],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    FsToolSpec {
        name: "delete_file",
        legacy_replacement: None,
        capability: FsToolCapability::Delete,
        is_mutating: true,
        path_fields: PATH_WRITE_REQUIRED,
        allowed_extra_fields: &[],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: true,
    },
    // MCP Phase 1
    FsToolSpec {
        name: "read_text_file",
        legacy_replacement: None,
        capability: FsToolCapability::Read,
        is_mutating: false,
        path_fields: PATH_READ_REQUIRED,
        allowed_extra_fields: &["head", "tail"],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    FsToolSpec {
        name: "read_multiple_files",
        legacy_replacement: None,
        capability: FsToolCapability::Read,
        is_mutating: false,
        path_fields: PATHS_READ_ARRAY_REQUIRED,
        allowed_extra_fields: &[],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    FsToolSpec {
        name: "list_directory",
        legacy_replacement: None,
        capability: FsToolCapability::List,
        is_mutating: false,
        path_fields: PATH_DIR_REQUIRED,
        allowed_extra_fields: &[],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    FsToolSpec {
        name: "search_files",
        legacy_replacement: None,
        capability: FsToolCapability::List,
        is_mutating: false,
        path_fields: PATH_DIR_REQUIRED,
        allowed_extra_fields: &["pattern", "excludePatterns"],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    FsToolSpec {
        name: "get_file_info",
        legacy_replacement: None,
        capability: FsToolCapability::Metadata,
        is_mutating: false,
        path_fields: PATH_READ_REQUIRED,
        allowed_extra_fields: &[],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    FsToolSpec {
        name: "list_allowed_directories",
        legacy_replacement: None,
        capability: FsToolCapability::List,
        is_mutating: false,
        path_fields: &[],
        allowed_extra_fields: &[],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    // MCP Phase 2
    FsToolSpec {
        name: "directory_tree",
        legacy_replacement: None,
        capability: FsToolCapability::List,
        is_mutating: false,
        path_fields: PATH_DIR_REQUIRED,
        allowed_extra_fields: &["excludePatterns", "depth"],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    FsToolSpec {
        name: "list_directory_with_sizes",
        legacy_replacement: None,
        capability: FsToolCapability::List,
        is_mutating: false,
        path_fields: PATH_DIR_REQUIRED,
        allowed_extra_fields: &["sortBy"],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    FsToolSpec {
        name: "read_media_file",
        legacy_replacement: None,
        capability: FsToolCapability::Read,
        is_mutating: false,
        path_fields: PATH_READ_REQUIRED,
        allowed_extra_fields: &[],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: false,
    },
    // MCP Phase 3
    FsToolSpec {
        name: "append_file",
        legacy_replacement: None,
        capability: FsToolCapability::Write,
        is_mutating: true,
        path_fields: PATH_WRITE_REQUIRED,
        allowed_extra_fields: &["content"],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: true,
    },
    FsToolSpec {
        name: "edit_file",
        legacy_replacement: None,
        capability: FsToolCapability::Edit,
        is_mutating: true,
        path_fields: PATH_WRITE_REQUIRED,
        allowed_extra_fields: &["edits", "dryRun"],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: true,
    },
    FsToolSpec {
        name: "create_directory",
        legacy_replacement: None,
        capability: FsToolCapability::CreateDir,
        is_mutating: true,
        path_fields: PATH_DIR_REQUIRED,
        allowed_extra_fields: &[],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: true,
    },
    FsToolSpec {
        name: "move_file",
        legacy_replacement: None,
        capability: FsToolCapability::Move,
        is_mutating: true,
        path_fields: SOURCE_DEST_REQUIRED,
        allowed_extra_fields: &["overwrite"],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: true,
    },
    FsToolSpec {
        name: "copy_file",
        legacy_replacement: None,
        capability: FsToolCapability::Copy,
        is_mutating: true,
        path_fields: SOURCE_DEST_REQUIRED,
        allowed_extra_fields: &["overwrite"],
        execution_mode: FsExecutionMode::LocalGuarded,
        default_requires_approval: true,
    },
];

/// Returns all 18 registered filesystem tool specifications.
#[must_use]
pub const fn all_fs_tools() -> &'static [FsToolSpec] {
    &FS_TOOLS
}

/// Looks up a registered filesystem tool by name (case-insensitive, ignoring any `ns::` prefix).
#[must_use]
pub fn lookup_fs_tool(name: &str) -> Option<&'static FsToolSpec> {
    let bare = name.rsplit_once("::").map_or(name, |(_, suffix)| suffix);
    FS_TOOLS
        .iter()
        .find(|spec| spec.name.eq_ignore_ascii_case(bare))
}

/// Returns `true` if `name` is a supported strict-mode filesystem tool.
#[must_use]
pub fn is_supported_strict_fs_tool(name: &str) -> bool {
    lookup_fs_tool(name).is_some()
}

/// Returns the recommended replacement tool name for legacy tools, if any.
#[must_use]
pub fn suggest_replacement(name: &str) -> Option<&'static str> {
    lookup_fs_tool(name).and_then(|spec| spec.legacy_replacement)
}

/// Heuristic check for whether an upstream catalog tool appears path-sensitive based on its
/// name or JSON Schema `properties`.
#[must_use]
pub fn catalog_tool_looks_path_sensitive(name: &str, input_schema: Option<&Value>) -> bool {
    if lookup_fs_tool(name).is_some() {
        return true;
    }

    let bare = name.rsplit_once("::").map_or(name, |(_, suffix)| suffix);
    let lower_name = bare.to_ascii_lowercase();
    if [
        "file",
        "dir",
        "directory",
        "path",
        "filesystem",
        "fs_",
        "mkdir",
        "rmdir",
        "unlink",
        "symlink",
        "chmod",
        "chown",
    ]
    .iter()
    .any(|kw| lower_name.contains(kw))
    {
        return true;
    }

    let Some(schema) = input_schema else {
        return false;
    };
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return false;
    };

    props.keys().any(|key| {
        let lower_key = key.to_ascii_lowercase();
        DEFAULT_PATH_FIELDS
            .iter()
            .any(|field| field.eq_ignore_ascii_case(&lower_key))
            || lower_key.ends_with("_path")
            || lower_key.ends_with("_paths")
            || lower_key.ends_with("_dir")
            || lower_key.ends_with("_file")
            || lower_key.ends_with("filepath")
            || lower_key.ends_with("directory")
    })
}
