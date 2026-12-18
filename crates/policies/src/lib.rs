pub mod arg_matcher;
pub mod budget;
pub mod error;
pub mod fs_registry;
pub mod path_guard;
pub mod toml_source;
pub mod tool_list;

pub use arg_matcher::{ArgMatcherConfig, ArgMatcherRule};
pub use budget::{BudgetScope, RateBudgetConfig, RateBudgetRule};
pub use error::PolicyError;
pub use fs_registry::{
    FsExecutionMode, FsPathFieldSpec, FsPathRole, FsToolCapability, FsToolSpec, all_fs_tools,
    catalog_tool_looks_path_sensitive, is_supported_strict_fs_tool, lookup_fs_tool,
    suggest_replacement,
};
pub use path_guard::{
    DEFAULT_CONTROL_FILE_PATTERNS, DEFAULT_MAX_DECODE_PASSES, DEFAULT_PATH_FIELDS,
    PathTraversalConfig, PathTraversalGuardRule, decode_path_percent_layers,
};
pub use toml_source::{
    ArgMatcherInspection, LocalTomlPolicySource, PathRuleInspection, PolicyInspection,
    RateBudgetInspection, RuntimePathRuleSpec, ToolListInspection,
};
pub use tool_list::{ToolListRule, ToolPatternMatcher};
