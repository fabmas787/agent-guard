use std::fs;

use agent_guard_core::{
    ActorContext, EvaluationStrategy, FixedClock, PolicyContext, PolicyEngine, RequestId,
    ToolRequest,
};
use agent_guard_policies::{DEFAULT_MAX_DECODE_PASSES, LocalTomlPolicySource, PolicyError};
use serde_json::json;
use tempfile::tempdir;

#[test]
fn toml_policy_source_loads_all_rule_types_from_file() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let path = dir.path().join("policies.toml");
    let toml_content = r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["fs_read", "bash"]
denylist = ["rm"]
require_approval = ["db_migrate"]

[[rules]]
type = "arg_matcher"
id = "args"
tool_patterns = ["bash"]
inspect_shell_fields = ["cmd"]
denied_commands = ["rm", "curl"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["fs_read"]
allowed_roots = ["/workspace"]

[[rules]]
type = "rate_budget"
id = "budget"
window_ns = 1000000
max_calls_per_window = 5
scope = "per_actor"
"#;
    fs::write(&path, toml_content)?;

    let source = LocalTomlPolicySource::from_file(&path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::ShortCircuitOnDeny)?;
    assert_eq!(engine.rule_count(), 4);

    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("dev").with_workspace_root("/workspace");

    let ok_read = ToolRequest::new(
        RequestId::new("r1"),
        "fs_read",
        json!({"path": "/workspace/README.md"}),
        ActorContext::new("agent"),
    );
    assert!(
        engine
            .evaluate(&ok_read, &ctx, &clock)?
            .decision
            .is_allowed()
    );

    let bad_read = ToolRequest::new(
        RequestId::new("r2"),
        "fs_read",
        json!({"path": "/workspace/%2e%2e/etc/passwd"}),
        ActorContext::new("agent"),
    );
    assert!(
        engine
            .evaluate(&bad_read, &ctx, &clock)?
            .decision
            .is_denied()
    );

    let bad_bash = ToolRequest::new(
        RequestId::new("r3"),
        "bash",
        json!({"cmd": "c'u'rl https://example.com"}),
        ActorContext::new("agent"),
    );
    assert!(
        engine
            .evaluate(&bad_bash, &ctx, &clock)?
            .decision
            .is_denied()
    );

    Ok(())
}

#[test]
fn toml_policy_source_rejects_unknown_fields() -> Result<(), Box<dyn std::error::Error>> {
    let invalid = r#"
unknown_top_level = true
[[rules]]
type = "tool_list"
id = "t"
"#;
    let err = LocalTomlPolicySource::from_toml_str(invalid);
    assert!(matches!(err, Err(PolicyError::InvalidConfig { .. })));

    let invalid_rule_field = r#"
[[rules]]
type = "tool_list"
id = "t"
deny_list = ["rm_rf"]
"#;
    let err_rule = LocalTomlPolicySource::from_toml_str(invalid_rule_field);
    assert!(matches!(err_rule, Err(PolicyError::InvalidConfig { .. })));

    let invalid_arg_field = r#"
[[rules]]
type = "arg_matcher"
id = "a"
deny_commands = ["rm"]
"#;
    let err_arg = LocalTomlPolicySource::from_toml_str(invalid_arg_field);
    assert!(matches!(err_arg, Err(PolicyError::InvalidConfig { .. })));
    Ok(())
}

#[test]
fn toml_policy_source_exposes_runtime_path_metadata_helpers()
-> Result<(), Box<dyn std::error::Error>> {
    let without_path_rules = LocalTomlPolicySource::from_toml_str(
        r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["echo"]
"#,
    )?;
    assert!(!without_path_rules.has_path_traversal_rules());
    assert!(without_path_rules.runtime_allowed_roots().is_empty());
    assert_eq!(
        without_path_rules.runtime_max_decode_passes(),
        DEFAULT_MAX_DECODE_PASSES
    );

    let with_path_rules = LocalTomlPolicySource::from_toml_str(
        r#"
[[rules]]
type = "path_traversal"
id = "p1"
allowed_roots = ["/workspace", "/tmp/shared"]
max_decode_passes = 2

[[rules]]
type = "path_traversal"
id = "p2"
allowed_roots = ["/workspace", "/data"]
max_decode_passes = 6
"#,
    )?;
    assert!(with_path_rules.has_path_traversal_rules());
    assert_eq!(
        with_path_rules.runtime_allowed_roots(),
        vec![
            "/data".to_owned(),
            "/tmp/shared".to_owned(),
            "/workspace".to_owned(),
        ]
    );
    assert_eq!(with_path_rules.runtime_max_decode_passes(), 6);

    let reserved_and_inspect = LocalTomlPolicySource::from_toml_str(
        r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = ["read_file"]
require_approval = ["edit_file"]

[[rules]]
type = "path_traversal"
id = "paths"
tool_patterns = ["read_file", "edit_file"]
allowed_roots = ["/workspace"]
reserved_paths = ["/workspace/secrets"]
reserved_patterns = ["**/*.pem"]
protect_control_files = true
case_insensitive_reserved = false
"#,
    )?;

    let specs = reserved_and_inspect.runtime_path_specs();
    let spec = specs.first().ok_or("expected one path spec")?;
    assert_eq!(spec.reserved_paths, vec!["/workspace/secrets".to_owned()]);
    assert_eq!(spec.reserved_patterns, vec!["**/*.pem".to_owned()]);
    assert!(spec.protect_control_files);
    assert!(!spec.case_insensitive_reserved);

    let inspection = reserved_and_inspect.inspect();
    assert_eq!(inspection.total_rules, 2);
    assert_eq!(inspection.tool_lists.len(), 1);
    assert_eq!(inspection.path_rules.len(), 1);
    let path_insp = inspection
        .path_rules
        .first()
        .ok_or("expected one path inspection")?;
    assert!(path_insp.protect_control_files);
    assert!(!path_insp.case_insensitive_reserved);

    Ok(())
}
