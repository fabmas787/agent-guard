use agent_guard_policies::fs_registry::{
    FsExecutionMode, FsPathRole, FsToolCapability, all_fs_tools, catalog_tool_looks_path_sensitive,
    is_supported_strict_fs_tool, lookup_fs_tool, suggest_replacement,
};
use serde_json::json;

#[test]
fn fs_registry_contains_all_18_tools_with_expected_specs() -> Result<(), Box<dyn std::error::Error>>
{
    let tools = all_fs_tools();
    assert_eq!(tools.len(), 18);

    // Lookup works case-insensitively and with namespace prefix.
    let read = lookup_fs_tool("read_file").ok_or("missing read_file")?;
    assert_eq!(read.capability, FsToolCapability::Read);
    assert!(!read.is_mutating);
    assert!(!read.default_requires_approval);
    assert_eq!(read.allowed_extra_fields, &["encoding", "head", "tail"]);
    assert_eq!(read.execution_mode, FsExecutionMode::LocalGuarded);

    assert!(lookup_fs_tool("fs::READ_FILE").is_some());
    assert!(lookup_fs_tool("unknown_tool").is_none());
    assert!(is_supported_strict_fs_tool("read_multiple_files"));
    assert!(!is_supported_strict_fs_tool("bash"));

    assert_eq!(suggest_replacement("list_dir"), Some("list_directory"));
    assert_eq!(suggest_replacement("read_file"), None);

    let multi = lookup_fs_tool("read_multiple_files").ok_or("missing read_multiple_files")?;
    let paths_field = multi
        .path_fields
        .first()
        .ok_or("read_multiple_files must have paths field")?;
    assert_eq!(paths_field.field, "paths");
    assert!(paths_field.is_array);
    assert!(paths_field.required);
    assert_eq!(paths_field.role, FsPathRole::Read);

    let allowed_dirs =
        lookup_fs_tool("list_allowed_directories").ok_or("missing list_allowed_directories")?;
    assert!(allowed_dirs.path_fields.is_empty());
    assert!(allowed_dirs.allowed_extra_fields.is_empty());

    let tree = lookup_fs_tool("directory_tree").ok_or("missing directory_tree")?;
    assert_eq!(tree.allowed_extra_fields, &["excludePatterns", "depth"]);

    let move_tool = lookup_fs_tool("move_file").ok_or("missing move_file")?;
    assert!(move_tool.is_mutating);
    assert!(move_tool.default_requires_approval);
    assert_eq!(move_tool.path_fields.len(), 2);
    assert_eq!(move_tool.allowed_extra_fields, &["overwrite"]);

    for phase3 in [
        "delete_file",
        "append_file",
        "edit_file",
        "create_directory",
        "move_file",
        "copy_file",
    ] {
        let spec = lookup_fs_tool(phase3).ok_or("missing mutating tool")?;
        assert!(spec.is_mutating, "{phase3} should be mutating");
        assert!(
            spec.default_requires_approval,
            "{phase3} should require approval by default"
        );
    }

    Ok(())
}

#[test]
fn fs_registry_catalog_path_sensitivity_heuristic() -> Result<(), Box<dyn std::error::Error>> {
    assert!(catalog_tool_looks_path_sensitive("read_text_file", None));
    assert!(catalog_tool_looks_path_sensitive("custom_read_file", None));
    assert!(catalog_tool_looks_path_sensitive(
        "upstream::fetch_blob",
        Some(&json!({
            "type": "object",
            "properties": {
                "target_path": { "type": "string" }
            }
        }))
    ));
    assert!(!catalog_tool_looks_path_sensitive(
        "weather_forecast",
        Some(&json!({
            "type": "object",
            "properties": {
                "city": { "type": "string" }
            }
        }))
    ));
    Ok(())
}
