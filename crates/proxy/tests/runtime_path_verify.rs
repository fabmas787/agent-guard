use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;

use agent_guard_core::{ActorContext, RequestId, ToolRequest};
use agent_guard_proxy::RuntimePathVerifier;
use serde_json::json;
use tempfile::tempdir;

fn make_req(tool: &str, args: serde_json::Value) -> ToolRequest {
    ToolRequest::new(
        RequestId::new("req-rt"),
        tool,
        args,
        ActorContext::new("agent"),
    )
}

#[test]
fn runtime_verifier_handles_new_files_dangling_symlinks_relative_and_scope()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    fs::create_dir_all(&ws)?;
    let canonical_ws = fs::canonicalize(&ws)?;
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside)?;

    let verifier = RuntimePathVerifier::new(std::slice::from_ref(&canonical_ws))?;

    // 1. Non-existent file under an existing allowed directory is allowed.
    let new_file = canonical_ws.join("new_dir").join("created.txt");
    verifier.verify_request_paths(
        &make_req("write_file", json!({"path": new_file.to_string_lossy()})),
        Some(&canonical_ws),
    )?;

    // 2. Dangling symlink pointing outside the jail must be blocked.
    let dangling = canonical_ws.join("dangling_escape");
    symlink(outside.join("nonexistent_target.txt"), &dangling)?;
    assert!(
        verifier
            .verify_request_paths(
                &make_req("write_file", json!({"path": dangling.to_string_lossy()})),
                Some(&canonical_ws),
            )
            .is_err()
    );

    // 3. Relative path without workspace_root must fail closed.
    assert!(
        verifier
            .verify_request_paths(&make_req("read_file", json!({"path": "ok.txt"})), None)
            .is_err()
    );

    // 4. Tilde and URI scheme must fail closed.
    for bad in ["~/.ssh/id_rsa", "file:///etc/passwd"] {
        assert!(
            verifier
                .verify_request_paths(
                    &make_req("read_file", json!({"path": bad})),
                    Some(&canonical_ws)
                )
                .is_err(),
            "expected `{bad}` to be blocked"
        );
    }

    // 5. Scoped verifier skips non-filesystem tools and enforces custom `path_fields`.
    let mut custom_fields = BTreeSet::new();
    custom_fields.insert("uri".to_owned());
    let scoped = verifier
        .with_tool_patterns(&["read_file".to_owned()])?
        .with_path_fields(custom_fields);

    // Non-filesystem tool with `source`/`target` is not blocked.
    scoped.verify_request_paths(
        &make_req("translate", json!({"source": "en", "target": "it"})),
        Some(&canonical_ws),
    )?;

    // Symlink escape via custom `uri` field on `read_file` IS blocked.
    assert!(
        scoped
            .verify_request_paths(
                &make_req("read_file", json!({"uri": dangling.to_string_lossy()})),
                Some(&canonical_ws),
            )
            .is_err()
    );

    Ok(())
}
