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

#[test]
fn runtime_verifier_blocks_percent_encoded_symlink_and_allows_encoded_spaces()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&ws)?;
    fs::create_dir_all(&outside)?;
    let canonical_ws = fs::canonicalize(&ws)?;

    let secret = outside.join("secret.txt");
    fs::write(&secret, "top-secret")?;
    let escape_link = canonical_ws.join("escape_link");
    symlink(&secret, &escape_link)?;

    let space_file = canonical_ws.join("hello world.txt");
    fs::write(&space_file, "ok-space")?;
    let literal_pct_file = canonical_ws.join("literal%20name.txt");
    fs::write(&literal_pct_file, "ok-literal")?;

    let verifier = RuntimePathVerifier::new(std::slice::from_ref(&canonical_ws))?;

    // Percent-encoded symlink name (`/workspace/%65scape_link`) must be blocked.
    let encoded_escape = format!("{}/%65scape_link", canonical_ws.display());
    assert!(
        verifier
            .verify_request_paths(
                &make_req("read_file", json!({"path": encoded_escape})),
                Some(&canonical_ws),
            )
            .is_err()
    );

    // Double percent-encoded symlink name (`/workspace/%2565scape_link`) must also be blocked.
    let double_encoded_escape = format!("{}/%2565scape_link", canonical_ws.display());
    assert!(
        verifier
            .verify_request_paths(
                &make_req("read_file", json!({"path": double_encoded_escape})),
                Some(&canonical_ws),
            )
            .is_err()
    );

    // Legitimate file accessed via `%20` (decoded `hello world.txt` on disk) is allowed.
    let encoded_space = format!("{}/hello%20world.txt", canonical_ws.display());
    verifier.verify_request_paths(
        &make_req("read_file", json!({"path": encoded_space})),
        Some(&canonical_ws),
    )?;

    // Legitimate file literally containing `%20` on disk is also allowed.
    let encoded_literal = format!("{}/literal%20name.txt", canonical_ws.display());
    verifier.verify_request_paths(
        &make_req("read_file", json!({"path": encoded_literal})),
        Some(&canonical_ws),
    )?;

    // `with_max_decode_passes(1)` rejects double-encoded paths while `2` permits benign `%2520`.
    let double_space = format!("{}/hello%2520world.txt", canonical_ws.display());
    assert!(
        verifier
            .clone()
            .with_max_decode_passes(1)
            .verify_request_paths(
                &make_req("read_file", json!({"path": &double_space})),
                Some(&canonical_ws),
            )
            .is_err()
    );
    verifier.with_max_decode_passes(2).verify_request_paths(
        &make_req("read_file", json!({"path": double_space})),
        Some(&canonical_ws),
    )?;

    Ok(())
}
