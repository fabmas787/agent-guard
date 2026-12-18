use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;

use agent_guard_core::{
    ActorContext, EvaluationStrategy, FixedClock, GuardedExecutor, PolicyContext, PolicyEngine,
    RequestId, ToolRequest,
};
use agent_guard_policies::{RuntimePathRuleSpec, ToolListRule};
use agent_guard_proxy::path_verify::ReservedPathMatcher;
use agent_guard_proxy::{GuardedFsExecutor, RuntimePathVerifier};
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
    let root = fs::canonicalize(dir.path())?;
    let ws = root.join("workspace");
    let outside = root.join("outside");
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

#[test]
fn guarded_fs_executor_blocks_toctou_symlink_swap_and_strict_schema()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let root = fs::canonicalize(dir.path())?;
    let ws = root.join("workspace");
    let outside = root.join("outside");
    fs::create_dir_all(ws.join("sub"))?;
    fs::create_dir_all(&outside)?;
    let canonical_ws = fs::canonicalize(&ws)?;
    let target_in_ws = canonical_ws.join("sub").join("note.txt");
    fs::write(&target_in_ws, "safe")?;
    let secret_outside = outside.join("secret.txt");
    fs::write(&secret_outside, "top-secret")?;

    let engine = PolicyEngine::new(
        vec![Box::new(ToolListRule::new(
            "tools",
            &["read_file".to_owned(), "write_file".to_owned()],
            &[],
            &[],
            true,
        )?)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("local")
        .with_workspace_root(canonical_ws.to_string_lossy().into_owned());

    let req = ToolRequest::new(
        RequestId::new("req-toctou"),
        "read_file",
        json!({"filePath": target_in_ws.to_string_lossy()}),
        ActorContext::new("agent"),
    );
    let permit = engine
        .evaluate(&req, &ctx, &clock)?
        .permit
        .ok_or("expected permit")?;

    // Pre-forward check passes while `sub` is a real directory.
    let verifier = RuntimePathVerifier::new(std::slice::from_ref(&canonical_ws))?;
    verifier.verify_request_paths(&req, Some(&canonical_ws))?;

    // Simulate TOCTOU swap between validation and execution: replace `sub` with symlink to `outside`.
    fs::remove_dir_all(canonical_ws.join("sub"))?;
    symlink(&outside, canonical_ws.join("sub"))?;

    let fs_exec = GuardedFsExecutor::new(
        std::slice::from_ref(&canonical_ws),
        Some(canonical_ws.clone()),
        ctx.clone(),
        BTreeSet::new(),
        4,
    )?;
    assert!(
        fs_exec.execute(permit, &req).is_err(),
        "GuardedFsExecutor must reject symlink escape swapped after pre-forward check"
    );

    // Unknown argument key is rejected by GuardedFsExecutor strict per-tool schema.
    let bad_schema_req = ToolRequest::new(
        RequestId::new("req-bad-schema"),
        "read_file",
        json!({"filePath": canonical_ws.join("a.txt").to_string_lossy(), "unexpected": "x"}),
        ActorContext::new("agent"),
    );
    let bad_permit = engine
        .evaluate(&bad_schema_req, &ctx, &clock)?
        .permit
        .ok_or("expected permit")?;
    assert!(fs_exec.execute(bad_permit, &bad_schema_req).is_err());

    // Strict RuntimePathVerifier rejects unconfigured key.
    let strict_verifier = Arc::new(
        RuntimePathVerifier::new(std::slice::from_ref(&canonical_ws))?
            .with_strict_unknown_fields(true, BTreeSet::new()),
    );
    assert!(
        strict_verifier
            .verify_request_paths(&bad_schema_req, Some(&canonical_ws))
            .is_err()
    );

    // Symlinked allowed_root (`link_ws -> real_ws`) resolves cleanly via lexical + canonical root.
    let link_ws = root.join("link_ws");
    symlink(&canonical_ws, &link_ws)?;
    let hello_real = canonical_ws.join("hello.txt");
    fs::write(&hello_real, "ok-via-link")?;
    let link_exec = GuardedFsExecutor::new(
        std::slice::from_ref(&link_ws),
        Some(link_ws.clone()),
        ctx.clone(),
        BTreeSet::new(),
        4,
    )?;
    let link_req = ToolRequest::new(
        RequestId::new("req-link-root"),
        "read_file",
        json!({"path": link_ws.join("hello.txt").to_string_lossy()}),
        ActorContext::new("agent"),
    );
    let link_permit = engine
        .evaluate(&link_req, &ctx, &clock)?
        .permit
        .ok_or("expected permit")?;
    let link_out = link_exec.execute(link_permit, &link_req)?;
    assert_eq!(
        link_out
            .get("content")
            .and_then(|c| c.get(0))
            .and_then(|v| v.get("text"))
            .and_then(|v| v.as_str()),
        Some("ok-via-link")
    );

    // Concurrent TOCTOU race: one thread swaps `race_dir` between real dir and outside symlink
    // while another executes `read_file` via `GuardedFsExecutor`; outside secret is never returned.
    let race_dir = canonical_ws.join("race_dir");
    let race_file = race_dir.join("target.txt");
    fs::create_dir_all(&race_dir)?;
    fs::write(&race_file, "safe-race")?;
    let outside_race_file = outside.join("target.txt");
    fs::write(&outside_race_file, "top-secret")?;

    let stop = std::sync::atomic::AtomicBool::new(false);
    let race_req = ToolRequest::new(
        RequestId::new("req-race"),
        "read_file",
        json!({"path": race_file.to_string_lossy()}),
        ActorContext::new("agent"),
    );
    std::thread::scope(|scope| -> Result<(), Box<dyn std::error::Error>> {
        let stop_ref = &stop;
        let race_dir_ref = &race_dir;
        let outside_ref = &outside;
        let swapper = scope.spawn(move || {
            for idx in 0..40u32 {
                if stop_ref.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                let _ = fs::remove_dir_all(race_dir_ref);
                let _ = fs::remove_file(race_dir_ref);
                if idx % 2 == 0 {
                    let _ = symlink(outside_ref, race_dir_ref);
                } else {
                    let _ = fs::create_dir_all(race_dir_ref);
                    let _ = fs::write(race_dir_ref.join("target.txt"), "safe-race");
                }
            }
        });

        for _ in 0..40 {
            let permit = engine
                .evaluate(&race_req, &ctx, &clock)?
                .permit
                .ok_or("expected permit")?;
            if let Ok(val) = fs_exec.execute(permit, &race_req) {
                let txt = val
                    .get("content")
                    .and_then(|c| c.get(0))
                    .and_then(|v| v.get("text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                assert_ne!(txt, "top-secret");
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = swapper.join();
        Ok(())
    })?;

    Ok(())
}

#[test]
fn reserved_path_matcher_blocks_siblings_hardlinks_symlinks_case_and_control_files()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    fs::create_dir_all(ws.join(".agent-guard"))?;
    let canonical_ws = fs::canonicalize(&ws)?;

    let policies_file = canonical_ws.join(".agent-guard").join("policies.toml");
    fs::write(&policies_file, "secret-policy-content")?;
    let audit_db = canonical_ws.join("audit.db");
    fs::write(&audit_db, "sqlite-data")?;
    let explicit_secret = canonical_ws.join("secret.txt");
    fs::write(&explicit_secret, "TOP_SECRET_VALUE_DO_NOT_ECHO")?;
    let normal_file = canonical_ws.join("readme.txt");
    fs::write(&normal_file, "hello")?;

    // Hardlink to explicit_secret inside workspace.
    let hardlink_path = canonical_ws.join("innocent_hardlink.txt");
    fs::hard_link(&explicit_secret, &hardlink_path)?;

    // Symlink to .agent-guard directory.
    let sym_dir = canonical_ws.join("ag_link");
    symlink(canonical_ws.join(".agent-guard"), &sym_dir)?;

    let matcher = ReservedPathMatcher::new(
        &[audit_db.clone(), explicit_secret.clone()],
        &[],
        true,
        true,
    )?;

    // Normal file is allowed.
    matcher.check_path(&normal_file)?;
    assert!(!matcher.is_reserved_entry(&normal_file));

    // Explicit reserved path + automatic SQLite/checkpoint/approval siblings are blocked.
    assert!(matcher.check_path(&audit_db).is_err());
    for suffix in ["-wal", "-shm", "-journal", ".checkpoint.tmp", ".token"] {
        let sibling = std::path::PathBuf::from(format!("{}{}", audit_db.display(), suffix));
        assert!(
            matcher.check_path(&sibling).is_err(),
            "expected sibling `{}` to be blocked",
            sibling.display()
        );
    }

    // Control files under .agent-guard are blocked.
    assert!(matcher.check_path(&policies_file).is_err());
    assert!(matcher.is_reserved_entry(&canonical_ws.join(".agent-guard")));

    // Hardlink is blocked via (dev, ino) and error never echoes secret content.
    let hardlink_err = matcher
        .check_path(&hardlink_path)
        .err()
        .ok_or("expected hardlink to be blocked")?;
    assert!(
        !hardlink_err
            .to_string()
            .contains("TOP_SECRET_VALUE_DO_NOT_ECHO")
    );

    // Symlink to reserved dir and file inside it are blocked.
    assert!(matcher.check_path(&sym_dir).is_err());
    assert!(matcher.check_path(&sym_dir.join("policies.toml")).is_err());

    // Case-variant paths are blocked when case_insensitive = true.
    assert!(
        matcher
            .check_path(&canonical_ws.join("SECRET.TXT"))
            .is_err()
    );
    assert!(
        matcher
            .check_path(&canonical_ws.join(".AGENT-GUARD").join("POLICIES.TOML"))
            .is_err()
    );

    // Non-canonical `/tmp` vs `/private/tmp` (or symlinked root) equivalence.
    let link_ws = dir.path().join("link_ws");
    symlink(&canonical_ws, &link_ws)?;
    let via_link_secret = link_ws.join("secret.txt");
    assert!(matcher.check_path(&via_link_secret).is_err());

    Ok(())
}

#[test]
fn runtime_verifier_enforces_reserved_paths_from_builder_and_rule_specs()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    fs::create_dir_all(ws.join(".agent-guard"))?;
    let canonical_ws = fs::canonicalize(&ws)?;
    let key_file = canonical_ws.join(".agent-guard").join("hmac.key");
    fs::write(&key_file, "key-material")?;
    let ok_file = canonical_ws.join("ok.txt");
    fs::write(&ok_file, "ok")?;

    // 1. Builder `with_reserved_paths`.
    let verifier = RuntimePathVerifier::new(std::slice::from_ref(&canonical_ws))?
        .with_reserved_paths(&[canonical_ws.join("private.db")], true)?;
    verifier.verify_request_paths(
        &make_req("read_file", json!({"path": ok_file.to_string_lossy()})),
        Some(&canonical_ws),
    )?;
    assert!(
        verifier
            .verify_request_paths(
                &make_req("read_file", json!({"path": key_file.to_string_lossy()})),
                Some(&canonical_ws),
            )
            .is_err()
    );
    assert!(
        verifier
            .verify_request_paths(
                &make_req(
                    "write_file",
                    json!({"path": canonical_ws.join("private.db-wal").to_string_lossy(), "content": "x"})
                ),
                Some(&canonical_ws),
            )
            .is_err()
    );

    // 2. `with_rule_specs` populates `reserved_matcher()`.
    let spec = RuntimePathRuleSpec {
        tool_patterns: vec!["read_file".to_owned()],
        allowed_roots: vec![canonical_ws.to_string_lossy().into_owned()],
        path_fields: BTreeSet::from(["path".to_owned()]),
        allowed_non_path_fields: BTreeSet::new(),
        deny_unknown_fields: true,
        max_decode_passes: 4,
        reserved_paths: vec![
            canonical_ws
                .join("vault.txt")
                .to_string_lossy()
                .into_owned(),
        ],
        reserved_patterns: vec!["**/*.secret".to_owned()],
        protect_control_files: true,
        case_insensitive_reserved: true,
    };
    let spec_verifier =
        RuntimePathVerifier::new(std::slice::from_ref(&canonical_ws))?.with_rule_specs(&[spec])?;
    assert!(
        spec_verifier
            .reserved_matcher()
            .is_reserved_entry(&canonical_ws.join("vault.txt"))
    );
    assert!(
        spec_verifier
            .verify_request_paths(
                &make_req(
                    "read_file",
                    json!({"path": canonical_ws.join("api.secret").to_string_lossy()})
                ),
                Some(&canonical_ws),
            )
            .is_err()
    );

    Ok(())
}
