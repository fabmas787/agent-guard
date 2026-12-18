use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use agent_guard_audit::JsonlAuditSink;
use agent_guard_core::{
    ActorContext, EvaluationStrategy, FixedClock, GuardedExecutor, PolicyContext, PolicyEngine,
    RequestId, ToolRequest,
};
use agent_guard_policies::ToolListRule;
use agent_guard_policies::fs_registry::all_fs_tools;
use agent_guard_proxy::fs_executor::{
    FsBoundaryMode, FsLimits, GuardedFsExecutor, execute_strict_fs_pipeline,
    should_handle_strict_fs,
};
use agent_guard_proxy::path_verify::{ReservedPathMatcher, RuntimePathVerifier};
use agent_guard_proxy::pipeline::{GuardPipeline, PipelineOutcome};
use serde_json::{Value, json};
use tempfile::tempdir;

fn make_engine() -> Result<PolicyEngine, Box<dyn std::error::Error>> {
    let mut allowed: Vec<String> = all_fs_tools()
        .iter()
        .map(|spec| spec.name.to_owned())
        .collect();
    allowed.push("custom_fs_tool".to_owned());
    let rule = ToolListRule::new("allow-fs", &allowed, &[], &[], true)?;
    Ok(PolicyEngine::new(
        vec![Box::new(rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    ))
}

fn eval_and_exec(
    engine: &PolicyEngine,
    exec: &GuardedFsExecutor,
    ctx: &PolicyContext,
    tool: &str,
    args: Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let clock = FixedClock::new(10_000);
    let req = ToolRequest::new(
        RequestId::new(format!("req-{tool}")),
        tool,
        args,
        ActorContext::new("agent"),
    );
    let permit = engine
        .evaluate(&req, ctx, &clock)?
        .permit
        .ok_or("expected permit")?;
    Ok(exec.execute(permit, &req)?)
}

fn extract_text(val: &Value) -> Option<&str> {
    val.get("content")
        .and_then(|c| c.get(0))
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
}

#[test]
fn all_18_tools_are_supported_and_happy_paths_work() -> Result<(), Box<dyn std::error::Error>> {
    for spec in all_fs_tools() {
        assert!(
            GuardedFsExecutor::supports_tool(spec.name),
            "expected `{}` to be supported",
            spec.name
        );
    }

    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    fs::create_dir_all(ws.join(".agent-guard"))?;
    let canonical_ws = fs::canonicalize(&ws)?;

    // Seed reserved control file and regular files.
    fs::write(
        canonical_ws.join(".agent-guard").join("policies.toml"),
        "secret-policy",
    )?;
    fs::write(
        canonical_ws.join("lines.txt"),
        "line1\nline2\nline3\nline4\nline5",
    )?;
    fs::write(canonical_ws.join("alpha.txt"), "alpha")?;
    fs::write(canonical_ws.join("beta.txt"), "beta-longer")?;
    fs::write(canonical_ws.join("image.png"), [0x89, b'P', b'N', b'G'])?;
    fs::write(canonical_ws.join("clip.mp3"), [0x49, 0x44, 0x33])?;
    fs::write(canonical_ws.join("doc.pdf"), b"%PDF-1.4")?;

    let reserved = ReservedPathMatcher::new(&[], &[], true, true)?;
    let ctx = PolicyContext::new("local")
        .with_workspace_root(canonical_ws.to_string_lossy().into_owned());
    let engine = make_engine()?;
    let exec = GuardedFsExecutor::new(
        std::slice::from_ref(&canonical_ws),
        Some(canonical_ws.clone()),
        ctx.clone(),
        BTreeSet::new(),
        4,
    )?
    .with_reserved(reserved);

    // 1. read_file (full, head, tail, encoding, structuredContent)
    let out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "read_file",
        json!({"path": "lines.txt", "encoding": "utf-8", "head": 2}),
    )?;
    assert_eq!(extract_text(&out), Some("line1\nline2"));
    assert_eq!(
        out.get("structuredContent")
            .and_then(|s| s.get("content"))
            .and_then(Value::as_str),
        Some("line1\nline2")
    );

    let head_zero = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "read_file",
        json!({"path": "lines.txt", "head": 0}),
    )?;
    assert_eq!(extract_text(&head_zero), Some(""));
    let tail_zero = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "read_text_file",
        json!({"path": "lines.txt", "tail": 0}),
    )?;
    assert_eq!(extract_text(&tail_zero), Some(""));

    // 2. read_text_file (tail)
    let out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "read_text_file",
        json!({"path": "lines.txt", "tail": 2}),
    )?;
    assert_eq!(extract_text(&out), Some("line4\nline5"));

    // 3. read_multiple_files
    let out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "read_multiple_files",
        json!({"paths": ["alpha.txt", "beta.txt"]}),
    )?;
    let multi_text = extract_text(&out).ok_or("missing text")?;
    assert!(multi_text.contains("alpha"));
    assert!(multi_text.contains("beta-longer"));

    // 4. list_dir (omits .agent-guard)
    let out = eval_and_exec(&engine, &exec, &ctx, "list_dir", json!({"path": "."}))?;
    let list_text = extract_text(&out).ok_or("missing text")?;
    assert!(!list_text.contains(".agent-guard"));
    assert!(list_text.contains("alpha.txt"));

    // 5. list_directory
    let out = eval_and_exec(&engine, &exec, &ctx, "list_directory", json!({"path": "."}))?;
    let list_dir_text = extract_text(&out).ok_or("missing text")?;
    assert!(!list_dir_text.contains(".agent-guard"));
    assert!(list_dir_text.contains("[FILE] alpha.txt"));

    // 6. list_directory_with_sizes (sortBy: size)
    let out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "list_directory_with_sizes",
        json!({"path": ".", "sortBy": "size"}),
    )?;
    let sized_text = extract_text(&out).ok_or("missing text")?;
    assert!(!sized_text.contains(".agent-guard"));
    assert!(sized_text.contains("bytes)"));

    // 7. create_directory & write_file & append_file
    eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "create_directory",
        json!({"path": "sub/nested"}),
    )?;
    eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "write_file",
        json!({"path": "sub/nested/note.txt", "content": "hello"}),
    )?;
    eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "append_file",
        json!({"path": "sub/nested/note.txt", "content": " world"}),
    )?;
    let out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "read_file",
        json!({"path": "sub/nested/note.txt"}),
    )?;
    assert_eq!(extract_text(&out), Some("hello world"));

    // 8. directory_tree (array output, omits .agent-guard, respects excludePatterns and depth)
    let out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "directory_tree",
        json!({"path": ".", "excludePatterns": ["*.png", "*.mp3", "*.pdf"]}),
    )?;
    let tree_text = extract_text(&out).ok_or("missing text")?;
    let tree_json: Value = serde_json::from_str(tree_text)?;
    assert!(tree_json.is_array());
    assert!(!tree_text.contains(".agent-guard"));
    assert!(!tree_text.contains("image.png"));
    assert!(tree_text.contains("note.txt"));

    let depth1 = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "directory_tree",
        json!({"path": ".", "depth": 1, "excludePatterns": ["*.png", "*.mp3", "*.pdf"]}),
    )?;
    let depth1_text = extract_text(&depth1).ok_or("missing text")?;
    let depth1_arr: Vec<Value> = serde_json::from_str(depth1_text)?;
    let sub_entry = depth1_arr
        .iter()
        .find(|e| e.get("name").and_then(Value::as_str) == Some("sub"))
        .ok_or("missing sub dir in depth 1 tree")?;
    assert_eq!(
        sub_entry.get("type").and_then(Value::as_str),
        Some("directory")
    );
    assert!(sub_entry.get("children").is_none());
    assert!(!depth1_text.contains("note.txt"));
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "directory_tree",
            json!({"path": ".", "depth": 0}),
        )
        .is_err()
    );

    // 9. search_files (*.txt matches root only; **/*.txt matches recursively)
    let out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "search_files",
        json!({"path": ".", "pattern": "*.txt", "excludePatterns": ["lines.txt"]}),
    )?;
    let search_text = extract_text(&out).ok_or("missing text")?;
    assert!(search_text.contains("alpha.txt"));
    assert!(!search_text.contains("note.txt"));
    assert!(!search_text.contains("lines.txt"));
    assert!(!search_text.contains(".agent-guard"));

    let rec_out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "search_files",
        json!({"path": ".", "pattern": "**/*.txt", "excludePatterns": ["lines.txt"]}),
    )?;
    let rec_text = extract_text(&rec_out).ok_or("missing text")?;
    assert!(rec_text.contains("alpha.txt"));
    assert!(rec_text.contains("note.txt"));
    assert!(!rec_text.contains("lines.txt"));

    // Case-sensitive exact glob parity with server 2.4.3:
    // `*.TXT` and bare `note` return 0 matches; `alpha.txt` matches exact relative path.
    let upper_out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "search_files",
        json!({"path": ".", "pattern": "*.TXT"}),
    )?;
    assert_eq!(extract_text(&upper_out), Some(""));
    let bare_out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "search_files",
        json!({"path": ".", "pattern": "note"}),
    )?;
    assert_eq!(extract_text(&bare_out), Some(""));
    let exact_out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "search_files",
        json!({"path": ".", "pattern": "alpha.txt"}),
    )?;
    assert!(
        extract_text(&exact_out)
            .ok_or("missing exact search text")?
            .contains("alpha.txt")
    );

    // 10. get_file_info
    let out = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "get_file_info",
        json!({"path": "alpha.txt"}),
    )?;
    let info_text = extract_text(&out).ok_or("missing text")?;
    assert!(info_text.contains("size:"));
    assert!(info_text.contains("modified:"));
    assert!(info_text.contains("permissions:"));
    assert!(info_text.contains("isFile: true"));
    assert!(info_text.contains("isDirectory: false"));
    assert!(info_text.contains("isSymlink: false"));
    assert!(info_text.contains("readonly:"));

    // 11. list_allowed_directories
    let out = eval_and_exec(&engine, &exec, &ctx, "list_allowed_directories", json!({}))?;
    assert_eq!(
        extract_text(&out),
        Some(canonical_ws.to_string_lossy().as_ref())
    );

    // 12. read_media_file (image, audio, resource)
    let img = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "read_media_file",
        json!({"path": "image.png"}),
    )?;
    assert_eq!(
        img.get("content")
            .and_then(|c| c.get(0))
            .and_then(|i| i.get("type"))
            .and_then(Value::as_str),
        Some("image")
    );
    assert_eq!(
        img.get("content")
            .and_then(|c| c.get(0))
            .and_then(|i| i.get("data"))
            .and_then(Value::as_str),
        Some("iVBORw==")
    );
    assert_eq!(
        img.get("structuredContent")
            .and_then(|s| s.get("content"))
            .and_then(|c| c.get(0))
            .and_then(|i| i.get("type"))
            .and_then(Value::as_str),
        Some("image")
    );

    let aud = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "read_media_file",
        json!({"path": "clip.mp3"}),
    )?;
    assert_eq!(
        aud.get("content")
            .and_then(|c| c.get(0))
            .and_then(|i| i.get("type"))
            .and_then(Value::as_str),
        Some("audio")
    );

    let doc = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "read_media_file",
        json!({"path": "doc.pdf"}),
    )?;
    assert_eq!(
        doc.get("content")
            .and_then(|c| c.get(0))
            .and_then(|i| i.get("type"))
            .and_then(Value::as_str),
        Some("resource")
    );

    // 13. edit_file (dryRun then apply)
    let dry = eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "edit_file",
        json!({
            "path": "sub/nested/note.txt",
            "edits": [{"oldText": "world", "newText": "rust"}],
            "dryRun": true
        }),
    )?;
    let dry_text = extract_text(&dry).ok_or("missing text")?;
    assert!(dry_text.contains("dryRun"));
    assert!(dry_text.contains("--- a/"));
    assert!(dry_text.contains("+++ b/"));
    assert!(dry_text.contains("@@ "));
    assert!(dry_text.contains("-"));
    assert!(dry_text.contains("+"));
    assert_eq!(
        fs::read_to_string(canonical_ws.join("sub/nested/note.txt"))?,
        "hello world"
    );

    eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "edit_file",
        json!({
            "path": "sub/nested/note.txt",
            "edits": [{"oldText": "world", "newText": "rust"}]
        }),
    )?;
    assert_eq!(
        fs::read_to_string(canonical_ws.join("sub/nested/note.txt"))?,
        "hello rust"
    );

    // 14. copy_file & move_file (conflict and overwrite)
    eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "copy_file",
        json!({"source": "alpha.txt", "destination": "alpha_copy.txt"}),
    )?;
    assert_eq!(
        fs::read_to_string(canonical_ws.join("alpha_copy.txt"))?,
        "alpha"
    );
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "copy_file",
            json!({"source": "beta.txt", "destination": "alpha_copy.txt"}),
        )
        .is_err()
    );
    eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "copy_file",
        json!({"source": "beta.txt", "destination": "alpha_copy.txt", "overwrite": true}),
    )?;
    assert_eq!(
        fs::read_to_string(canonical_ws.join("alpha_copy.txt"))?,
        "beta-longer"
    );

    eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "move_file",
        json!({"source": "alpha_copy.txt", "destination": "moved.txt"}),
    )?;
    assert!(!canonical_ws.join("alpha_copy.txt").exists());
    assert_eq!(
        fs::read_to_string(canonical_ws.join("moved.txt"))?,
        "beta-longer"
    );

    // 15. delete_file
    eval_and_exec(
        &engine,
        &exec,
        &ctx,
        "delete_file",
        json!({"path": "moved.txt"}),
    )?;
    assert!(!canonical_ws.join("moved.txt").exists());

    Ok(())
}

#[test]
fn reserved_paths_hardlinks_symlinks_case_and_limits_are_enforced()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    fs::create_dir_all(ws.join(".agent-guard"))?;
    fs::create_dir_all(&outside)?;
    let canonical_ws = fs::canonicalize(&ws)?;

    let secret = canonical_ws.join("secret.key");
    fs::write(&secret, "TOP_SECRET")?;
    let hardlink = canonical_ws.join("hardlink.txt");
    fs::hard_link(&secret, &hardlink)?;
    let outside_file = outside.join("outside.txt");
    fs::write(&outside_file, "outside")?;
    let escaping_link = canonical_ws.join("escape");
    symlink(&outside_file, &escaping_link)?;
    fs::write(canonical_ws.join("ok.txt"), "ok")?;
    fs::write(canonical_ws.join("big.txt"), "12345678901234567890")?;

    let reserved = ReservedPathMatcher::new(&[secret], &[], true, true)?;
    let ctx = PolicyContext::new("local")
        .with_workspace_root(canonical_ws.to_string_lossy().into_owned());
    let engine = make_engine()?;
    let exec = GuardedFsExecutor::new(
        std::slice::from_ref(&canonical_ws),
        Some(canonical_ws.clone()),
        ctx.clone(),
        BTreeSet::new(),
        4,
    )?
    .with_reserved(reserved)
    .with_limits(FsLimits {
        max_read_bytes: 10,
        max_write_bytes: 10,
        max_depth: 2,
        max_multi_files: 2,
        max_entries: 10,
        max_results: 10,
    });

    // Hardlink & case-variant & control file blocked on read/write/delete/get_file_info.
    for blocked in [
        "hardlink.txt",
        "SECRET.KEY",
        ".agent-guard/policies.toml",
        "escape",
    ] {
        assert!(
            eval_and_exec(&engine, &exec, &ctx, "read_file", json!({"path": blocked})).is_err(),
            "expected read_file on `{blocked}` to fail"
        );
        assert!(
            eval_and_exec(
                &engine,
                &exec,
                &ctx,
                "get_file_info",
                json!({"path": blocked})
            )
            .is_err()
        );
    }

    // read_multiple_files is atomic: if one file fails, zero partial data is returned.
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "read_multiple_files",
            json!({"paths": ["ok.txt", "hardlink.txt"]}),
        )
        .is_err()
    );

    // Limits: max_read_bytes, max_write_bytes, max_multi_files.
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "read_file",
            json!({"path": "big.txt"})
        )
        .is_err()
    );
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "write_file",
            json!({"path": "new.txt", "content": "012345678901"}),
        )
        .is_err()
    );
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "read_multiple_files",
            json!({"paths": ["ok.txt", "ok.txt", "ok.txt"]}),
        )
        .is_err()
    );

    // Unknown/conflicting options rejected.
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "read_file",
            json!({"path": "ok.txt", "head": 1, "tail": 1}),
        )
        .is_err()
    );
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "read_file",
            json!({"path": "ok.txt", "head": -1}),
        )
        .is_err()
    );
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "read_file",
            json!({"path": "ok.txt", "encoding": "latin1"}),
        )
        .is_err()
    );
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "list_directory_with_sizes",
            json!({"path": ".", "sortBy": "mtime"}),
        )
        .is_err()
    );
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "list_allowed_directories",
            json!({"extra": true}),
        )
        .is_err()
    );
    assert!(
        eval_and_exec(
            &engine,
            &exec,
            &ctx,
            "edit_file",
            json!({"path": "ok.txt", "edits": [{"oldText": "missing", "newText": "x"}]}),
        )
        .is_err()
    );

    Ok(())
}

#[test]
fn precondition_hook_and_shared_strict_fs_pipeline_work() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempdir()?;
    let ws = dir.path().join("workspace");
    fs::create_dir_all(&ws)?;
    let canonical_ws = fs::canonicalize(&ws)?;
    fs::write(canonical_ws.join("data.txt"), "initial")?;

    let ctx = PolicyContext::new("local")
        .with_workspace_root(canonical_ws.to_string_lossy().into_owned());
    let engine = make_engine()?;
    let audit = Arc::new(JsonlAuditSink::open(dir.path().join("audit.jsonl"), false)?);
    let clock = Arc::new(FixedClock::new(20_000));
    let pipeline = GuardPipeline::new(engine, audit, clock, None);
    let verifier = RuntimePathVerifier::new(std::slice::from_ref(&canonical_ws))?;

    // Shared routing check.
    let read_req = ToolRequest::new(
        RequestId::new("r1"),
        "read_file",
        json!({"path": "data.txt"}),
        ActorContext::new("agent"),
    );
    assert!(should_handle_strict_fs(
        FsBoundaryMode::Strict,
        &verifier,
        &read_req
    ));
    assert!(!should_handle_strict_fs(
        FsBoundaryMode::ExternalSandbox,
        &verifier,
        &read_req
    ));

    // Precondition hook blocks mutating tool without modifying disk.
    let hook_called = Arc::new(AtomicBool::new(false));
    let hook_flag = Arc::clone(&hook_called);
    let write_req = ToolRequest::new(
        RequestId::new("w1"),
        "write_file",
        json!({"path": "data.txt", "content": "overwritten"}),
        ActorContext::new("agent"),
    );
    let outcome = execute_strict_fs_pipeline(
        &pipeline,
        &verifier,
        &write_req,
        &ctx,
        Some(canonical_ws.clone()),
        FsLimits::default(),
        Some(Arc::new(move |_| {
            hook_flag.store(true, Ordering::SeqCst);
            anyhow::bail!("concurrent modification detected");
        })),
    )?;
    assert!(hook_called.load(Ordering::SeqCst));
    assert!(matches!(outcome, PipelineOutcome::RuntimeBlocked { .. }));
    assert_eq!(
        fs::read_to_string(canonical_ws.join("data.txt"))?,
        "initial"
    );

    // Unsupported path-sensitive tool fails closed via FailClosedPathExecutor.
    let custom_req = ToolRequest::new(
        RequestId::new("c1"),
        "custom_fs_tool",
        json!({"path": "data.txt"}),
        ActorContext::new("agent"),
    );
    let custom_outcome = execute_strict_fs_pipeline(
        &pipeline,
        &verifier,
        &custom_req,
        &ctx,
        Some(canonical_ws),
        FsLimits::default(),
        None,
    )?;
    assert!(matches!(
        custom_outcome,
        PipelineOutcome::RuntimeBlocked { .. }
    ));

    Ok(())
}
