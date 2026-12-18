use agent_guard_core::{
    ActorContext, EvaluationStrategy, FixedClock, PolicyContext, PolicyEngine, PolicyRule,
    RequestId, RuleVerdict, ToolRequest,
};
use agent_guard_policies::{
    DEFAULT_CONTROL_FILE_PATTERNS, DEFAULT_MAX_DECODE_PASSES, PathTraversalConfig,
    PathTraversalGuardRule, ToolListRule, decode_path_percent_layers,
};
use serde_json::json;

fn path_rule() -> Result<PathTraversalGuardRule, Box<dyn std::error::Error>> {
    let cfg = PathTraversalConfig::new("path-guard", vec!["/workspace".to_owned()]);
    Ok(PathTraversalGuardRule::from_config(cfg)?)
}

fn make_req(path: &str) -> ToolRequest {
    ToolRequest::new(
        RequestId::new("req-path"),
        "fs_read",
        json!({"path": path}),
        ActorContext::new("agent"),
    )
}

#[test]
fn path_guard_positive_allows_safe_absolute_and_relative_paths()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("dev").with_workspace_root("/workspace");
    let rule = path_rule()?;

    for ok_path in [
        "/workspace/src/main.rs",
        "/workspace/./docs/README.md",
        "src/lib.rs",
        "nested/dir/file.txt",
    ] {
        let res = rule.evaluate(&make_req(ok_path), &ctx, &clock)?;
        assert!(
            matches!(res, RuleVerdict::Abstain),
            "expected safe path `{ok_path}` to pass"
        );
    }

    Ok(())
}

#[test]
fn path_guard_negative_blocks_outside_root_and_parent_traversal()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("dev").with_workspace_root("/workspace");
    let rule = path_rule()?;

    for bad_path in [
        "/etc/passwd",
        "/workspace/../etc/passwd",
        "../secret.txt",
        "/workspace_evil/file.txt",
        "",
        "   ",
    ] {
        let res = rule.evaluate(&make_req(bad_path), &ctx, &clock)?;
        assert!(
            matches!(res, RuleVerdict::Deny { .. }),
            "expected path `{bad_path}` to be denied"
        );
    }

    Ok(())
}

#[test]
fn path_guard_evasion_encoding_backslashes_nul_homoglyphs_and_nesting()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("dev").with_workspace_root("/workspace");
    let rule = path_rule()?;

    let evasions = [
        // Single & double percent-encoding
        "/workspace/%2e%2e/etc/passwd",
        "/workspace/%252e%252e/etc/passwd",
        // Triple & excessive nested encoding (>4 passes)
        "/workspace/%25252e%25252e/etc/passwd",
        "/workspace/%252525252561",
        // Malformed percent encoding
        "/workspace/%2",
        "/workspace/%ZZ",
        // Backslash separators (raw and encoded)
        r"/workspace\..\etc\passwd",
        "/workspace/%5c..%5cetc/passwd",
        // NUL byte (raw and encoded)
        "/workspace/file.txt\0.jpg",
        "/workspace/file.txt%00.jpg",
        // Unicode homoglyphs (fullwidth dot, fullwidth slash, zero-width space)
        "/workspace/\u{FF0E}\u{FF0E}/etc/passwd",
        "/workspace\u{FF0F}etc/passwd",
        "/workspace/\u{200B}../etc/passwd",
        "/workspace/..\u{2044}etc/passwd",
    ];

    for payload in evasions {
        let res = rule.evaluate(&make_req(payload), &ctx, &clock)?;
        assert!(
            matches!(res, RuleVerdict::Deny { .. }),
            "expected evasion payload `{payload}` to be denied"
        );
    }

    // Array of paths in nested JSON must also be inspected.
    let array_req = ToolRequest::new(
        RequestId::new("req-arr"),
        "fs_read",
        json!({"target": ["/workspace/ok.txt", "/workspace/%2e%2e/secret"]}),
        ActorContext::new("agent"),
    );
    assert!(matches!(
        rule.evaluate(&array_req, &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // Tilde expansion and URI schemes (raw or percent-encoded) must be denied.
    for scheme_or_tilde in [
        "~/.ssh/id_rsa",
        "%7e/.ssh/id_rsa",
        "file:///etc/passwd",
        "file%3a%2f%2f/etc/passwd",
    ] {
        let res = rule.evaluate(&make_req(scheme_or_tilde), &ctx, &clock)?;
        assert!(
            matches!(res, RuleVerdict::Deny { .. }),
            "expected scheme/tilde payload `{scheme_or_tilde}` to be denied"
        );
    }

    // Relative path without `workspace_root` must fail closed.
    let no_ws_ctx = PolicyContext::new("dev");
    assert!(matches!(
        rule.evaluate(&make_req("src/lib.rs"), &no_ws_ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // Expanded default path fields (`paths`, `uri`, `cwd`, `working_directory`, `filename`, `root`)
    // must be inspected automatically.
    let paths_array_bad = ToolRequest::new(
        RequestId::new("req-paths-bad"),
        "fs_read",
        json!({"paths": ["/workspace/ok.txt", "/etc/passwd"]}),
        ActorContext::new("agent"),
    );
    assert!(matches!(
        rule.evaluate(&paths_array_bad, &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    let paths_array_ok = ToolRequest::new(
        RequestId::new("req-paths-ok"),
        "fs_read",
        json!({"paths": ["/workspace/ok.txt", "/workspace/sub/ok2.txt"]}),
        ActorContext::new("agent"),
    );
    assert!(matches!(
        rule.evaluate(&paths_array_ok, &ctx, &clock)?,
        RuleVerdict::Abstain
    ));

    let uri_bad = ToolRequest::new(
        RequestId::new("req-uri-bad"),
        "fs_read",
        json!({"uri": "file:///etc/passwd"}),
        ActorContext::new("agent"),
    );
    assert!(matches!(
        rule.evaluate(&uri_bad, &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    for field in ["cwd", "working_directory", "filename", "root"] {
        let mut obj = serde_json::Map::new();
        obj.insert(field.to_owned(), json!("/etc/passwd"));
        let field_bad = ToolRequest::new(
            RequestId::new(format!("req-{field}-bad")),
            "fs_read",
            serde_json::Value::Object(obj),
            ActorContext::new("agent"),
        );
        assert!(
            matches!(
                rule.evaluate(&field_bad, &ctx, &clock)?,
                RuleVerdict::Deny { .. }
            ),
            "expected field `{field}` to be guarded by DEFAULT_PATH_FIELDS"
        );
    }

    // Direct coverage of exported `decode_path_percent_layers` and `DEFAULT_MAX_DECODE_PASSES`.
    assert_eq!(DEFAULT_MAX_DECODE_PASSES, 4);
    assert_eq!(
        decode_path_percent_layers("/workspace/hello%20world.txt", DEFAULT_MAX_DECODE_PASSES)?,
        "/workspace/hello world.txt"
    );
    assert!(decode_path_percent_layers("/workspace/%2e%2e/etc/passwd", 4).is_err());
    assert!(decode_path_percent_layers("/workspace/%252525252561", 4).is_err());

    // `filePath` is covered by DEFAULT_PATH_FIELDS.
    let camel_bad = ToolRequest::new(
        RequestId::new("req-filepath-bad"),
        "fs_read",
        json!({"filePath": "/etc/passwd"}),
        ActorContext::new("agent"),
    );
    assert!(matches!(
        rule.evaluate(&camel_bad, &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // Strict schema (`deny_unknown_fields = true`) rejects unconfigured path-bearing keys,
    // whereas default (`deny_unknown_fields = false`) only inspects configured `path_fields`.
    let unknown_key_req = ToolRequest::new(
        RequestId::new("req-unknown-key"),
        "fs_read",
        json!({"custom_location": "/etc/passwd"}),
        ActorContext::new("agent"),
    );
    assert!(matches!(
        rule.evaluate(&unknown_key_req, &ctx, &clock)?,
        RuleVerdict::Abstain
    ));

    let mut strict_cfg = PathTraversalConfig::new("strict-path", vec!["/workspace".to_owned()]);
    strict_cfg.deny_unknown_fields = true;
    strict_cfg
        .allowed_non_path_fields
        .insert("encoding".to_owned());
    let strict_rule = PathTraversalGuardRule::from_config(strict_cfg)?;
    assert!(matches!(
        strict_rule.evaluate(&unknown_key_req, &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));
    let allowed_strict_req = ToolRequest::new(
        RequestId::new("req-strict-ok"),
        "fs_read",
        json!({"filePath": "/workspace/ok.txt", "encoding": "utf-8"}),
        ActorContext::new("agent"),
    );
    assert!(matches!(
        strict_rule.evaluate(&allowed_strict_req, &ctx, &clock)?,
        RuleVerdict::Abstain
    ));

    Ok(())
}

#[test]
fn path_guard_reserved_paths_and_control_files() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("dev").with_workspace_root("/workspace");

    let mut cfg = PathTraversalConfig::new("reserved-guard", vec!["/workspace".to_owned()]);
    cfg.protect_control_files = true;
    cfg.reserved_paths = vec!["/workspace/secrets".to_owned()];
    cfg.reserved_patterns = vec!["**/*.pem".to_owned()];
    let rule = PathTraversalGuardRule::from_config(cfg)?;

    // Positive: normal workspace files still pass.
    for ok_path in [
        "/workspace/src/main.rs",
        "docs/architecture.md",
        "/workspace/public/cert.txt",
    ] {
        assert!(
            matches!(
                rule.evaluate(&make_req(ok_path), &ctx, &clock)?,
                RuleVerdict::Abstain
            ),
            "expected `{ok_path}` to pass"
        );
    }

    // Negative: control files, reserved_paths (exact & descendant), and reserved_patterns.
    assert!(!DEFAULT_CONTROL_FILE_PATTERNS.is_empty());
    for bad_path in [
        "/workspace/.agent-guard",
        "/workspace/.agent-guard/hmac.key",
        "/workspace/policies.toml",
        "/workspace/nested/custom.policy.toml",
        "/workspace/audit.jsonl",
        "/workspace/logs/run.audit.jsonl",
        "/workspace/audit.db",
        "/workspace/audit.db-wal",
        "/workspace/audit.db-shm",
        "/workspace/audit.db-journal",
        "/workspace/data/state.sqlite",
        "/workspace/data/state.sqlite3-wal",
        "/workspace/state.checkpoint",
        "/workspace/state.checkpoint.tmp",
        "/workspace/approval.sock",
        "/workspace/approval.sock.token",
        "/workspace/secrets",
        "/workspace/secrets/api_key.txt",
        "/workspace/certs/server.pem",
    ] {
        let verdict = rule.evaluate(&make_req(bad_path), &ctx, &clock)?;
        match verdict {
            RuleVerdict::Deny { reason, .. } => {
                assert!(
                    !reason.contains("secrets") && !reason.contains("api_key"),
                    "deny reason must not echo secret path segments: {reason}"
                );
            }
            other => {
                return Err(format!("expected Deny for `{bad_path}`, got {other:?}").into());
            }
        }
    }

    // Adversarial: macOS case variants, double percent-encoding, and relative reserved paths.
    for evasion_path in [
        "/workspace/POLICIES.TOML",
        "/workspace/.AGENT-GUARD/HMAC.KEY",
        "/WORKSPACE/Secrets/Token.txt",
        "/workspace/%252eagent-guard/policies.toml",
        "/workspace/%2570olicies.toml",
        ".agent-guard/policies.toml",
        "sub/policies.toml",
        "secrets/id_ed25519",
    ] {
        assert!(
            matches!(
                rule.evaluate(&make_req(evasion_path), &ctx, &clock)?,
                RuleVerdict::Deny { .. }
            ),
            "expected evasion `{evasion_path}` to be denied"
        );
    }

    // Case-sensitive mode respects exact casing when `case_insensitive_reserved = false`.
    let mut cs_cfg = PathTraversalConfig::new("cs-reserved", vec!["/workspace".to_owned()]);
    cs_cfg.protect_control_files = true;
    cs_cfg.case_insensitive_reserved = false;
    let cs_rule = PathTraversalGuardRule::from_config(cs_cfg)?;
    assert!(matches!(
        cs_rule.evaluate(&make_req("/workspace/POLICIES.TOML"), &ctx, &clock)?,
        RuleVerdict::Abstain
    ));
    assert!(matches!(
        cs_rule.evaluate(&make_req("/workspace/policies.toml"), &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // `read_multiple_files` array containing a reserved path must be denied.
    let multi_req = ToolRequest::new(
        RequestId::new("req-multi-reserved"),
        "read_multiple_files",
        json!({"paths": ["/workspace/src/main.rs", "/workspace/policies.toml"]}),
        ActorContext::new("agent"),
    );
    assert!(matches!(
        rule.evaluate(&multi_req, &ctx, &clock)?,
        RuleVerdict::Deny { .. }
    ));

    // `move_file` and `copy_file` with reserved source or destination must be denied.
    for (tool, args) in [
        (
            "move_file",
            json!({"source": "/workspace/policies.toml", "destination": "/workspace/out.txt"}),
        ),
        (
            "move_file",
            json!({"source": "/workspace/src/main.rs", "destination": "/workspace/.agent-guard/x"}),
        ),
        (
            "copy_file",
            json!({"source": "/workspace/secrets/k.txt", "destination": "/workspace/out.txt"}),
        ),
        (
            "copy_file",
            json!({"source": "/workspace/src/main.rs", "destination": "/workspace/audit.db"}),
        ),
    ] {
        let req = ToolRequest::new(
            RequestId::new("req-transfer"),
            tool,
            args,
            ActorContext::new("agent"),
        );
        assert!(
            matches!(rule.evaluate(&req, &ctx, &clock)?, RuleVerdict::Deny { .. }),
            "expected {tool} with reserved path to be denied"
        );
    }

    // Reserved deny overrides `require_approval` in PolicyEngine.
    let mut engine_path_cfg =
        PathTraversalConfig::new("engine-reserved", vec!["/workspace".to_owned()]);
    engine_path_cfg.protect_control_files = true;
    let engine_rules: Vec<Box<dyn PolicyRule>> = vec![
        Box::new(ToolListRule::new(
            "tools",
            &[],
            &[],
            &["edit_file".to_owned()],
            true,
        )?),
        Box::new(PathTraversalGuardRule::from_config(engine_path_cfg)?),
    ];
    let engine = PolicyEngine::new(engine_rules, EvaluationStrategy::ShortCircuitOnDeny);
    let edit_reserved = ToolRequest::new(
        RequestId::new("req-edit-reserved"),
        "edit_file",
        json!({"path": "/workspace/policies.toml", "edits": []}),
        ActorContext::new("agent"),
    );
    let eval = engine.evaluate(&edit_reserved, &ctx, &clock)?;
    assert!(eval.decision.is_denied());

    // Fingerprint changes when reserved configuration changes.
    let fp_base = PathTraversalGuardRule::from_config(PathTraversalConfig::new(
        "fp",
        vec!["/workspace".to_owned()],
    ))?
    .config_fingerprint();
    let mut fp_cfg = PathTraversalConfig::new("fp", vec!["/workspace".to_owned()]);
    fp_cfg.protect_control_files = true;
    let fp_protected = PathTraversalGuardRule::from_config(fp_cfg)?.config_fingerprint();
    assert_ne!(fp_base, fp_protected);

    Ok(())
}
