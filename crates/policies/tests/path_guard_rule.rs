use agent_guard_core::{
    ActorContext, FixedClock, PolicyContext, PolicyRule, RequestId, RuleVerdict, ToolRequest,
};
use agent_guard_policies::{PathTraversalConfig, PathTraversalGuardRule};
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

    Ok(())
}
