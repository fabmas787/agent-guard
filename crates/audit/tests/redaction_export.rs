use agent_guard_audit::{
    AuditSink, JsonlAuditSink, REDACTED_EXPORT_KIND, REDACTION_VERSION, RedactedAuditExport,
    RedactionConfig, ReplayEngine, export_redacted_jsonl, redact_json_value, redact_secret_text,
};
#[cfg(feature = "sqlite")]
use agent_guard_audit::{SqliteAuditSink, export_redacted_sqlite};
use agent_guard_core::{
    ActorContext, EvaluationStrategy, ExecutionOutcomeKind, ExecutionOutcomeRecord, ExecutionRoute,
    FixedClock, PolicyContext, PolicyEngine, RequestId, ToolRequest,
};
use agent_guard_policies::ToolListRule;
use serde_json::json;
use tempfile::tempdir;

#[test]
fn redact_secret_text_scrubs_known_patterns_and_preserves_benign_text()
-> Result<(), Box<dyn std::error::Error>> {
    let benign = "Reading /workspace/src/main.rs for user alice";
    assert_eq!(redact_secret_text(benign), benign);

    let pem = "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\nafter";
    assert_eq!(redact_secret_text(pem), "before\n[REDACTED_PEM_KEY]\nafter");

    let unclosed_pem = "prefix -----BEGIN PRIVATE KEY-----\nsecret_body";
    assert_eq!(
        redact_secret_text(unclosed_pem),
        "prefix [REDACTED_PEM_KEY]"
    );

    let bearer = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def done";
    let redacted_bearer = redact_secret_text(bearer);
    assert!(!redacted_bearer.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(redacted_bearer.contains("[REDACTED]"));

    let prefixes = "sk-proj123456 ghp_abcdef123456 gho_abcdef123456 github_pat_1234567890 AKIAIOSFODNN7EXAMPLE xoxb-1234567890 xoxp_1234567890 AIzaSyDummyKey1234";
    let scrubbed = redact_secret_text(prefixes);
    for secret in [
        "sk-proj123456",
        "ghp_abcdef123456",
        "gho_abcdef123456",
        "github_pat_1234567890",
        "AKIAIOSFODNN7EXAMPLE",
        "xoxb-1234567890",
        "xoxp_1234567890",
        "AIzaSyDummyKey1234",
    ] {
        assert!(
            !scrubbed.contains(secret),
            "secret `{secret}` leaked in `{scrubbed}`"
        );
    }

    let kv = "password=\"my secret pass\" token=abc123 api_key: xyz999";
    let kv_redacted = redact_secret_text(kv);
    assert!(!kv_redacted.contains("my secret pass"));
    assert!(!kv_redacted.contains("abc123"));
    assert!(!kv_redacted.contains("xyz999"));
    assert!(kv_redacted.contains("password=[REDACTED]") || kv_redacted.contains("password="));

    Ok(())
}

#[test]
fn redact_json_value_respects_sensitive_and_content_keys() -> Result<(), Box<dyn std::error::Error>>
{
    let input = json!({
        "path": "/workspace/notes.txt",
        "api_key": "sk-secret12345",
        "custom_token": "tok_999",
        "content": "confidential file body",
        "nested": {
            "old_text": "secret old",
            "new_text": "secret new",
            "note": "Bearer supersecrettoken123"
        }
    });

    let cfg = RedactionConfig::default();
    let redacted = redact_json_value(&input, &cfg);
    assert_eq!(redacted.get("path"), Some(&json!("/workspace/notes.txt")));
    assert_eq!(redacted.get("api_key"), Some(&json!("[REDACTED]")));
    assert_eq!(redacted.get("custom_token"), Some(&json!("[REDACTED]")));
    assert_eq!(redacted.get("content"), Some(&json!("[REDACTED_CONTENT]")));
    let nested = redacted.get("nested").ok_or("missing nested")?;
    assert_eq!(nested.get("old_text"), Some(&json!("[REDACTED_CONTENT]")));
    assert_eq!(nested.get("new_text"), Some(&json!("[REDACTED_CONTENT]")));
    assert_eq!(nested.get("note"), Some(&json!("Bearer [REDACTED]")));

    Ok(())
}

#[test]
fn export_redacted_jsonl_and_sqlite_preserve_hashes_and_replay_rejects_redacted_exports()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let jsonl_path = dir.path().join("audit.jsonl");
    #[cfg(feature = "sqlite")]
    let sqlite_path = dir.path().join("audit.db");

    let allow_rule = ToolListRule::new("allow-tools", &["write_file".to_owned()], &[], &[], true)?;
    let engine = PolicyEngine::new(
        vec![Box::new(allow_rule)],
        EvaluationStrategy::ShortCircuitOnDeny,
    );

    let clock = FixedClock::new(1_000);
    let ctx = PolicyContext::new("local");
    let req = ToolRequest::new(
        RequestId::new("req-redact-1"),
        "write_file",
        json!({
            "path": "/workspace/secret.txt",
            "content": "top secret file contents",
            "api_key": "ghp_supersecret123456"
        }),
        ActorContext::new("agent-1").with_session_id("sess-1"),
    );
    let eval = engine.evaluate(&req, &ctx, &clock)?;
    let outcome = ExecutionOutcomeRecord::new(
        2_000,
        Some("sess-1".to_owned()),
        req.id.clone(),
        Some("1".to_owned()),
        req.tool_name.clone(),
        None,
        eval.trace.canonical_digest.clone(),
        ExecutionRoute::LocalGuarded,
        ExecutionOutcomeKind::JsonRpcError,
    )
    .with_error(
        Some(-32000),
        Some("upstream failed with token=secret_value_123".to_owned()),
    );

    let jsonl_sink = JsonlAuditSink::open(&jsonl_path, false)?;
    let e0 = jsonl_sink.append(&eval.trace)?;
    let e1 = jsonl_sink.append_outcome(&outcome)?;
    jsonl_sink.flush()?;

    #[cfg(feature = "sqlite")]
    {
        let sqlite_sink = SqliteAuditSink::open(&sqlite_path, false)?;
        sqlite_sink.append(&eval.trace)?;
        sqlite_sink.append_outcome(&outcome)?;
        sqlite_sink.flush()?;
    }

    let cfg = RedactionConfig::default();

    // 1. Export JSONL document format
    let mut doc_buf = Vec::new();
    let doc_count = export_redacted_jsonl(&jsonl_path, &mut doc_buf, &cfg, true)?;
    assert_eq!(doc_count, 2);
    let doc_str = String::from_utf8(doc_buf)?;
    assert!(!doc_str.contains("top secret file contents"));
    assert!(!doc_str.contains("ghp_supersecret123456"));
    assert!(!doc_str.contains("secret_value_123"));

    let parsed_doc: RedactedAuditExport = serde_json::from_str(&doc_str)?;
    assert_eq!(parsed_doc.export_kind, REDACTED_EXPORT_KIND);
    assert!(!parsed_doc.replayable);
    assert_eq!(parsed_doc.redaction_version, REDACTION_VERSION);
    assert!(parsed_doc.preserves_original_hashes);
    assert_eq!(parsed_doc.record_count, 2);
    let r0 = parsed_doc.records.first().ok_or("missing record 0")?;
    let r1 = parsed_doc.records.get(1).ok_or("missing record 1")?;
    assert_eq!(r0.sequence, e0.sequence);
    assert_eq!(r0.prev_hash, e0.prev_hash);
    assert_eq!(r0.entry_hash, e0.entry_hash);
    assert_eq!(r0.original_canonical_digest, e0.trace.canonical_digest);
    assert_eq!(r1.sequence, e1.sequence);
    assert_eq!(r1.entry_hash, e1.entry_hash);
    assert_eq!(
        r1.original_canonical_digest,
        e1.outcome.trace_canonical_digest
    );

    // 2. Export JSONL streaming lines format & SQLite document format
    let mut line_buf = Vec::new();
    let line_count = export_redacted_jsonl(&jsonl_path, &mut line_buf, &cfg, false)?;
    assert_eq!(line_count, 2);
    #[cfg(feature = "sqlite")]
    {
        let mut sqlite_doc_buf = Vec::new();
        let sqlite_count = export_redacted_sqlite(&sqlite_path, &mut sqlite_doc_buf, &cfg, true)?;
        assert_eq!(sqlite_count, 2);
    }

    // 3. ReplayEngine must reject both redacted export formats
    let doc_export_path = dir.path().join("redacted_doc.json");
    let line_export_path = dir.path().join("redacted_lines.jsonl");
    std::fs::write(&doc_export_path, &doc_str)?;
    std::fs::write(&line_export_path, &line_buf)?;

    assert!(ReplayEngine::replay_jsonl_file(&engine, &doc_export_path).is_err());
    assert!(ReplayEngine::replay_jsonl_file(&engine, &line_export_path).is_err());

    // 4. Tampered source audit log must fail closed before exporting
    let raw = std::fs::read_to_string(&jsonl_path)?;
    let tampered_path = dir.path().join("tampered.jsonl");
    std::fs::write(
        &tampered_path,
        raw.replacen("req-redact-1", "req-redact-X", 1),
    )?;
    let mut tampered_out = Vec::new();
    assert!(export_redacted_jsonl(&tampered_path, &mut tampered_out, &cfg, false).is_err());

    Ok(())
}
