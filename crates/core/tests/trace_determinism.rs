use agent_guard_core::{
    ActorContext, ApprovalOutcome, ApprovalReceipt, CanonicalJson, Clock, ExecutionTrace,
    FixedClock, PolicyContext, PolicyDecision, PolicyEngine, PolicyRule, ReasonCode, RequestId,
    RuleVerdict, ToolRequest, approval_channel, sha256_canonical_json,
};
use sha2::{Digest, Sha256};

struct DeterministicAllowRule;

impl PolicyRule for DeterministicAllowRule {
    fn id(&self) -> &str {
        "det-allow"
    }

    fn evaluate(
        &self,
        _req: &ToolRequest,
        _ctx: &PolicyContext,
        _clock: &dyn Clock,
    ) -> Result<RuleVerdict, agent_guard_core::CoreError> {
        Ok(RuleVerdict::Allow {
            reason: Some("deterministic ok".to_owned()),
        })
    }
}

#[test]
fn canonical_digest_is_invariant_to_nested_json_key_order() -> Result<(), Box<dyn std::error::Error>>
{
    let args_a: serde_json::Value =
        serde_json::from_str(r#"{"z": 1, "a": {"d": true, "b": [{"y": 2, "x": 1}]}, "m": "val"}"#)?;
    let args_b: serde_json::Value =
        serde_json::from_str(r#"{"m": "val", "a": {"b": [{"x": 1, "y": 2}], "d": true}, "z": 1}"#)?;

    let req_a = ToolRequest::new(
        RequestId::new("req-digest-1"),
        "http_fetch",
        args_a,
        ActorContext::new("agent-1")
            .with_attribute("k2", "v2")
            .with_attribute("k1", "v1"),
    )
    .with_metadata("m2", serde_json::json!({"b": 2, "a": 1}))
    .with_metadata("m1", serde_json::json!("meta"));

    let req_b = ToolRequest::new(
        RequestId::new("req-digest-1"),
        "http_fetch",
        args_b,
        ActorContext::new("agent-1")
            .with_attribute("k1", "v1")
            .with_attribute("k2", "v2"),
    )
    .with_metadata("m1", serde_json::json!("meta"))
    .with_metadata("m2", serde_json::json!({"a": 1, "b": 2}));

    let ctx_a = PolicyContext::new("prod")
        .with_attribute("c2", serde_json::json!({"z": 9, "a": 1}))
        .with_attribute("c1", serde_json::json!(42));
    let ctx_b = PolicyContext::new("prod")
        .with_attribute("c1", serde_json::json!(42))
        .with_attribute("c2", serde_json::json!({"a": 1, "z": 9}));

    let digest_a = ExecutionTrace::compute_canonical_digest(&req_a, &ctx_a)?;
    let digest_b = ExecutionTrace::compute_canonical_digest(&req_b, &ctx_b)?;

    assert_eq!(digest_a.len(), 64);
    assert!(digest_a.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(digest_a, digest_b);

    let clock = FixedClock::new(123_456_789);
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(DeterministicAllowRule)]);
    let outcome = engine.evaluate(&req_a, &ctx_a, &clock)?;
    assert_eq!(outcome.trace.canonical_digest, digest_a);
    assert!(outcome.trace.verify_digest()?);

    Ok(())
}

#[test]
fn canonical_digest_changes_when_payload_changes() -> Result<(), Box<dyn std::error::Error>> {
    let req_1 = ToolRequest::new(
        RequestId::new("req-1"),
        "exec",
        serde_json::json!({"cmd": "ls"}),
        ActorContext::new("agent"),
    );
    let req_2 = ToolRequest::new(
        RequestId::new("req-1"),
        "exec",
        serde_json::json!({"cmd": "rm"}),
        ActorContext::new("agent"),
    );
    let ctx = PolicyContext::new("dev");

    let d1 = ExecutionTrace::compute_canonical_digest(&req_1, &ctx)?;
    let d2 = ExecutionTrace::compute_canonical_digest(&req_2, &ctx)?;
    assert_ne!(d1, d2);
    Ok(())
}

#[test]
fn repeated_evaluations_are_bit_for_bit_identical() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(42_000_000);
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(DeterministicAllowRule)]);
    let req = ToolRequest::new(
        RequestId::new("req-repeat"),
        "read_file",
        serde_json::json!({"path": "/tmp/a.txt"}),
        ActorContext::new("agent-repeat"),
    );
    let ctx = PolicyContext::new("staging");

    let baseline = engine.evaluate(&req, &ctx, &clock)?;
    let baseline_json = serde_json::to_string(&baseline.trace)?;

    for _ in 0..100 {
        let current = engine.evaluate(&req, &ctx, &clock)?;
        assert_eq!(current.decision, baseline.decision);
        assert_eq!(current.trace, baseline.trace);
        assert_eq!(serde_json::to_string(&current.trace)?, baseline_json);
    }

    Ok(())
}

#[test]
fn serde_round_trip_preserves_domain_models() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(777);
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(DeterministicAllowRule)]);
    let req = ToolRequest::new(
        RequestId::new("req-serde"),
        "tool",
        serde_json::json!({"n": 1}),
        ActorContext::new("agent"),
    );
    let ctx = PolicyContext::new("dev");
    let outcome = engine.evaluate(&req, &ctx, &clock)?;

    let trace_json = serde_json::to_string(&outcome.trace)?;
    let decoded_trace: ExecutionTrace = serde_json::from_str(&trace_json)?;
    assert_eq!(decoded_trace, outcome.trace);
    assert!(decoded_trace.verify_digest()?);

    let decision_json = serde_json::to_string(&outcome.decision)?;
    let decoded_decision: PolicyDecision = serde_json::from_str(&decision_json)?;
    assert_eq!(decoded_decision, outcome.decision);

    struct RequireApprovalRule;
    impl PolicyRule for RequireApprovalRule {
        fn id(&self) -> &str {
            "req-approval"
        }
        fn evaluate(
            &self,
            _req: &ToolRequest,
            _ctx: &PolicyContext,
            _clock: &dyn Clock,
        ) -> Result<RuleVerdict, agent_guard_core::CoreError> {
            Ok(RuleVerdict::RequireApproval {
                reason: "needs review".to_owned(),
            })
        }
    }

    let (signer, verifier) = approval_channel(b"0123456789abcdef0123456789abcdef")?;
    let approval_engine = PolicyEngine::with_default_strategy(vec![Box::new(RequireApprovalRule)])
        .with_approval_verifier(verifier.clone());
    let challenge = approval_engine
        .evaluate(&req, &ctx, &clock)?
        .approval_challenge
        .ok_or("expected ApprovalChallenge")?;
    let receipt = signer.sign(&challenge, "reviewer", ApprovalOutcome::Approved, 778)?;
    let receipt_json = serde_json::to_string(&receipt)?;
    let decoded_receipt: ApprovalReceipt = serde_json::from_str(&receipt_json)?;
    assert_eq!(decoded_receipt, receipt);
    verifier.verify_receipt(&decoded_receipt)?;
    assert_eq!(decoded_decision.reason_code, ReasonCode::AllowedByRule);

    for (code, expected_json) in [
        (
            ReasonCode::RuntimeVerificationBlocked,
            "\"runtime_verification_blocked\"",
        ),
        (
            ReasonCode::ApprovalDeniedOrUnavailable,
            "\"approval_denied_or_unavailable\"",
        ),
    ] {
        let encoded = serde_json::to_string(&code)?;
        assert_eq!(encoded, expected_json);
        let decoded: ReasonCode = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, code);
    }

    Ok(())
}

#[test]
fn verify_digest_rejects_mismatched_schema_version() -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(888);
    let engine = PolicyEngine::with_default_strategy(vec![Box::new(DeterministicAllowRule)]);
    let req = ToolRequest::new(
        RequestId::new("req-schema"),
        "tool",
        serde_json::json!({"k": "v"}),
        ActorContext::new("agent"),
    );
    let ctx = PolicyContext::new("prod");
    let outcome = engine.evaluate(&req, &ctx, &clock)?;
    assert!(outcome.trace.verify_digest()?);

    let mut trace = outcome.trace;
    trace.schema_version = 999;
    assert!(!trace.verify_digest()?);

    Ok(())
}

#[test]
fn sha256_canonical_json_matches_buffered_sha256() -> Result<(), Box<dyn std::error::Error>> {
    let value: serde_json::Value =
        serde_json::from_str(r#"{"z": [1, 2, {"b": true, "a": "hello"}], "a": 42}"#)?;
    let canonical = CanonicalJson::from_value(&value);

    let streamed = sha256_canonical_json(&canonical)?;
    let buffered_bytes = serde_json::to_vec(&canonical)?;
    let expected = hex::encode(Sha256::digest(&buffered_bytes));

    assert_eq!(streamed, expected);
    assert_eq!(streamed.len(), 64);
    Ok(())
}
