use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::decision::{PolicyDecision, RuleHit};
use crate::error::CoreError;
use crate::permit::ApprovalEvidence;
use crate::request::{PolicyContext, RequestId, ToolRequest};

/// Current schema version for `ExecutionTrace` and canonical digest computation.
pub const TRACE_SCHEMA_VERSION: u32 = 1;

/// Current schema version for `ExecutionOutcomeRecord`.
pub const OUTCOME_SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
pub enum CanonicalJson<'a> {
    Null,
    Bool(bool),
    Number(&'a serde_json::Number),
    String(&'a str),
    Array(Vec<CanonicalJson<'a>>),
    Object(BTreeMap<&'a str, CanonicalJson<'a>>),
}

impl<'a> CanonicalJson<'a> {
    #[must_use]
    pub fn from_value(value: &'a serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(b) => Self::Bool(*b),
            serde_json::Value::Number(n) => Self::Number(n),
            serde_json::Value::String(s) => Self::String(s.as_str()),
            serde_json::Value::Array(items) => {
                Self::Array(items.iter().map(Self::from_value).collect())
            }
            serde_json::Value::Object(map) => {
                let mut ordered = BTreeMap::new();
                for (k, v) in map {
                    ordered.insert(k.as_str(), Self::from_value(v));
                }
                Self::Object(ordered)
            }
        }
    }
}

struct HasherWriter(Sha256);

impl std::io::Write for HasherWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Streams JSON serialization of `value` directly into a SHA-256 hasher without
/// allocating an intermediate byte vector, returning the lowercase hex digest.
///
/// Callers must pass canonicalized inputs (such as [`CanonicalJson`] or `BTreeMap`
/// structures) when key-order invariance is required.
pub fn sha256_canonical_json<T: serde::Serialize>(value: &T) -> Result<String, CoreError> {
    let mut writer = HasherWriter(Sha256::new());
    serde_json::to_writer(&mut writer, value).map_err(|e| CoreError::Serialization {
        message: format!("failed to encode canonical JSON: {e}"),
    })?;
    Ok(hex::encode(writer.0.finalize()))
}

#[derive(Serialize)]
struct CanonicalDigestInput<'a> {
    schema_version: u32,
    request: CanonicalJson<'a>,
    context: CanonicalJson<'a>,
}

/// Immutable, deterministic audit record emitted for every `PolicyEngine` evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionTrace {
    pub schema_version: u32,
    pub timestamp_ns: i64,
    pub request: ToolRequest,
    pub context: PolicyContext,
    pub decision: PolicyDecision,
    pub rule_hits: Vec<RuleHit>,
    pub canonical_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_evidence: Option<ApprovalEvidence>,
}

impl ExecutionTrace {
    /// Computes the deterministic SHA-256 hex digest over `(schema_version, request, context)`.
    ///
    /// All nested JSON object keys are recursively sorted via `BTreeMap` so the digest
    /// is invariant to key insertion order regardless of `serde_json` features.
    pub fn compute_canonical_digest(
        request: &ToolRequest,
        context: &PolicyContext,
    ) -> Result<String, CoreError> {
        let req_val = serde_json::to_value(request).map_err(|e| CoreError::Serialization {
            message: format!("failed to serialize ToolRequest for canonical digest: {e}"),
        })?;
        let ctx_val = serde_json::to_value(context).map_err(|e| CoreError::Serialization {
            message: format!("failed to serialize PolicyContext for canonical digest: {e}"),
        })?;

        let input = CanonicalDigestInput {
            schema_version: TRACE_SCHEMA_VERSION,
            request: CanonicalJson::from_value(&req_val),
            context: CanonicalJson::from_value(&ctx_val),
        };

        sha256_canonical_json(&input)
    }

    /// Recomputes the canonical digest from `request` and `context` and checks equality.
    ///
    /// Returns `Ok(false)` if `self.schema_version != TRACE_SCHEMA_VERSION`.
    pub fn verify_digest(&self) -> Result<bool, CoreError> {
        if self.schema_version != TRACE_SCHEMA_VERSION {
            return Ok(false);
        }
        let expected = Self::compute_canonical_digest(&self.request, &self.context)?;
        Ok(self.canonical_digest == expected)
    }
}

/// Execution path taken for a tool request after policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionRoute {
    LocalGuarded,
    ForwardedUpstream,
    NotExecuted,
}

/// Outcome classification recorded after attempting or skipping execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOutcomeKind {
    Succeeded,
    JsonRpcError,
    McpToolError,
    Blocked,
    Timeout,
    Cancelled,
    ChildLost,
    Unknown,
}

/// Immutable post-evaluation execution outcome correlated to an `ExecutionTrace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOutcomeRecord {
    pub schema_version: u32,
    pub timestamp_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub request_id: RequestId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_id: Option<String>,
    pub tool_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub trace_canonical_digest: String,
    pub route: ExecutionRoute,
    pub outcome: ExecutionOutcomeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl ExecutionOutcomeRecord {
    /// Creates a new `ExecutionOutcomeRecord` with [`OUTCOME_SCHEMA_VERSION`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        timestamp_ns: i64,
        session_id: Option<String>,
        request_id: RequestId,
        rpc_id: Option<String>,
        tool_name: impl Into<String>,
        namespace: Option<String>,
        trace_canonical_digest: impl Into<String>,
        route: ExecutionRoute,
        outcome: ExecutionOutcomeKind,
    ) -> Self {
        Self {
            schema_version: OUTCOME_SCHEMA_VERSION,
            timestamp_ns,
            session_id,
            request_id,
            rpc_id,
            tool_name: tool_name.into(),
            namespace,
            trace_canonical_digest: trace_canonical_digest.into(),
            route,
            outcome,
            error_code: None,
            error_message: None,
        }
    }

    #[must_use]
    pub fn with_error(mut self, code: Option<i64>, message: Option<String>) -> Self {
        self.error_code = code;
        self.error_message = message;
        self
    }
}
