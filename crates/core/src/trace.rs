use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::decision::{PolicyDecision, RuleHit};
use crate::error::CoreError;
use crate::request::{PolicyContext, ToolRequest};

/// Current schema version for `ExecutionTrace` and canonical digest computation.
pub const TRACE_SCHEMA_VERSION: u32 = 1;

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

        let canonical_bytes = serde_json::to_vec(&input).map_err(|e| CoreError::Serialization {
            message: format!("failed to encode canonical JSON: {e}"),
        })?;

        let mut hasher = Sha256::new();
        hasher.update(&canonical_bytes);
        Ok(hex::encode(hasher.finalize()))
    }

    /// Recomputes the canonical digest from `request` and `context` and checks equality.
    pub fn verify_digest(&self) -> Result<bool, CoreError> {
        let expected = Self::compute_canonical_digest(&self.request, &self.context)?;
        Ok(self.canonical_digest == expected)
    }
}
