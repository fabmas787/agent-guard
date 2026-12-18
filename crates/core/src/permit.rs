use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::request::RequestId;

pub const MIN_HMAC_KEY_BYTES: usize = 16;
const APPROVAL_MAC_DOMAIN: &[u8] = b"agent-guard.approval.v1";

/// Pure safe-Rust RFC 2104 HMAC-SHA256.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        for (dst, &src) in key_block.iter_mut().zip(digest.iter()) {
            *dst = src;
        }
    } else {
        for (dst, &src) in key_block.iter_mut().zip(key.iter()) {
            *dst = src;
        }
    }

    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for (dst, &k) in ipad.iter_mut().zip(key_block.iter()) {
        *dst = k ^ 0x36;
    }
    for (dst, &k) in opad.iter_mut().zip(key_block.iter()) {
        *dst = k ^ 0x5c;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    for (dst, &src) in out.iter_mut().zip(outer_hash.iter()) {
        *dst = src;
    }
    out
}

/// Constant-time byte-slice comparison for fixed-length MACs and tokens.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Unforgeable affine capability token required by every `GuardedExecutor`.
#[derive(Debug, PartialEq, Eq)]
pub struct ExecutionPermit {
    request_id: RequestId,
    canonical_digest: String,
    issued_at_ns: i64,
    approved_by: Option<String>,
    _private: (),
}

impl ExecutionPermit {
    #[must_use]
    pub(crate) const fn new(
        request_id: RequestId,
        canonical_digest: String,
        issued_at_ns: i64,
        approved_by: Option<String>,
    ) -> Self {
        Self {
            request_id,
            canonical_digest,
            issued_at_ns,
            approved_by,
            _private: (),
        }
    }

    #[must_use]
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    #[must_use]
    pub fn canonical_digest(&self) -> &str {
        &self.canonical_digest
    }

    #[must_use]
    pub const fn issued_at_ns(&self) -> i64 {
        self.issued_at_ns
    }

    #[must_use]
    pub fn approved_by(&self) -> Option<&str> {
        self.approved_by.as_deref()
    }
}

/// Cryptographically bound one-use challenge emitted when a policy returns `RequireApproval`.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ApprovalChallenge {
    challenge_id: String,
    request_id: RequestId,
    tool_name: String,
    arguments: serde_json::Value,
    canonical_digest: String,
    ruleset_digest: String,
    reason: String,
    issued_at_ns: i64,
    #[serde(skip)]
    _private: (),
}

impl ApprovalChallenge {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub(crate) const fn new(
        challenge_id: String,
        request_id: RequestId,
        tool_name: String,
        arguments: serde_json::Value,
        canonical_digest: String,
        ruleset_digest: String,
        reason: String,
        issued_at_ns: i64,
    ) -> Self {
        Self {
            challenge_id,
            request_id,
            tool_name,
            arguments,
            canonical_digest,
            ruleset_digest,
            reason,
            issued_at_ns,
            _private: (),
        }
    }

    #[must_use]
    pub fn challenge_id(&self) -> &str {
        &self.challenge_id
    }

    #[must_use]
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    #[must_use]
    pub const fn arguments(&self) -> &serde_json::Value {
        &self.arguments
    }

    #[must_use]
    pub fn canonical_digest(&self) -> &str {
        &self.canonical_digest
    }

    #[must_use]
    pub fn ruleset_digest(&self) -> &str {
        &self.ruleset_digest
    }

    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    #[must_use]
    pub const fn issued_at_ns(&self) -> i64 {
        self.issued_at_ns
    }
}

/// Outcome returned by an `ApprovalProvider`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApprovalOutcome {
    Approved,
    Rejected { reason: String },
}

/// Verifiable approval metadata persisted inside `ExecutionTrace` for deterministic replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalEvidence {
    pub challenge_id: String,
    pub ruleset_digest: String,
    pub approver: String,
    pub issued_at_ns: i64,
    pub decided_at_ns: i64,
    pub signature_hex: String,
}

/// Authenticated approval receipt that can only be constructed via `ApprovalSigner::sign`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalReceipt {
    challenge_id: String,
    request_id: RequestId,
    canonical_digest: String,
    ruleset_digest: String,
    approver: String,
    outcome: ApprovalOutcome,
    issued_at_ns: i64,
    decided_at_ns: i64,
    signature_hex: String,
}

impl ApprovalReceipt {
    #[must_use]
    pub fn challenge_id(&self) -> &str {
        &self.challenge_id
    }

    #[must_use]
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    #[must_use]
    pub fn canonical_digest(&self) -> &str {
        &self.canonical_digest
    }

    #[must_use]
    pub fn ruleset_digest(&self) -> &str {
        &self.ruleset_digest
    }

    #[must_use]
    pub fn approver(&self) -> &str {
        &self.approver
    }

    #[must_use]
    pub const fn outcome(&self) -> &ApprovalOutcome {
        &self.outcome
    }

    #[must_use]
    pub const fn issued_at_ns(&self) -> i64 {
        self.issued_at_ns
    }

    #[must_use]
    pub const fn decided_at_ns(&self) -> i64 {
        self.decided_at_ns
    }

    #[must_use]
    pub fn signature_hex(&self) -> &str {
        &self.signature_hex
    }

    #[must_use]
    pub fn to_evidence(&self) -> ApprovalEvidence {
        ApprovalEvidence {
            challenge_id: self.challenge_id.clone(),
            ruleset_digest: self.ruleset_digest.clone(),
            approver: self.approver.clone(),
            issued_at_ns: self.issued_at_ns,
            decided_at_ns: self.decided_at_ns,
            signature_hex: self.signature_hex.clone(),
        }
    }
}

/// Trusted signer held by an `ApprovalProvider` to mint authenticated `ApprovalReceipt`s.
#[derive(Clone)]
pub struct ApprovalSigner {
    key: Vec<u8>,
}

impl fmt::Debug for ApprovalSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApprovalSigner([REDACTED])")
    }
}

/// Verifier held by `PolicyEngine` to authenticate `ApprovalReceipt`s and replay evidence.
#[derive(Clone)]
pub struct ApprovalVerifier {
    key: Vec<u8>,
}

impl fmt::Debug for ApprovalVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApprovalVerifier([REDACTED])")
    }
}

/// Creates a paired `(ApprovalSigner, ApprovalVerifier)` from a shared secret (`>= 16` bytes).
pub fn approval_channel(
    secret: impl AsRef<[u8]>,
) -> Result<(ApprovalSigner, ApprovalVerifier), CoreError> {
    let signer = ApprovalSigner::from_secret(secret.as_ref())?;
    let verifier = ApprovalVerifier::from_secret(secret.as_ref())?;
    Ok((signer, verifier))
}

impl ApprovalSigner {
    pub fn from_secret(secret: impl AsRef<[u8]>) -> Result<Self, CoreError> {
        let bytes = secret.as_ref();
        if bytes.len() < MIN_HMAC_KEY_BYTES {
            return Err(CoreError::ApprovalAuthenticationFailed {
                reason: format!("approval HMAC secret must be at least {MIN_HMAC_KEY_BYTES} bytes"),
            });
        }
        Ok(Self {
            key: bytes.to_vec(),
        })
    }

    pub fn sign(
        &self,
        challenge: &ApprovalChallenge,
        approver: impl Into<String>,
        outcome: ApprovalOutcome,
        decided_at_ns: i64,
    ) -> Result<ApprovalReceipt, CoreError> {
        let approver = approver.into();
        if approver.trim().is_empty() {
            return Err(CoreError::ApprovalRejected {
                request_id: challenge.request_id().to_string(),
                reason: "approver must not be empty".to_owned(),
            });
        }
        if decided_at_ns < challenge.issued_at_ns() {
            return Err(CoreError::ApprovalRejected {
                request_id: challenge.request_id().to_string(),
                reason: "approval receipt timestamp precedes challenge issuance".to_owned(),
            });
        }

        let msg = compute_approval_mac_message(
            challenge.challenge_id(),
            challenge.request_id(),
            challenge.canonical_digest(),
            challenge.ruleset_digest(),
            &approver,
            &outcome,
            challenge.issued_at_ns(),
            decided_at_ns,
        );
        let mac = hmac_sha256(&self.key, &msg);

        Ok(ApprovalReceipt {
            challenge_id: challenge.challenge_id().to_owned(),
            request_id: challenge.request_id().clone(),
            canonical_digest: challenge.canonical_digest().to_owned(),
            ruleset_digest: challenge.ruleset_digest().to_owned(),
            approver,
            outcome,
            issued_at_ns: challenge.issued_at_ns(),
            decided_at_ns,
            signature_hex: hex::encode(mac),
        })
    }
}

impl ApprovalVerifier {
    pub fn from_secret(secret: impl AsRef<[u8]>) -> Result<Self, CoreError> {
        let bytes = secret.as_ref();
        if bytes.len() < MIN_HMAC_KEY_BYTES {
            return Err(CoreError::ApprovalAuthenticationFailed {
                reason: format!("approval HMAC secret must be at least {MIN_HMAC_KEY_BYTES} bytes"),
            });
        }
        Ok(Self {
            key: bytes.to_vec(),
        })
    }

    pub fn verify_receipt(&self, receipt: &ApprovalReceipt) -> Result<(), CoreError> {
        if receipt.approver.trim().is_empty() {
            return Err(CoreError::ApprovalAuthenticationFailed {
                reason: "approver must not be empty".to_owned(),
            });
        }
        let msg = compute_approval_mac_message(
            &receipt.challenge_id,
            &receipt.request_id,
            &receipt.canonical_digest,
            &receipt.ruleset_digest,
            &receipt.approver,
            &receipt.outcome,
            receipt.issued_at_ns,
            receipt.decided_at_ns,
        );
        self.verify_mac_hex(&msg, &receipt.signature_hex)
    }

    pub fn verify_approved_evidence(
        &self,
        request_id: &RequestId,
        canonical_digest: &str,
        evidence: &ApprovalEvidence,
    ) -> Result<(), CoreError> {
        if evidence.approver.trim().is_empty() {
            return Err(CoreError::ApprovalAuthenticationFailed {
                reason: "approval evidence approver must not be empty".to_owned(),
            });
        }
        if evidence.decided_at_ns < evidence.issued_at_ns {
            return Err(CoreError::ApprovalAuthenticationFailed {
                reason: "approval evidence timestamp precedes challenge issuance".to_owned(),
            });
        }
        let msg = compute_approval_mac_message(
            &evidence.challenge_id,
            request_id,
            canonical_digest,
            &evidence.ruleset_digest,
            &evidence.approver,
            &ApprovalOutcome::Approved,
            evidence.issued_at_ns,
            evidence.decided_at_ns,
        );
        self.verify_mac_hex(&msg, &evidence.signature_hex)
    }

    fn verify_mac_hex(&self, msg: &[u8], signature_hex: &str) -> Result<(), CoreError> {
        let provided =
            hex::decode(signature_hex).map_err(|_| CoreError::ApprovalAuthenticationFailed {
                reason: "invalid approval signature hex encoding".to_owned(),
            })?;
        if provided.len() != 32 {
            return Err(CoreError::ApprovalAuthenticationFailed {
                reason: "invalid approval signature length".to_owned(),
            });
        }
        let expected = hmac_sha256(&self.key, msg);
        if !constant_time_eq(&provided, &expected) {
            return Err(CoreError::ApprovalAuthenticationFailed {
                reason: "approval signature verification failed".to_owned(),
            });
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_approval_mac_message(
    challenge_id: &str,
    request_id: &RequestId,
    canonical_digest: &str,
    ruleset_digest: &str,
    approver: &str,
    outcome: &ApprovalOutcome,
    issued_at_ns: i64,
    decided_at_ns: i64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(256);
    msg.extend_from_slice(APPROVAL_MAC_DOMAIN);
    push_len_prefixed(&mut msg, challenge_id.as_bytes());
    push_len_prefixed(&mut msg, request_id.as_str().as_bytes());
    push_len_prefixed(&mut msg, canonical_digest.as_bytes());
    push_len_prefixed(&mut msg, ruleset_digest.as_bytes());
    push_len_prefixed(&mut msg, approver.as_bytes());
    match outcome {
        ApprovalOutcome::Approved => msg.push(1),
        ApprovalOutcome::Rejected { reason } => {
            msg.push(0);
            push_len_prefixed(&mut msg, reason.as_bytes());
        }
    }
    msg.extend_from_slice(&issued_at_ns.to_le_bytes());
    msg.extend_from_slice(&decided_at_ns.to_le_bytes());
    msg
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}
