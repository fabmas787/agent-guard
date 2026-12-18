use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use agent_guard_audit::{RedactionConfig, redact_json_value, redact_secret_text};
use agent_guard_core::{
    ApprovalChallenge, ApprovalOutcome, ApprovalProvider, ApprovalReceipt, ApprovalSigner, Clock,
    CoreError, RequestId, ToolRequest, constant_time_eq,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const DEFAULT_MAX_FINGERPRINT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_PREVIEW_BYTES: usize = 512;
pub const DEFAULT_MAX_PENDING_APPROVALS: usize = 32;
pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_PRECONDITION_CAPACITY: usize = 256;

/// Cryptographic and existence fingerprint of a filesystem path captured at approval time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStateFingerprint {
    pub path: PathBuf,
    pub exists: bool,
    pub len: u64,
    pub sha256_hex: Option<String>,
}

/// Computes a bounded, deterministic `FileStateFingerprint` for `path`.
pub fn compute_file_state_fingerprint(
    path: &Path,
    max_bytes: usize,
) -> anyhow::Result<FileStateFingerprint> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FileStateFingerprint {
                path: path.to_path_buf(),
                exists: false,
                len: 0,
                sha256_hex: None,
            });
        }
        Err(err) => {
            return Err(anyhow::anyhow!(
                "failed to stat `{}` for fingerprint: {err}",
                path.display()
            ));
        }
    };

    if !meta.file_type().is_file() {
        return Ok(FileStateFingerprint {
            path: path.to_path_buf(),
            exists: true,
            len: meta.len(),
            sha256_hex: None,
        });
    }

    let mut file = File::open(path).map_err(|err| {
        anyhow::anyhow!("failed to open `{}` for fingerprint: {err}", path.display())
    })?;
    let mut hasher = Sha256::new();
    let mut remaining = max_bytes;
    let mut buf = [0u8; 8192];
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let Some(slice) = buf.get_mut(..to_read) else {
            break;
        };
        let n = file.read(slice).map_err(|err| {
            anyhow::anyhow!("failed to read `{}` for fingerprint: {err}", path.display())
        })?;
        if n == 0 {
            break;
        }
        if let Some(read_slice) = slice.get(..n) {
            hasher.update(read_slice);
        }
        remaining = remaining.saturating_sub(n);
    }

    Ok(FileStateFingerprint {
        path: path.to_path_buf(),
        exists: true,
        len: meta.len(),
        sha256_hex: Some(hex::encode(hasher.finalize())),
    })
}

/// Redacted, bounded preview of a pending approval challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPreview {
    pub request_id: String,
    pub challenge_id: String,
    pub tool_name: String,
    pub canonical_digest: String,
    pub reason: String,
    pub paths: Vec<String>,
    pub redacted_arguments: Value,
    pub content_preview: Option<String>,
    pub file_preconditions: Vec<FileStateFingerprint>,
    pub state_hash: String,
    pub issued_at_ns: i64,
    pub expires_at_ns: i64,
}

impl ApprovalPreview {
    /// Builds an `ApprovalPreview` from `challenge` with redacted arguments, bounded content
    /// preview, and `file_preconditions`.
    #[must_use]
    pub fn from_challenge(
        challenge: &ApprovalChallenge,
        file_preconditions: Vec<FileStateFingerprint>,
        expires_at_ns: i64,
    ) -> Self {
        let redaction_cfg = RedactionConfig::default();
        let redacted_arguments = redact_json_value(challenge.arguments(), &redaction_cfg);
        let paths = extract_candidate_paths(challenge.arguments());
        let content_preview =
            extract_bounded_content_preview(challenge.arguments(), DEFAULT_MAX_PREVIEW_BYTES);
        let state_hash = compute_state_hash(challenge.canonical_digest(), &file_preconditions);

        Self {
            request_id: challenge.request_id().to_string(),
            challenge_id: challenge.challenge_id().to_owned(),
            tool_name: challenge.tool_name().to_owned(),
            canonical_digest: challenge.canonical_digest().to_owned(),
            reason: redact_secret_text(challenge.reason()),
            paths,
            redacted_arguments,
            content_preview,
            file_preconditions,
            state_hash,
            issued_at_ns: challenge.issued_at_ns(),
            expires_at_ns,
        }
    }
}

fn compute_state_hash(canonical_digest: &str, preconditions: &[FileStateFingerprint]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_digest.as_bytes());
    if let Ok(json_bytes) = serde_json::to_vec(preconditions) {
        hasher.update(json_bytes);
    }
    hex::encode(hasher.finalize())
}

fn extract_candidate_paths(args: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(obj) = args.as_object() else {
        return out;
    };
    for key in [
        "path",
        "source",
        "destination",
        "target",
        "dir",
        "directory",
    ] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            out.push(s.to_owned());
        }
    }
    if let Some(arr) = obj.get("paths").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                out.push(s.to_owned());
            }
        }
    }
    out
}

fn extract_bounded_content_preview(args: &Value, max_bytes: usize) -> Option<String> {
    let obj = args.as_object()?;
    let raw = obj
        .get("content")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| obj.get("edits").and_then(|v| serde_json::to_string(v).ok()))?;
    let scrubbed = redact_secret_text(&raw);
    if scrubbed.len() <= max_bytes {
        return Some(scrubbed);
    }
    let mut cut = max_bytes;
    while cut > 0 && !scrubbed.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    let prefix = scrubbed.get(..cut).unwrap_or("");
    Some(format!("{prefix}...<truncated>"))
}

#[derive(Debug, Default)]
struct PreconditionInner {
    entries: BTreeMap<String, Vec<FileStateFingerprint>>,
    order: VecDeque<String>,
    max_entries: usize,
}

/// Thread-safe bounded store binding approved `RequestId`s to file-state preconditions.
#[derive(Debug, Clone)]
pub struct ApprovalPreconditionStore {
    inner: Arc<Mutex<PreconditionInner>>,
    max_fingerprint_bytes: usize,
}

impl Default for ApprovalPreconditionStore {
    fn default() -> Self {
        Self::new(DEFAULT_PRECONDITION_CAPACITY, DEFAULT_MAX_FINGERPRINT_BYTES)
    }
}

impl ApprovalPreconditionStore {
    #[must_use]
    pub fn new(max_entries: usize, max_fingerprint_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PreconditionInner {
                entries: BTreeMap::new(),
                order: VecDeque::new(),
                max_entries: max_entries.max(1),
            })),
            max_fingerprint_bytes,
        }
    }

    /// Records `preconditions` for `request_id`, evicting the oldest entry if at capacity.
    pub fn record(
        &self,
        request_id: &RequestId,
        preconditions: Vec<FileStateFingerprint>,
    ) -> anyhow::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("approval precondition store lock poisoned"))?;
        let key = request_id.as_str().to_owned();
        while guard.entries.len() >= guard.max_entries {
            if let Some(oldest) = guard.order.pop_front() {
                guard.entries.remove(&oldest);
            } else {
                break;
            }
        }
        guard.order.push_back(key.clone());
        guard.entries.insert(key, preconditions);
        Ok(())
    }

    /// Verifies all recorded file preconditions for `req.request_id` and consumes the entry.
    ///
    /// Fails closed if the store lock is poisoned or if any recorded file changed, was deleted,
    /// or was created concurrently since approval was granted.
    pub fn verify_and_consume(&self, req: &ToolRequest) -> anyhow::Result<()> {
        let preconditions = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("approval precondition store lock poisoned"))?;
            let key = req.id.as_str();
            let removed = guard.entries.remove(key);
            if let Some(pos) = guard.order.iter().rposition(|id| id == key) {
                guard.order.remove(pos);
            }
            removed
        };

        let Some(preconditions) = preconditions else {
            return Ok(());
        };

        for expected in preconditions {
            let current =
                compute_file_state_fingerprint(&expected.path, self.max_fingerprint_bytes)?;
            if current != expected {
                return Err(anyhow::anyhow!(
                    "file state changed since approval for `{}` (expected exists={}, len={}; current exists={}, len={})",
                    expected.path.display(),
                    expected.exists,
                    expected.len,
                    current.exists,
                    current.len,
                ));
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
mod unix_channel {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;

    use super::*;

    #[derive(Debug, Clone)]
    enum PendingDecision {
        Pending,
        Decided {
            approver: String,
            outcome: ApprovalOutcome,
        },
    }

    struct PendingEntry {
        preview: ApprovalPreview,
        decision: PendingDecision,
        deadline: Instant,
    }

    struct BrokerState {
        pending: BTreeMap<String, PendingEntry>,
        order: VecDeque<String>,
        max_pending: usize,
        closed: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(tag = "action", rename_all = "snake_case")]
    enum SocketRequest {
        List {
            token: String,
        },
        Approve {
            token: String,
            request_id: String,
            approver: String,
        },
        Deny {
            token: String,
            request_id: String,
            approver: String,
            reason: Option<String>,
        },
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct SocketResponse {
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pending: Option<Vec<ApprovalPreview>>,
    }

    /// Local Unix domain socket broker for out-of-band operator approvals.
    pub struct LocalSocketApprovalBroker {
        socket_path: PathBuf,
        token_path: PathBuf,
        socket_dev_ino: (u64, u64),
        token_dev_ino: (u64, u64),
        state: Arc<(Mutex<BrokerState>, Condvar)>,
        shutdown: Arc<AtomicBool>,
        accept_thread: Option<JoinHandle<()>>,
        _token_lock_file: File,
    }

    struct StartupCleanupGuard {
        socket: Option<(PathBuf, (u64, u64))>,
        token: Option<(PathBuf, (u64, u64))>,
    }

    impl StartupCleanupGuard {
        const fn new() -> Self {
            Self {
                socket: None,
                token: None,
            }
        }

        fn disarm(&mut self) {
            self.socket = None;
            self.token = None;
        }
    }

    impl Drop for StartupCleanupGuard {
        fn drop(&mut self) {
            if let Some((path, dev_ino)) = self.socket.take()
                && let Ok(meta) = fs::symlink_metadata(&path)
                && (meta.dev(), meta.ino()) == dev_ino
            {
                let _ = fs::remove_file(&path);
            }
            if let Some((path, dev_ino)) = self.token.take()
                && let Ok(meta) = fs::symlink_metadata(&path)
                && (meta.dev(), meta.ino()) == dev_ino
            {
                let _ = fs::remove_file(&path);
            }
        }
    }

    impl LocalSocketApprovalBroker {
        /// Starts a local Unix socket approval broker at `socket_path` with an auth token at `token_path`.
        pub fn start(
            socket_path: impl AsRef<Path>,
            token_path: impl AsRef<Path>,
            max_pending: usize,
        ) -> anyhow::Result<Self> {
            let socket_path = socket_path.as_ref().to_path_buf();
            let token_path = token_path.as_ref().to_path_buf();

            ensure_secure_parent_dir(&socket_path)?;
            ensure_secure_parent_dir(&token_path)?;

            let socket_was_stale = probe_existing_socket(&socket_path)?;
            let mut cleanup = StartupCleanupGuard::new();

            let (mut token_file, token_dev_ino) = reserve_and_lock_token_file(&token_path)?;
            cleanup.token = Some((token_path.clone(), token_dev_ino));

            let auth_token = generate_random_hex_token(32)?;
            token_file.write_all(auth_token.as_bytes())?;
            token_file.sync_all()?;
            token_file.set_permissions(fs::Permissions::from_mode(0o600))?;

            if socket_was_stale {
                fs::remove_file(&socket_path).map_err(|rm_err| {
                    anyhow::anyhow!(
                        "failed to remove stale approval socket `{}`: {rm_err}",
                        socket_path.display()
                    )
                })?;
            }

            let listener = UnixListener::bind(&socket_path).map_err(|err| {
                anyhow::anyhow!(
                    "failed to bind approval socket `{}`: {err}",
                    socket_path.display()
                )
            })?;
            let sock_meta = fs::symlink_metadata(&socket_path)
                .map_err(|err| anyhow::anyhow!("failed to stat approval socket: {err}"))?;
            let owner_uid = sock_meta.uid();
            let socket_dev_ino = (sock_meta.dev(), sock_meta.ino());
            cleanup.socket = Some((socket_path.clone(), socket_dev_ino));

            fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).map_err(
                |err| {
                    anyhow::anyhow!(
                        "failed to chmod 0600 on approval socket `{}`: {err}",
                        socket_path.display()
                    )
                },
            )?;
            listener.set_nonblocking(true).map_err(|err| {
                anyhow::anyhow!("failed to set approval socket nonblocking: {err}")
            })?;

            let state = Arc::new((
                Mutex::new(BrokerState {
                    pending: BTreeMap::new(),
                    order: VecDeque::new(),
                    max_pending: max_pending.max(1),
                    closed: false,
                }),
                Condvar::new(),
            ));
            let shutdown = Arc::new(AtomicBool::new(false));

            let state_clone = Arc::clone(&state);
            let shutdown_clone = Arc::clone(&shutdown);
            let token_clone = auth_token;
            let accept_thread = std::thread::Builder::new()
                .name("agent-guard-approval-broker".to_owned())
                .spawn(move || {
                    run_accept_loop(
                        listener,
                        owner_uid,
                        &token_clone,
                        &state_clone,
                        &shutdown_clone,
                    );
                })
                .map_err(|err| anyhow::anyhow!("failed to spawn approval broker thread: {err}"))?;

            cleanup.disarm();

            Ok(Self {
                socket_path,
                token_path,
                socket_dev_ino,
                token_dev_ino,
                state,
                shutdown,
                accept_thread: Some(accept_thread),
                _token_lock_file: token_file,
            })
        }

        #[must_use]
        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        #[must_use]
        pub fn token_path(&self) -> &Path {
            &self.token_path
        }

        /// Signals the broker to stop accepting new connections and immediately
        /// rejects all pending approval requests fail-closed. File cleanup remains
        /// inode-verified inside `Drop`.
        pub fn shutdown(&self) {
            self.shutdown.store(true, Ordering::SeqCst);
            let (lock, cvar) = &*self.state;
            if let Ok(mut guard) = lock.lock() {
                guard.closed = true;
                cvar.notify_all();
            }
        }

        /// Cancels a pending approval by `request_id`, returning `true` if one was waiting.
        pub fn cancel_by_request_id(&self, request_id: &RequestId) -> bool {
            let (lock, cvar) = &*self.state;
            let Ok(mut guard) = lock.lock() else {
                return false;
            };
            let key = request_id.as_str();
            let Some(entry) = guard.pending.get_mut(key) else {
                return false;
            };
            if matches!(entry.decision, PendingDecision::Pending) {
                entry.decision = PendingDecision::Decided {
                    approver: "system".to_owned(),
                    outcome: ApprovalOutcome::Rejected {
                        reason: "approval request cancelled".to_owned(),
                    },
                };
                cvar.notify_all();
                return true;
            }
            false
        }

        /// Enqueues a challenge, waits up to `timeout` for a single-use decision, and returns
        /// `(approver, outcome)`. Always fails closed on queue full, timeout, or broker shutdown.
        fn wait_for_decision(
            &self,
            preview: ApprovalPreview,
            timeout: Duration,
        ) -> (String, ApprovalOutcome) {
            let request_id = preview.request_id.clone();
            let deadline = Instant::now() + timeout;
            let (lock, cvar) = &*self.state;
            let Ok(mut guard) = lock.lock() else {
                return (
                    "broker".to_owned(),
                    ApprovalOutcome::Rejected {
                        reason: "approval broker lock poisoned (fail-closed)".to_owned(),
                    },
                );
            };

            if guard.closed {
                return (
                    "broker".to_owned(),
                    ApprovalOutcome::Rejected {
                        reason: "approval broker is closed (fail-closed)".to_owned(),
                    },
                );
            }

            if guard.pending.len() >= guard.max_pending {
                return (
                    "broker".to_owned(),
                    ApprovalOutcome::Rejected {
                        reason: "approval queue full (fail-closed)".to_owned(),
                    },
                );
            }

            guard.order.push_back(request_id.clone());
            guard.pending.insert(
                request_id.clone(),
                PendingEntry {
                    preview,
                    decision: PendingDecision::Pending,
                    deadline,
                },
            );

            loop {
                if let Some(entry) = guard.pending.get(&request_id)
                    && let PendingDecision::Decided { approver, outcome } = &entry.decision
                {
                    let result = (approver.clone(), outcome.clone());
                    remove_pending(&mut guard, &request_id);
                    return result;
                }

                if guard.closed {
                    remove_pending(&mut guard, &request_id);
                    return (
                        "broker".to_owned(),
                        ApprovalOutcome::Rejected {
                            reason: "approval broker shut down (fail-closed)".to_owned(),
                        },
                    );
                }

                let now = Instant::now();
                if now >= deadline {
                    remove_pending(&mut guard, &request_id);
                    return (
                        "broker".to_owned(),
                        ApprovalOutcome::Rejected {
                            reason: "approval timed out (fail-closed)".to_owned(),
                        },
                    );
                }

                let wait_dur = deadline.saturating_duration_since(now);
                let Ok((new_guard, _)) = cvar.wait_timeout(guard, wait_dur) else {
                    return (
                        "broker".to_owned(),
                        ApprovalOutcome::Rejected {
                            reason: "approval wait poisoned (fail-closed)".to_owned(),
                        },
                    );
                };
                guard = new_guard;
            }
        }
    }

    impl Drop for LocalSocketApprovalBroker {
        fn drop(&mut self) {
            self.shutdown();
            if let Some(handle) = self.accept_thread.take() {
                let _ = handle.join();
            }
            if let Ok(meta) = fs::symlink_metadata(&self.socket_path)
                && (meta.dev(), meta.ino()) == self.socket_dev_ino
            {
                let _ = fs::remove_file(&self.socket_path);
            }
            if let Ok(meta) = fs::symlink_metadata(&self.token_path)
                && (meta.dev(), meta.ino()) == self.token_dev_ino
            {
                let _ = fs::remove_file(&self.token_path);
            }
        }
    }

    fn remove_pending(state: &mut BrokerState, request_id: &str) {
        state.pending.remove(request_id);
        if let Some(pos) = state.order.iter().rposition(|id| id == request_id) {
            state.order.remove(pos);
        }
    }

    fn run_accept_loop(
        listener: UnixListener,
        owner_uid: u32,
        auth_token: &str,
        state: &Arc<(Mutex<BrokerState>, Condvar)>,
        shutdown: &AtomicBool,
    ) {
        while !shutdown.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = handle_client(stream, owner_uid, auth_token, state);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> anyhow::Result<bool> {
        let std_clone = stream.try_clone()?;
        std_clone.set_nonblocking(true)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        let peer_uid = rt.block_on(async {
            let tokio_stream = tokio::net::UnixStream::from_std(std_clone)?;
            let cred = tokio_stream.peer_cred()?;
            Ok::<u32, std::io::Error>(cred.uid())
        })?;
        Ok(peer_uid == expected_uid)
    }

    fn handle_client(
        stream: UnixStream,
        owner_uid: u32,
        auth_token: &str,
        state: &Arc<(Mutex<BrokerState>, Condvar)>,
    ) -> anyhow::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;

        if !verify_peer_uid(&stream, owner_uid)? {
            write_socket_response(
                &stream,
                &SocketResponse {
                    ok: false,
                    error: Some("unauthorized peer uid".to_owned()),
                    pending: None,
                },
            )?;
            return Ok(());
        }

        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(());
        }

        let req: SocketRequest = match serde_json::from_str(line.trim()) {
            Ok(r) => r,
            Err(err) => {
                write_socket_response(
                    &stream,
                    &SocketResponse {
                        ok: false,
                        error: Some(format!("invalid request: {err}")),
                        pending: None,
                    },
                )?;
                return Ok(());
            }
        };

        let token = match &req {
            SocketRequest::List { token }
            | SocketRequest::Approve { token, .. }
            | SocketRequest::Deny { token, .. } => token,
        };
        if !constant_time_eq(token.as_bytes(), auth_token.as_bytes()) {
            write_socket_response(
                &stream,
                &SocketResponse {
                    ok: false,
                    error: Some("unauthorized token".to_owned()),
                    pending: None,
                },
            )?;
            return Ok(());
        }

        let resp = process_socket_request(req, state);
        write_socket_response(&stream, &resp)?;
        Ok(())
    }

    fn process_socket_request(
        req: SocketRequest,
        state: &Arc<(Mutex<BrokerState>, Condvar)>,
    ) -> SocketResponse {
        let (lock, cvar) = &**state;
        let Ok(mut guard) = lock.lock() else {
            return SocketResponse {
                ok: false,
                error: Some("broker state lock poisoned".to_owned()),
                pending: None,
            };
        };

        let now = Instant::now();
        let expired: Vec<String> = guard
            .pending
            .iter()
            .filter(|(_, entry)| entry.deadline <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(entry) = guard.pending.get_mut(&id) {
                entry.decision = PendingDecision::Decided {
                    approver: "broker".to_owned(),
                    outcome: ApprovalOutcome::Rejected {
                        reason: "approval timed out (fail-closed)".to_owned(),
                    },
                };
            }
        }
        cvar.notify_all();

        match req {
            SocketRequest::List { .. } => {
                let items: Vec<ApprovalPreview> = guard
                    .order
                    .iter()
                    .filter_map(|id| guard.pending.get(id))
                    .filter(|entry| matches!(entry.decision, PendingDecision::Pending))
                    .map(|entry| entry.preview.clone())
                    .collect();
                SocketResponse {
                    ok: true,
                    error: None,
                    pending: Some(items),
                }
            }
            SocketRequest::Approve {
                request_id,
                approver,
                ..
            } => {
                let Some(entry) = guard.pending.get_mut(&request_id) else {
                    return SocketResponse {
                        ok: false,
                        error: Some(format!("pending approval `{request_id}` not found")),
                        pending: None,
                    };
                };
                if !matches!(entry.decision, PendingDecision::Pending) {
                    return SocketResponse {
                        ok: false,
                        error: Some(format!("approval `{request_id}` already decided")),
                        pending: None,
                    };
                }
                entry.decision = PendingDecision::Decided {
                    approver,
                    outcome: ApprovalOutcome::Approved,
                };
                cvar.notify_all();
                SocketResponse {
                    ok: true,
                    error: None,
                    pending: None,
                }
            }
            SocketRequest::Deny {
                request_id,
                approver,
                reason,
                ..
            } => {
                let Some(entry) = guard.pending.get_mut(&request_id) else {
                    return SocketResponse {
                        ok: false,
                        error: Some(format!("pending approval `{request_id}` not found")),
                        pending: None,
                    };
                };
                if !matches!(entry.decision, PendingDecision::Pending) {
                    return SocketResponse {
                        ok: false,
                        error: Some(format!("approval `{request_id}` already decided")),
                        pending: None,
                    };
                }
                entry.decision = PendingDecision::Decided {
                    approver,
                    outcome: ApprovalOutcome::Rejected {
                        reason: reason.unwrap_or_else(|| "operator denied approval".to_owned()),
                    },
                };
                cvar.notify_all();
                SocketResponse {
                    ok: true,
                    error: None,
                    pending: None,
                }
            }
        }
    }

    fn write_socket_response(stream: &UnixStream, resp: &SocketResponse) -> anyhow::Result<()> {
        let mut writer = stream;
        let encoded = serde_json::to_string(resp)?;
        writer.write_all(encoded.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        Ok(())
    }

    fn ensure_secure_parent_dir(path: &Path) -> anyhow::Result<()> {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        if parent.as_os_str().is_empty() || parent.exists() {
            return Ok(());
        }
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    fn probe_existing_socket(socket_path: &Path) -> anyhow::Result<bool> {
        match fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    anyhow::bail!("refusing symlink at `{}`", socket_path.display());
                }
                if !meta.file_type().is_socket() {
                    anyhow::bail!(
                        "refusing to overwrite non-socket file at --approval-socket `{}`",
                        socket_path.display()
                    );
                }
                match UnixStream::connect(socket_path) {
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                        ) =>
                    {
                        Ok(true)
                    }
                    Ok(_) | Err(_) => {
                        anyhow::bail!(
                            "approval socket is already in use by an active proxy instance; configure a distinct --approval-socket per client"
                        );
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(anyhow::anyhow!(
                "failed to stat approval socket `{}`: {err}",
                socket_path.display()
            )),
        }
    }

    fn reserve_and_lock_token_file(token_path: &Path) -> anyhow::Result<(File, (u64, u64))> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);

        match opts.open(token_path) {
            Ok(file) => {
                if let Err(err) = file.try_lock() {
                    let _ = fs::remove_file(token_path);
                    return Err(anyhow::anyhow!(
                        "failed to lock newly created approval token file `{}`: {err}",
                        token_path.display()
                    ));
                }
                let meta = file.metadata()?;
                Ok((file, (meta.dev(), meta.ino())))
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(token_path).map_err(|stat_err| {
                    anyhow::anyhow!(
                        "failed to stat approval token file `{}`: {stat_err}",
                        token_path.display()
                    )
                })?;
                if meta.file_type().is_symlink() {
                    anyhow::bail!("refusing symlink at `{}`", token_path.display());
                }
                if !meta.file_type().is_file() {
                    anyhow::bail!(
                        "refusing to overwrite non-regular file at --approval-token-file `{}`",
                        token_path.display()
                    );
                }

                let probe = File::open(token_path).map_err(|open_err| {
                    anyhow::anyhow!(
                        "failed to inspect approval token file `{}`: {open_err}",
                        token_path.display()
                    )
                })?;
                match probe.try_lock() {
                    Err(std::fs::TryLockError::WouldBlock) => {
                        anyhow::bail!(
                            "approval token file `{}` is already in use by an active proxy instance; configure a distinct --approval-token-file per client",
                            token_path.display()
                        );
                    }
                    Err(lock_err) => {
                        anyhow::bail!(
                            "failed to probe lock on approval token file `{}`: {lock_err}",
                            token_path.display()
                        );
                    }
                    Ok(()) => {}
                }
                drop(probe);

                anyhow::bail!(
                    "refusing to overwrite existing file at --approval-token-file `{}`; remove the stale token file manually or configure a distinct path",
                    token_path.display()
                );
            }
            Err(err) => Err(anyhow::anyhow!(
                "failed to create approval token file `{}`: {err}",
                token_path.display()
            )),
        }
    }

    fn refuse_symlink(path: &Path) -> anyhow::Result<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                Err(anyhow::anyhow!("refusing symlink at `{}`", path.display()))
            }
            Ok(_) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    fn generate_random_hex_token(num_bytes: usize) -> anyhow::Result<String> {
        let mut file = File::open("/dev/urandom")?;
        let mut buf = vec![0u8; num_bytes];
        file.read_exact(&mut buf)?;
        Ok(hex::encode(buf))
    }

    /// `ApprovalProvider` backed by `LocalSocketApprovalBroker` with file-state precondition binding.
    pub struct LocalSocketApprovalProvider {
        broker: Arc<LocalSocketApprovalBroker>,
        signer: ApprovalSigner,
        timeout: Duration,
        preconditions: Option<ApprovalPreconditionStore>,
        max_fingerprint_bytes: usize,
    }

    impl LocalSocketApprovalProvider {
        #[must_use]
        pub fn new(broker: Arc<LocalSocketApprovalBroker>, signer: ApprovalSigner) -> Self {
            Self {
                broker,
                signer,
                timeout: DEFAULT_APPROVAL_TIMEOUT,
                preconditions: None,
                max_fingerprint_bytes: DEFAULT_MAX_FINGERPRINT_BYTES,
            }
        }

        #[must_use]
        pub const fn with_timeout(mut self, timeout: Duration) -> Self {
            self.timeout = timeout;
            self
        }

        #[must_use]
        pub fn with_precondition_store(mut self, store: ApprovalPreconditionStore) -> Self {
            self.preconditions = Some(store);
            self
        }
    }

    impl ApprovalProvider for LocalSocketApprovalProvider {
        fn request_approval(
            &self,
            challenge: &ApprovalChallenge,
            clock: &dyn Clock,
        ) -> Result<ApprovalReceipt, CoreError> {
            let mut file_preconditions = Vec::new();
            for raw_path in extract_candidate_paths(challenge.arguments()) {
                let fp = compute_file_state_fingerprint(
                    Path::new(&raw_path),
                    self.max_fingerprint_bytes,
                )
                .map_err(|err| CoreError::ApprovalRejected {
                    request_id: challenge.request_id().to_string(),
                    reason: format!("failed to capture file precondition: {err}"),
                })?;
                file_preconditions.push(fp);
            }

            let timeout_ns = i64::try_from(self.timeout.as_nanos()).unwrap_or(i64::MAX);
            let expires_at_ns = challenge.issued_at_ns().saturating_add(timeout_ns);
            let preview = ApprovalPreview::from_challenge(
                challenge,
                file_preconditions.clone(),
                expires_at_ns,
            );

            let (approver, outcome) = self.broker.wait_for_decision(preview, self.timeout);
            if matches!(outcome, ApprovalOutcome::Approved)
                && let Some(store) = &self.preconditions
            {
                store
                    .record(challenge.request_id(), file_preconditions)
                    .map_err(|err| CoreError::ApprovalRejected {
                        request_id: challenge.request_id().to_string(),
                        reason: format!("failed to record file preconditions: {err}"),
                    })?;
            }

            self.signer
                .sign(challenge, &approver, outcome, clock.now_ns())
        }
    }

    /// Client for `agent-guard approvals` CLI commands communicating with `LocalSocketApprovalBroker`.
    #[derive(Debug, Clone)]
    pub struct ApprovalSocketClient {
        socket_path: PathBuf,
        token_path: PathBuf,
    }

    impl ApprovalSocketClient {
        #[must_use]
        pub fn new(socket_path: impl Into<PathBuf>, token_path: impl Into<PathBuf>) -> Self {
            Self {
                socket_path: socket_path.into(),
                token_path: token_path.into(),
            }
        }

        pub fn list(&self) -> anyhow::Result<Vec<ApprovalPreview>> {
            let token = self.read_token()?;
            let payload = serde_json::json!({
                "action": "list",
                "token": token,
            });
            let resp = self.send_request(&payload)?;
            Ok(resp.pending.unwrap_or_default())
        }

        pub fn approve(&self, request_id: &str, approver: &str) -> anyhow::Result<()> {
            let token = self.read_token()?;
            let payload = serde_json::json!({
                "action": "approve",
                "token": token,
                "request_id": request_id,
                "approver": approver,
            });
            let _ = self.send_request(&payload)?;
            Ok(())
        }

        pub fn deny(
            &self,
            request_id: &str,
            approver: &str,
            reason: Option<&str>,
        ) -> anyhow::Result<()> {
            let token = self.read_token()?;
            let payload = serde_json::json!({
                "action": "deny",
                "token": token,
                "request_id": request_id,
                "approver": approver,
                "reason": reason,
            });
            let _ = self.send_request(&payload)?;
            Ok(())
        }

        fn read_token(&self) -> anyhow::Result<String> {
            refuse_symlink(&self.token_path)?;
            let raw = fs::read_to_string(&self.token_path)?;
            Ok(raw.trim().to_owned())
        }

        fn send_request(&self, payload: &Value) -> anyhow::Result<SocketResponse> {
            refuse_symlink(&self.socket_path)?;
            let mut stream = UnixStream::connect(&self.socket_path)?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            let line = serde_json::to_string(payload)?;
            stream.write_all(line.as_bytes())?;
            stream.write_all(b"\n")?;
            stream.flush()?;

            let mut reader = BufReader::new(stream);
            let mut resp_line = String::new();
            let n = reader.read_line(&mut resp_line)?;
            if n == 0 {
                anyhow::bail!("approval broker closed connection without response");
            }
            let resp: SocketResponse = serde_json::from_str(resp_line.trim())?;
            if !resp.ok {
                anyhow::bail!(
                    "{}",
                    resp.error
                        .unwrap_or_else(|| "approval broker rejected request".to_owned())
                );
            }
            Ok(resp)
        }
    }
}

#[cfg(unix)]
pub use unix_channel::{
    ApprovalSocketClient, LocalSocketApprovalBroker, LocalSocketApprovalProvider,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use agent_guard_core::{
        ActorContext, ApprovalOutcome, ApprovalProvider, ApprovalSigner, ApprovalVerifier,
        EvaluationStrategy, FixedClock, PolicyContext, PolicyEngine, PolicyRule, RequestId,
        RuleVerdict, ToolRequest,
    };
    use serde_json::json;

    use super::{
        ApprovalPreconditionStore, ApprovalPreview, DEFAULT_MAX_FINGERPRINT_BYTES,
        compute_file_state_fingerprint,
    };

    struct SocketCleanup(Vec<PathBuf>);
    impl Drop for SocketCleanup {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }

    struct RequireApprovalRule;
    impl PolicyRule for RequireApprovalRule {
        fn id(&self) -> &'static str {
            "req_app"
        }
        fn evaluate(
            &self,
            _req: &ToolRequest,
            _ctx: &PolicyContext,
            _clock: &dyn agent_guard_core::Clock,
        ) -> Result<RuleVerdict, agent_guard_core::CoreError> {
            Ok(RuleVerdict::RequireApproval {
                reason: "approval needed".to_owned(),
            })
        }
    }

    #[test]
    fn precondition_store_detects_concurrent_modification_and_creation()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("note.txt");
        let missing = dir.path().join("new.txt");
        fs::write(&target, b"hello")?;

        let fp_existing = compute_file_state_fingerprint(&target, DEFAULT_MAX_FINGERPRINT_BYTES)?;
        let fp_missing = compute_file_state_fingerprint(&missing, DEFAULT_MAX_FINGERPRINT_BYTES)?;
        assert!(fp_existing.exists);
        assert!(!fp_missing.exists);

        let store = ApprovalPreconditionStore::default();
        let req_id = RequestId::new("req-1");
        store.record(&req_id, vec![fp_existing.clone(), fp_missing.clone()])?;

        // Modify target concurrently -> must fail closed.
        fs::write(&target, b"tampered")?;
        let req = ToolRequest::new(
            req_id,
            "write_file",
            json!({ "path": target }),
            ActorContext::new("agent-1"),
        );
        assert!(store.verify_and_consume(&req).is_err());

        // Concurrent creation of previously missing file -> must fail closed.
        let req_id_2 = RequestId::new("req-2");
        store.record(&req_id_2, vec![fp_missing])?;
        fs::write(&missing, b"created")?;
        let req2 = ToolRequest::new(
            req_id_2,
            "write_file",
            json!({ "path": missing }),
            ActorContext::new("agent-1"),
        );
        assert!(store.verify_and_consume(&req2).is_err());

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_broker_lists_approves_single_use_and_times_out_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{ApprovalSocketClient, LocalSocketApprovalBroker, LocalSocketApprovalProvider};

        let pid = std::process::id();
        let sock_path = PathBuf::from(format!("/tmp/ag-{pid}-1.sock"));
        let tok_path = PathBuf::from(format!("/tmp/ag-{pid}-1.tok"));
        let _cleanup = SocketCleanup(vec![sock_path.clone(), tok_path.clone()]);

        let broker = Arc::new(LocalSocketApprovalBroker::start(&sock_path, &tok_path, 8)?);
        let key = b"0123456789abcdef0123456789abcdef".to_vec();
        let signer = ApprovalSigner::from_secret(&key)?;
        let verifier = ApprovalVerifier::from_secret(&key)?;
        let preconditions = ApprovalPreconditionStore::default();

        let provider = Arc::new(
            LocalSocketApprovalProvider::new(Arc::clone(&broker), signer)
                .with_timeout(Duration::from_secs(5))
                .with_precondition_store(preconditions.clone()),
        );

        let engine = PolicyEngine::new(
            vec![Box::new(RequireApprovalRule)],
            EvaluationStrategy::ShortCircuitOnDeny,
        )
        .with_approval_verifier(verifier);

        let dir = tempfile::tempdir()?;
        let file_path = dir.path().join("doc.txt");
        fs::write(&file_path, b"v1")?;

        let clock = FixedClock::new(1_000);
        let req = ToolRequest::new(
            RequestId::new("r-sock-1"),
            "write_file",
            json!({ "path": file_path, "content": "Bearer sk-secret1234567890" }),
            ActorContext::new("agent-1"),
        );
        let ctx = PolicyContext::new("local");
        let outcome = engine.evaluate(&req, &ctx, &clock)?;
        let challenge = outcome
            .approval_challenge
            .ok_or("expected approval challenge")?;

        let preview = ApprovalPreview::from_challenge(&challenge, vec![], 2_000);
        assert!(
            !preview
                .redacted_arguments
                .to_string()
                .contains("sk-secret1234567890")
        );
        assert!(
            !preview
                .content_preview
                .as_deref()
                .unwrap_or("")
                .contains("sk-secret1234567890")
        );

        let provider_clone = Arc::clone(&provider);
        let handle = std::thread::spawn(move || {
            let c = FixedClock::new(1_500);
            provider_clone.request_approval(&challenge, &c)
        });

        let client = ApprovalSocketClient::new(&sock_path, &tok_path);
        let mut pending = Vec::new();
        for _ in 0..50 {
            pending = client.list()?;
            if !pending.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(pending.len(), 1);
        client.approve("r-sock-1", "alice")?;
        // Single-use: second approve must fail.
        assert!(client.approve("r-sock-1", "alice").is_err());

        let receipt = handle.join().map_err(|_| "approval thread panicked")??;
        assert_eq!(receipt.outcome(), &ApprovalOutcome::Approved);
        assert_eq!(receipt.approver(), "alice");
        preconditions.verify_and_consume(&req)?;

        // Timeout case must fail closed with Rejected.
        let signer2 = ApprovalSigner::from_secret(b"0123456789abcdef0123456789abcdef")?;
        let provider_timeout = LocalSocketApprovalProvider::new(Arc::clone(&broker), signer2)
            .with_timeout(Duration::from_millis(80));
        let req_to = ToolRequest::new(
            RequestId::new("r-sock-to"),
            "write_file",
            json!({}),
            ActorContext::new("agent-1"),
        );
        let outcome_to = engine.evaluate(&req_to, &ctx, &clock)?;
        let challenge_to = outcome_to
            .approval_challenge
            .ok_or("expected challenge for timeout")?;
        let receipt_to = provider_timeout.request_approval(&challenge_to, &clock)?;
        assert!(matches!(
            receipt_to.outcome(),
            ApprovalOutcome::Rejected { .. }
        ));

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn active_socket_refused_without_disrupting_owner_and_regular_file_protected()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{ApprovalSocketClient, LocalSocketApprovalBroker, LocalSocketApprovalProvider};

        let pid = std::process::id();
        let sock_path = PathBuf::from(format!("/tmp/ag-{pid}-iso1.sock"));
        let tok_path = PathBuf::from(format!("/tmp/ag-{pid}-iso1.tok"));
        let regular_path = PathBuf::from(format!("/tmp/ag-{pid}-reg.txt"));
        let tok2_path = PathBuf::from(format!("/tmp/ag-{pid}-iso2.tok"));
        let _cleanup = SocketCleanup(vec![
            sock_path.clone(),
            tok_path.clone(),
            regular_path.clone(),
            tok2_path.clone(),
        ]);

        let broker = Arc::new(LocalSocketApprovalBroker::start(&sock_path, &tok_path, 8)?);

        // Second broker on active socket must fail without removing/disrupting first broker's socket or token.
        let second = LocalSocketApprovalBroker::start(&sock_path, &tok_path, 8);
        assert!(second.is_err());
        assert!(sock_path.exists());
        assert!(tok_path.exists());

        // First broker still lists and approves normally.
        let key = b"0123456789abcdef0123456789abcdef".to_vec();
        let signer = ApprovalSigner::from_secret(&key)?;
        let verifier = ApprovalVerifier::from_secret(&key)?;
        let provider = Arc::new(
            LocalSocketApprovalProvider::new(Arc::clone(&broker), signer)
                .with_timeout(Duration::from_secs(5)),
        );
        let engine = PolicyEngine::new(
            vec![Box::new(RequireApprovalRule)],
            EvaluationStrategy::ShortCircuitOnDeny,
        )
        .with_approval_verifier(verifier);
        let clock = FixedClock::new(100);
        let ctx = PolicyContext::new("local");
        let req = ToolRequest::new(
            RequestId::new("r-iso-1"),
            "write_file",
            json!({}),
            ActorContext::new("a1"),
        );
        let outcome = engine.evaluate(&req, &ctx, &clock)?;
        let challenge = outcome.approval_challenge.ok_or("expected challenge")?;
        let handle = std::thread::spawn(move || provider.request_approval(&challenge, &clock));

        let client = ApprovalSocketClient::new(&sock_path, &tok_path);
        let mut pending = Vec::new();
        for _ in 0..50 {
            pending = client.list()?;
            if !pending.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(pending.len(), 1);
        client.approve("r-iso-1", "bob")?;
        let receipt = handle.join().map_err(|_| "thread panicked")??;
        assert_eq!(receipt.outcome(), &ApprovalOutcome::Approved);

        // Broker on existing regular file must fail WITHOUT deleting that file.
        fs::write(&regular_path, b"important-data")?;
        let reg_res = LocalSocketApprovalBroker::start(&regular_path, &tok2_path, 8);
        assert!(reg_res.is_err());
        assert_eq!(fs::read(&regular_path)?, b"important-data");

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_brokers_isolate_and_stale_socket_recovers()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::net::UnixListener;

        use super::{ApprovalSocketClient, LocalSocketApprovalBroker};

        let pid = std::process::id();
        let sock_a = PathBuf::from(format!("/tmp/ag-{pid}-a.sock"));
        let tok_a = PathBuf::from(format!("/tmp/ag-{pid}-a.tok"));
        let sock_b = PathBuf::from(format!("/tmp/ag-{pid}-b.sock"));
        let tok_b = PathBuf::from(format!("/tmp/ag-{pid}-b.tok"));
        let stale_sock = PathBuf::from(format!("/tmp/ag-{pid}-stale.sock"));
        let stale_tok = PathBuf::from(format!("/tmp/ag-{pid}-stale.tok"));
        let _cleanup = SocketCleanup(vec![
            sock_a.clone(),
            tok_a.clone(),
            sock_b.clone(),
            tok_b.clone(),
            stale_sock.clone(),
            stale_tok.clone(),
        ]);

        let broker_a = LocalSocketApprovalBroker::start(&sock_a, &tok_a, 4)?;
        let broker_b = LocalSocketApprovalBroker::start(&sock_b, &tok_b, 4)?;
        let client_a = ApprovalSocketClient::new(&sock_a, &tok_a);
        let client_b = ApprovalSocketClient::new(&sock_b, &tok_b);
        assert!(client_a.list()?.is_empty());
        assert!(client_b.list()?.is_empty());

        drop(broker_a);
        assert!(!sock_a.exists());
        assert!(!tok_a.exists());
        assert!(sock_b.exists());
        assert!(tok_b.exists());
        assert!(client_b.list()?.is_empty());
        drop(broker_b);
        assert!(!sock_b.exists());
        assert!(!tok_b.exists());

        // Stale dead socket recovery: bind a raw listener and drop it so socket file remains.
        {
            let _dead_listener = UnixListener::bind(&stale_sock)?;
        }
        assert!(stale_sock.exists());
        // Stale dead socket + foreign regular file at token_path must fail without deleting or modifying it.
        fs::write(&stale_tok, b"foreign-not-a-64-hex-token")?;
        assert!(LocalSocketApprovalBroker::start(&stale_sock, &stale_tok, 4).is_err());
        assert_eq!(fs::read(&stale_tok)?, b"foreign-not-a-64-hex-token");
        // Stale dead socket + synthetic SHA-256 checksum (0o600, 64 lowercase hex chars) must also
        // be refused and left untouched (no heuristic overwriting).
        let fake_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        fs::write(&stale_tok, fake_sha256)?;
        fs::set_permissions(
            &stale_tok,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )?;
        assert!(LocalSocketApprovalBroker::start(&stale_sock, &stale_tok, 4).is_err());
        assert!(stale_tok.exists());
        assert_eq!(fs::read_to_string(&stale_tok)?, fake_sha256);
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&stale_tok)?.permissions())
                & 0o777,
            0o600
        );
        // Stale dead socket + absent token file recovers cleanly.
        fs::remove_file(&stale_tok)?;
        let recovered = LocalSocketApprovalBroker::start(&stale_sock, &stale_tok, 4)?;
        let client_stale = ApprovalSocketClient::new(&stale_sock, &stale_tok);
        assert!(client_stale.list()?.is_empty());
        drop(recovered);

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_foreign_sha256_checksum_token_with_absent_or_stale_socket()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{UnixListener, UnixStream};

        use super::LocalSocketApprovalBroker;

        let pid = std::process::id();
        let absent_sock = PathBuf::from(format!("/tmp/ag-{pid}-sha-absent.sock"));
        let stale_sock = PathBuf::from(format!("/tmp/ag-{pid}-sha-stale.sock"));
        let tok_text = PathBuf::from(format!("/tmp/ag-{pid}-sha-text.txt"));
        let tok_sha = PathBuf::from(format!("/tmp/ag-{pid}-sha.sum"));
        let _cleanup = SocketCleanup(vec![
            absent_sock.clone(),
            stale_sock.clone(),
            tok_text.clone(),
            tok_sha.clone(),
        ]);

        let fake_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        fs::write(&tok_sha, fake_sha256)?;
        fs::set_permissions(&tok_sha, fs::Permissions::from_mode(0o600))?;

        // 1. Socket absent + 64-hex 0o600 checksum file -> refuse, preserve file, no socket created.
        assert!(LocalSocketApprovalBroker::start(&absent_sock, &tok_sha, 4).is_err());
        assert!(!absent_sock.exists());
        assert!(tok_sha.exists());
        assert_eq!(fs::read_to_string(&tok_sha)?, fake_sha256);
        assert_eq!(fs::metadata(&tok_sha)?.permissions().mode() & 0o777, 0o600);

        // Create a confirmed dead stale socket (bound then dropped).
        {
            let _dead_listener = UnixListener::bind(&stale_sock)?;
        }
        assert!(stale_sock.exists());

        // 2. Stale dead socket + ordinary text file -> refuse, preserve file, no active socket.
        fs::write(&tok_text, b"ordinary-user-notes\n")?;
        fs::set_permissions(&tok_text, fs::Permissions::from_mode(0o644))?;
        assert!(LocalSocketApprovalBroker::start(&stale_sock, &tok_text, 4).is_err());
        assert!(UnixStream::connect(&stale_sock).is_err());
        assert!(tok_text.exists());
        assert_eq!(fs::read(&tok_text)?, b"ordinary-user-notes\n");
        assert_eq!(fs::metadata(&tok_text)?.permissions().mode() & 0o777, 0o644);

        // 3. Stale dead socket + 64-hex 0o600 checksum file -> refuse, preserve exact bytes, 0o600
        //    permissions, and existence; no active socket left behind.
        assert!(LocalSocketApprovalBroker::start(&stale_sock, &tok_sha, 4).is_err());
        let connect_err = UnixStream::connect(&stale_sock)
            .err()
            .ok_or("expected stale socket to remain inactive")?;
        assert_eq!(connect_err.kind(), std::io::ErrorKind::ConnectionRefused);
        assert!(tok_sha.exists());
        assert_eq!(fs::read_to_string(&tok_sha)?, fake_sha256);
        assert_eq!(fs::metadata(&tok_sha)?.permissions().mode() & 0o777, 0o600);

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn distinct_sockets_sharing_token_file_and_foreign_token_file_protected()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        use super::{ApprovalSocketClient, LocalSocketApprovalBroker, LocalSocketApprovalProvider};

        let pid = std::process::id();
        let sock_a = PathBuf::from(format!("/tmp/ag-{pid}-sh-a.sock"));
        let sock_b = PathBuf::from(format!("/tmp/ag-{pid}-sh-b.sock"));
        let shared_tok = PathBuf::from(format!("/tmp/ag-{pid}-sh.tok"));
        let sock_c = PathBuf::from(format!("/tmp/ag-{pid}-fg-c.sock"));
        let foreign_tok = PathBuf::from(format!("/tmp/ag-{pid}-fg.txt"));
        let _cleanup = SocketCleanup(vec![
            sock_a.clone(),
            sock_b.clone(),
            shared_tok.clone(),
            sock_c.clone(),
            foreign_tok.clone(),
        ]);

        let broker_a = Arc::new(LocalSocketApprovalBroker::start(&sock_a, &shared_tok, 4)?);
        let orig_tok_bytes = fs::read(&shared_tok)?;

        // Second broker with a different socket but the same token file must fail without modifying shared_tok or leaving sock_b.
        let res_b = LocalSocketApprovalBroker::start(&sock_b, &shared_tok, 4);
        assert!(res_b.is_err());
        assert!(!sock_b.exists());
        assert_eq!(fs::read(&shared_tok)?, orig_tok_bytes);

        // Broker A still accepts list + approve normally.
        let key = b"0123456789abcdef0123456789abcdef".to_vec();
        let signer = ApprovalSigner::from_secret(&key)?;
        let verifier = ApprovalVerifier::from_secret(&key)?;
        let provider = Arc::new(
            LocalSocketApprovalProvider::new(Arc::clone(&broker_a), signer)
                .with_timeout(Duration::from_secs(5)),
        );
        let engine = PolicyEngine::new(
            vec![Box::new(RequireApprovalRule)],
            EvaluationStrategy::ShortCircuitOnDeny,
        )
        .with_approval_verifier(verifier);
        let clock = FixedClock::new(100);
        let ctx = PolicyContext::new("local");
        let req = ToolRequest::new(
            RequestId::new("r-sh-1"),
            "write_file",
            json!({}),
            ActorContext::new("a1"),
        );
        let outcome = engine.evaluate(&req, &ctx, &clock)?;
        let challenge = outcome.approval_challenge.ok_or("expected challenge")?;
        let handle = std::thread::spawn(move || provider.request_approval(&challenge, &clock));

        let client_a = ApprovalSocketClient::new(&sock_a, &shared_tok);
        let mut pending = Vec::new();
        for _ in 0..50 {
            pending = client_a.list()?;
            if !pending.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(pending.len(), 1);
        client_a.approve("r-sh-1", "alice")?;
        let receipt = handle.join().map_err(|_| "thread panicked")??;
        assert_eq!(receipt.outcome(), &ApprovalOutcome::Approved);

        // Pre-existing foreign regular file must retain exact content, permissions, and existence, and sock_c must not exist.
        fs::write(&foreign_tok, b"foreign-secret-data")?;
        fs::set_permissions(&foreign_tok, fs::Permissions::from_mode(0o644))?;
        let res_c = LocalSocketApprovalBroker::start(&sock_c, &foreign_tok, 4);
        assert!(res_c.is_err());
        assert!(!sock_c.exists());
        assert_eq!(fs::read(&foreign_tok)?, b"foreign-secret-data");
        assert_eq!(
            fs::metadata(&foreign_tok)?.permissions().mode() & 0o777,
            0o644
        );

        Ok(())
    }
}
