use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

use agent_guard_core::{
    ActorContext, DecisionKind, EvaluationStrategy, FixedClock, PolicyContext, PolicyEngine,
    ReasonCode, RequestId, RuleHit, ToolRequest,
};
use agent_guard_policies::{
    LocalTomlPolicySource, PolicyInspection, ToolPatternMatcher, catalog_tool_looks_path_sensitive,
    is_supported_strict_fs_tool, suggest_replacement,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Severity of a `doctor` diagnostic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorSeverity {
    Info,
    Warning,
    Error,
}

impl fmt::Display for DoctorSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => f.write_str("INFO"),
            Self::Warning => f.write_str("WARNING"),
            Self::Error => f.write_str("ERROR"),
        }
    }
}

/// Single diagnostic finding produced by `run_doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorFinding {
    pub severity: DoctorSeverity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    pub message: String,
    pub suggestion: Option<String>,
}

/// Tool from an upstream catalog that is intentionally blocked/excluded by policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedTool {
    pub name: String,
    pub reason: String,
}

/// Input options for `run_doctor`.
#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub policy_path: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub allowed_roots: Vec<PathBuf>,
    pub external_fs_sandbox: bool,
    pub interactive_approval: bool,
    pub approval_socket: Option<PathBuf>,
    pub hmac_key_file: Option<PathBuf>,
    pub tools_json: Option<String>,
    pub control_files: Vec<PathBuf>,
}

/// Complete diagnostic report returned by `run_doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub policy_path: PathBuf,
    pub total_rules: usize,
    pub findings: Vec<DoctorFinding>,
    pub excluded_tools: Vec<ExcludedTool>,
    pub has_errors: bool,
}

#[derive(Debug, Clone)]
struct CatalogTool {
    name: String,
    input_schema: Option<Value>,
}

/// Runs static and policy-level diagnostics without spawning any child process.
pub fn run_doctor(opts: &DoctorOptions) -> anyhow::Result<DoctorReport> {
    let source = LocalTomlPolicySource::from_file(&opts.policy_path)?;
    let inspection = source.inspect();
    let mut findings = Vec::new();
    let mut excluded_tools = Vec::new();

    check_tool_list_conflicts(&inspection, &mut findings);
    check_approval_channel(opts, &inspection, &mut findings);
    check_ephemeral_hmac_key(opts, &mut findings);
    check_control_files(opts, &source, &inspection, &mut findings);
    check_configured_tool_names(opts, &inspection, &mut findings);

    if let Some(raw_tools) = &opts.tools_json {
        let catalog = parse_tools_catalog(raw_tools)?;
        check_catalog_tools(
            opts,
            &source,
            &inspection,
            &catalog,
            &mut findings,
            &mut excluded_tools,
        )?;
        check_missing_legacy_tools_against_catalog(&inspection, &catalog, &mut findings);
    }

    let findings = merge_findings(findings);

    let has_errors = findings.iter().any(|f| f.severity == DoctorSeverity::Error);

    Ok(DoctorReport {
        policy_path: opts.policy_path.clone(),
        total_rules: inspection.total_rules,
        findings,
        excluded_tools,
        has_errors,
    })
}

/// Formats a `DoctorReport` into a human-readable summary.
#[must_use]
pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "agent-guard doctor report for `{}` ({} rule(s))\n",
        report.policy_path.display(),
        report.total_rules
    ));

    if report.findings.is_empty() {
        out.push_str("  [OK] No issues detected.\n");
    } else {
        for finding in &report.findings {
            let sources_suffix = if finding.sources.is_empty() {
                String::new()
            } else {
                format!(" [sources: {}]", finding.sources.join(", "))
            };
            out.push_str(&format!(
                "  [{}] ({}){} {}\n",
                finding.severity, finding.code, sources_suffix, finding.message
            ));
            if let Some(suggestion) = &finding.suggestion {
                out.push_str(&format!("      suggestion: {suggestion}\n"));
            }
        }
    }

    if !report.excluded_tools.is_empty() {
        out.push_str("  Excluded tools (intentionally blocked by policy):\n");
        for tool in &report.excluded_tools {
            out.push_str(&format!("    - {}: {}\n", tool.name, tool.reason));
        }
    }
    out
}

fn merge_findings(findings: Vec<DoctorFinding>) -> Vec<DoctorFinding> {
    let mut merged: Vec<DoctorFinding> = Vec::with_capacity(findings.len());
    let mut index_by_key: BTreeMap<(String, String), usize> = BTreeMap::new();

    for finding in findings {
        let key = match &finding.tool {
            Some(tool) => (finding.code.clone(), tool.to_ascii_lowercase()),
            None => (finding.code.clone(), finding.message.clone()),
        };

        if let Some(&idx) = index_by_key.get(&key) {
            if let Some(existing) = merged.get_mut(idx) {
                existing.severity = existing.severity.max(finding.severity);
                let mut src_set: BTreeSet<String> = existing.sources.iter().cloned().collect();
                src_set.extend(finding.sources);
                existing.sources = src_set.into_iter().collect();
                if existing.suggestion.is_none() {
                    existing.suggestion = finding.suggestion;
                }
            }
        } else {
            let mut normalized = finding;
            let src_set: BTreeSet<String> = normalized.sources.drain(..).collect();
            normalized.sources = src_set.into_iter().collect();
            let idx = merged.len();
            index_by_key.insert(key, idx);
            merged.push(normalized);
        }
    }

    merged
}
fn check_tool_list_conflicts(inspection: &PolicyInspection, findings: &mut Vec<DoctorFinding>) {
    for tl in &inspection.tool_lists {
        let allow_set: BTreeSet<String> = tl
            .allowlist
            .iter()
            .map(|s| normalize_pattern(s, tl.case_insensitive))
            .collect();
        let deny_set: BTreeSet<String> = tl
            .denylist
            .iter()
            .map(|s| normalize_pattern(s, tl.case_insensitive))
            .collect();
        let approval_set: BTreeSet<String> = tl
            .require_approval
            .iter()
            .map(|s| normalize_pattern(s, tl.case_insensitive))
            .collect();

        for pat in allow_set.intersection(&deny_set) {
            findings.push(DoctorFinding {
                severity: DoctorSeverity::Warning,
                code: "rule_conflict".to_owned(),
                tool: Some(pat.clone()),
                sources: vec!["policy".to_owned()],
                message: format!(
                    "tool_list `{}` lists `{pat}` in both allowlist and denylist (deny wins)",
                    tl.id
                ),
                suggestion: Some(format!(
                    "Remove `{pat}` from allowlist or denylist in `{}`.",
                    tl.id
                )),
            });
        }
        for pat in allow_set.intersection(&approval_set) {
            findings.push(DoctorFinding {
                severity: DoctorSeverity::Warning,
                code: "rule_conflict".to_owned(),
                tool: Some(pat.clone()),
                sources: vec!["policy".to_owned()],
                message: format!(
                    "tool_list `{}` lists `{pat}` in both allowlist and require_approval",
                    tl.id
                ),
                suggestion: Some(format!(
                    "Keep `{pat}` in only one list in `{}` to avoid ambiguity.",
                    tl.id
                )),
            });
        }
        for pat in deny_set.intersection(&approval_set) {
            findings.push(DoctorFinding {
                severity: DoctorSeverity::Warning,
                code: "rule_conflict".to_owned(),
                tool: Some(pat.clone()),
                sources: vec!["policy".to_owned()],
                message: format!(
                    "tool_list `{}` lists `{pat}` in both denylist and require_approval (deny wins)",
                    tl.id
                ),
                suggestion: Some(format!(
                    "Remove `{pat}` from require_approval or denylist in `{}`.",
                    tl.id
                )),
            });
        }
    }
}

fn normalize_pattern(pat: &str, case_insensitive: bool) -> String {
    if case_insensitive {
        pat.to_ascii_lowercase()
    } else {
        pat.to_owned()
    }
}

fn check_approval_channel(
    opts: &DoctorOptions,
    inspection: &PolicyInspection,
    findings: &mut Vec<DoctorFinding>,
) {
    let has_require_approval = inspection
        .tool_lists
        .iter()
        .any(|tl| !tl.require_approval.is_empty());
    if has_require_approval && !opts.interactive_approval && opts.approval_socket.is_none() {
        findings.push(DoctorFinding {
            severity: DoctorSeverity::Warning,
            code: "missing_approval_channel".to_owned(),
            tool: None,
            sources: vec!["policy".to_owned()],
            message: "Policy has `require_approval` rules, but neither `--interactive-approval` nor `--approval-socket` is configured (approvals will fail-closed).".to_owned(),
            suggestion: Some("Pass `--interactive-approval` or `--approval-socket <path>` when starting the proxy.".to_owned()),
        });
    }
}

fn check_ephemeral_hmac_key(opts: &DoctorOptions, findings: &mut Vec<DoctorFinding>) {
    if (opts.interactive_approval || opts.approval_socket.is_some()) && opts.hmac_key_file.is_none()
    {
        findings.push(DoctorFinding {
            severity: DoctorSeverity::Warning,
            code: "ephemeral_approval_hmac_key".to_owned(),
            tool: None,
            sources: vec!["policy".to_owned()],
            message: "Interactive or socket approval is enabled without `--hmac-key-file`; an ephemeral approval HMAC key will be used and human approvals will not replay deterministically across processes.".to_owned(),
            suggestion: Some("Pass a persistent `--hmac-key-file <path>` to both `proxy` and `replay`.".to_owned()),
        });
    }
}

fn check_missing_legacy_tools_against_catalog(
    inspection: &PolicyInspection,
    catalog: &[CatalogTool],
    findings: &mut Vec<DoctorFinding>,
) {
    let catalog_names: BTreeSet<String> = catalog
        .iter()
        .map(|t| t.name.to_ascii_lowercase())
        .collect();
    let mut configured = BTreeSet::new();
    for tl in &inspection.tool_lists {
        configured.extend(tl.allowlist.iter().cloned());
        configured.extend(tl.require_approval.iter().cloned());
    }
    for name in configured {
        if name.contains('*') || name.contains('?') {
            continue;
        }
        if !catalog_names.contains(&name.to_ascii_lowercase())
            && let Some(replacement) = suggest_replacement(&name)
            && catalog_names.contains(&replacement.to_ascii_lowercase())
        {
            findings.push(DoctorFinding {
                severity: DoctorSeverity::Warning,
                code: "legacy_tool_name_missing_from_catalog".to_owned(),
                tool: Some(name.clone()),
                sources: vec!["catalog".to_owned(), "policy".to_owned()],
                message: format!(
                    "Policy configures legacy tool `{name}` which is absent from the server catalog, while replacement `{replacement}` is exposed."
                ),
                suggestion: Some(format!(
                    "Update policy rules from `{name}` to `{replacement}`."
                )),
            });
        }
    }
}

fn check_control_files(
    opts: &DoctorOptions,
    source: &LocalTomlPolicySource,
    inspection: &PolicyInspection,
    findings: &mut Vec<DoctorFinding>,
) {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(ws) = &opts.workspace_root {
        roots.push(ws.clone());
    }
    roots.extend(opts.allowed_roots.iter().cloned());
    for root in source.runtime_allowed_roots() {
        roots.push(PathBuf::from(root));
    }

    let mut control_files = vec![opts.policy_path.clone()];
    control_files.extend(opts.control_files.iter().cloned());

    let any_control_protection = inspection.path_rules.iter().any(|r| {
        r.protect_control_files || !r.reserved_paths.is_empty() || !r.reserved_patterns.is_empty()
    });

    for cf in control_files {
        let cf_norm = best_effort_canonical_or_normalized(&cf);
        let inside_root = roots.iter().find(|root| {
            let root_norm = best_effort_canonical_or_normalized(root);
            cf_norm.starts_with(&root_norm)
        });
        if let Some(root) = inside_root {
            if !any_control_protection {
                findings.push(DoctorFinding {
                    severity: DoctorSeverity::Error,
                    code: "exposed_control_file".to_owned(),
                    tool: None,
                    sources: vec!["policy".to_owned()],
                    message: format!(
                        "Control file `{}` is inside allowed root `{}` without `protect_control_files` or reserved path protection.",
                        cf.display(),
                        root.display()
                    ),
                    suggestion: Some("Move the control file outside allowed roots or enable `protect_control_files = true` on path_traversal rules.".to_owned()),
                });
            } else {
                findings.push(DoctorFinding {
                    severity: DoctorSeverity::Warning,
                    code: "control_file_in_root".to_owned(),
                    tool: None,
                    sources: vec!["policy".to_owned()],
                    message: format!(
                        "Control file `{}` is located inside allowed root `{}` (protected by rule, but moving outside the root is recommended).",
                        cf.display(),
                        root.display()
                    ),
                    suggestion: Some("Move control files (policies, audit logs, HMAC keys) outside workspace/allowed roots.".to_owned()),
                });
            }
        }
    }
}

fn best_effort_canonical_or_normalized(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn check_configured_tool_names(
    opts: &DoctorOptions,
    inspection: &PolicyInspection,
    findings: &mut Vec<DoctorFinding>,
) {
    let mut active_tools = BTreeSet::new();
    for tl in &inspection.tool_lists {
        active_tools.extend(tl.allowlist.iter().cloned());
        active_tools.extend(tl.require_approval.iter().cloned());
    }

    for name in active_tools {
        if name.contains('*') || name.contains('?') {
            continue;
        }
        if let Some(replacement) = suggest_replacement(&name) {
            findings.push(DoctorFinding {
                severity: DoctorSeverity::Warning,
                code: "legacy_tool_name".to_owned(),
                tool: Some(name.clone()),
                sources: vec!["policy".to_owned()],
                message: format!("Policy references legacy tool name `{name}`."),
                suggestion: Some(format!("Use `{replacement}` instead of `{name}`.")),
            });
        }
        if catalog_tool_looks_path_sensitive(&name, None) {
            if !tool_covered_by_path_rule(&name, inspection) {
                findings.push(DoctorFinding {
                    severity: DoctorSeverity::Error,
                    code: "unprotected_path_tool".to_owned(),
                    tool: Some(name.clone()),
                    sources: vec!["policy".to_owned()],
                    message: format!(
                        "Path-sensitive tool `{name}` is permitted without a matching `path_traversal` rule."
                    ),
                    suggestion: Some(format!("Add a `path_traversal` rule covering `{name}`.")),
                });
            }
            if !opts.external_fs_sandbox && !is_supported_strict_fs_tool(&name) {
                findings.push(DoctorFinding {
                    severity: DoctorSeverity::Error,
                    code: "non_executable_strict_tool".to_owned(),
                    tool: Some(name.clone()),
                    sources: vec!["policy".to_owned()],
                    message: format!(
                        "Tool `{name}` is not in the Strict-mode guarded filesystem registry and `--external-fs-sandbox` is false."
                    ),
                    suggestion: Some("Use a supported Strict-mode filesystem tool or enable `--external-fs-sandbox` if an OS sandbox wraps the child.".to_owned()),
                });
            }
        }
    }
}

fn check_catalog_tools(
    opts: &DoctorOptions,
    source: &LocalTomlPolicySource,
    inspection: &PolicyInspection,
    catalog: &[CatalogTool],
    findings: &mut Vec<DoctorFinding>,
    excluded_tools: &mut Vec<ExcludedTool>,
) -> anyhow::Result<()> {
    let engine = PolicyEngine::from_source(source, EvaluationStrategy::ShortCircuitOnDeny)?;
    let clock = FixedClock::new(0);
    let ctx = PolicyContext::new("local");

    for tool in catalog {
        if let Some(replacement) = suggest_replacement(&tool.name) {
            findings.push(DoctorFinding {
                severity: DoctorSeverity::Warning,
                code: "legacy_tool_name".to_owned(),
                tool: Some(tool.name.clone()),
                sources: vec!["catalog".to_owned()],
                message: format!("Catalog exposes legacy tool name `{}`.", tool.name),
                suggestion: Some(format!("Prefer `{replacement}` over `{}`.", tool.name)),
            });
        }

        let req = ToolRequest::new(
            RequestId::new("doctor-check"),
            &tool.name,
            json!({}),
            ActorContext::new("doctor"),
        );
        let outcome = engine.evaluate(&req, &ctx, &clock)?;
        let is_tool_list_denied = outcome.decision.kind == DecisionKind::Deny
            && matches!(
                outcome.decision.reason_code,
                ReasonCode::DeniedByRule | ReasonCode::DefaultDenyNoMatchingRule
            );
        if is_tool_list_denied {
            excluded_tools.push(ExcludedTool {
                name: tool.name.clone(),
                reason: outcome.decision.reason,
            });
            continue;
        }

        if catalog_tool_looks_path_sensitive(&tool.name, tool.input_schema.as_ref()) {
            if !tool_covered_by_path_rule(&tool.name, inspection) {
                findings.push(DoctorFinding {
                    severity: DoctorSeverity::Error,
                    code: "unprotected_path_tool".to_owned(),
                    tool: Some(tool.name.clone()),
                    sources: vec!["catalog".to_owned()],
                    message: format!(
                        "Path-sensitive catalog tool `{}` is not covered by any `path_traversal` rule.",
                        tool.name
                    ),
                    suggestion: Some(format!(
                        "Add a `path_traversal` rule matching `{}`.",
                        tool.name
                    )),
                });
            }
            if !opts.external_fs_sandbox && !is_supported_strict_fs_tool(&tool.name) {
                findings.push(DoctorFinding {
                    severity: DoctorSeverity::Error,
                    code: "non_executable_strict_tool".to_owned(),
                    tool: Some(tool.name.clone()),
                    sources: vec!["catalog".to_owned()],
                    message: format!(
                        "Path-sensitive catalog tool `{}` cannot execute in Strict mode without `--external-fs-sandbox`.",
                        tool.name
                    ),
                    suggestion: Some("Deny/exclude this tool in `tool_list`, or pass `--external-fs-sandbox` if an external OS sandbox is active.".to_owned()),
                });
            }
        }
    }
    Ok(())
}

fn tool_covered_by_path_rule(tool_name: &str, inspection: &PolicyInspection) -> bool {
    let probe = ToolRequest::new(
        RequestId::new("doctor-probe"),
        tool_name,
        json!({}),
        ActorContext::new("doctor"),
    );
    inspection.path_rules.iter().any(|rule| {
        ToolPatternMatcher::from_patterns(&rule.tool_patterns)
            .map(|m| m.matches_request(&probe))
            .unwrap_or(false)
    })
}

fn parse_tools_catalog(raw: &str) -> anyhow::Result<Vec<CatalogTool>> {
    let val: Value =
        serde_json::from_str(raw).map_err(|err| anyhow::anyhow!("invalid --tools JSON: {err}"))?;
    let arr = if let Some(a) = val.as_array() {
        a
    } else if let Some(a) = val.get("tools").and_then(Value::as_array) {
        a
    } else if let Some(a) = val
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
    {
        a
    } else {
        anyhow::bail!(
            "--tools JSON must be an array, `{{\"tools\":[...]}}`, or `{{\"result\":{{\"tools\":[...]}}}}`"
        );
    };

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item.get("name").and_then(Value::as_str).ok_or_else(|| {
            anyhow::anyhow!("tool entry in --tools JSON is missing string `name`")
        })?;
        let input_schema = item.get("inputSchema").cloned();
        out.push(CatalogTool {
            name: name.to_owned(),
            input_schema,
        });
    }
    Ok(out)
}

/// Input options for `run_explain`.
#[derive(Debug, Clone)]
pub struct ExplainOptions {
    pub policy_path: PathBuf,
    pub request_json: String,
    pub environment: String,
    pub agent_id: String,
    pub timestamp_ns: i64,
    pub workspace_root: Option<PathBuf>,
    pub external_fs_sandbox: bool,
    pub interactive_approval: bool,
    pub approval_socket: Option<PathBuf>,
}

/// Explicit assumptions under which `run_explain` simulated the policy decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainAssumptions {
    pub environment: String,
    pub agent_id: String,
    pub timestamp_ns: i64,
    pub workspace_root: Option<String>,
    pub external_fs_sandbox: bool,
    pub isolated_simulation: bool,
    pub zero_side_effects: bool,
}

/// Complete dry-run explanation returned by `run_explain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainReport {
    pub tool_name: String,
    pub decision: DecisionKind,
    pub deciding_rule_id: Option<String>,
    pub reason_code: ReasonCode,
    pub reason: String,
    pub rule_hits: Vec<RuleHit>,
    pub canonical_digest: String,
    pub pending_runtime_checks: Vec<String>,
    pub approval_channel: String,
    pub assumptions: ExplainAssumptions,
    pub simulated_allow_does_not_guarantee_runtime_success: bool,
}

/// Evaluates a single request in complete isolation (no audit write, no budget persistence,
/// no approval prompt, no child process or filesystem side effects).
pub fn run_explain(opts: &ExplainOptions) -> anyhow::Result<ExplainReport> {
    let source = LocalTomlPolicySource::from_file(&opts.policy_path)?;
    let engine = PolicyEngine::from_source(&source, EvaluationStrategy::EvaluateAll)?;
    let req = parse_explain_request(&opts.request_json, &opts.agent_id)?;
    let mut ctx = PolicyContext::new(&opts.environment);
    let resolved_ws = opts.workspace_root.as_ref().map(|ws| {
        std::fs::canonicalize(ws)
            .unwrap_or_else(|_| ws.clone())
            .display()
            .to_string()
    });
    if let Some(ws_str) = &resolved_ws {
        ctx = ctx.with_workspace_root(ws_str.clone());
    }
    let clock = FixedClock::new(opts.timestamp_ns);

    let outcome = engine.evaluate(&req, &ctx, &clock)?;

    let mut pending_runtime_checks = Vec::new();
    if matches!(
        outcome.decision.kind,
        DecisionKind::Allow | DecisionKind::RequireApproval
    ) {
        if source.has_path_traversal_rules()
            || catalog_tool_looks_path_sensitive(&req.tool_name, None)
        {
            pending_runtime_checks.push("runtime_path_verification".to_owned());
        }
        if !opts.external_fs_sandbox && is_supported_strict_fs_tool(&req.tool_name) {
            pending_runtime_checks.push("guarded_fs_executor".to_owned());
        }
        if outcome.decision.kind == DecisionKind::RequireApproval {
            pending_runtime_checks.push("approval_receipt_and_file_preconditions".to_owned());
        }
    }

    let approval_channel = match (opts.interactive_approval, opts.approval_socket.is_some()) {
        (true, true) => "interactive_tty+local_socket".to_owned(),
        (true, false) => "interactive_tty".to_owned(),
        (false, true) => "local_socket".to_owned(),
        (false, false) => "none (fail-closed)".to_owned(),
    };

    Ok(ExplainReport {
        tool_name: req.tool_name,
        decision: outcome.decision.kind,
        deciding_rule_id: outcome.decision.deciding_rule_id,
        reason_code: outcome.decision.reason_code,
        reason: outcome.decision.reason,
        rule_hits: outcome.trace.rule_hits,
        canonical_digest: outcome.trace.canonical_digest,
        pending_runtime_checks,
        approval_channel,
        assumptions: ExplainAssumptions {
            environment: opts.environment.clone(),
            agent_id: opts.agent_id.clone(),
            timestamp_ns: opts.timestamp_ns,
            workspace_root: resolved_ws,
            external_fs_sandbox: opts.external_fs_sandbox,
            isolated_simulation: true,
            zero_side_effects: true,
        },
        simulated_allow_does_not_guarantee_runtime_success: true,
    })
}

/// Formats an `ExplainReport` into a human-readable summary.
#[must_use]
pub fn format_explain_report(report: &ExplainReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "agent-guard explain for `{}`\n  decision: {:?}\n  reason_code: {:?}\n  deciding_rule: {}\n  reason: {}\n  canonical_digest: {}\n  approval_channel: {}\n",
        report.tool_name,
        report.decision,
        report.reason_code,
        report
            .deciding_rule_id
            .as_deref()
            .unwrap_or("<none>"),
        report.reason,
        report.canonical_digest,
        report.approval_channel,
    ));
    if !report.pending_runtime_checks.is_empty() {
        out.push_str(&format!(
            "  pending_runtime_checks: {}\n",
            report.pending_runtime_checks.join(", ")
        ));
    }
    out.push_str("  note: simulated Allow does not guarantee runtime success.\n");
    out
}

fn parse_explain_request(raw: &str, agent_id: &str) -> anyhow::Result<ToolRequest> {
    if let Ok(req) = serde_json::from_str::<ToolRequest>(raw) {
        return Ok(req);
    }

    let val: Value = serde_json::from_str(raw)
        .map_err(|err| anyhow::anyhow!("invalid --request JSON: {err}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("--request JSON must be an object"))?;

    if obj.get("method").and_then(Value::as_str) == Some("tools/call") {
        let params = obj
            .get("params")
            .ok_or_else(|| anyhow::anyhow!("tools/call request missing `params`"))?;
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("tools/call request missing `params.name`"))?;
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        return Ok(ToolRequest::new(
            RequestId::new("explain-1"),
            name,
            arguments,
            ActorContext::new(agent_id),
        ));
    }

    let name = obj
        .get("tool_name")
        .or_else(|| obj.get("name"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("--request JSON must contain `tool_name` or `name`"))?;
    let arguments = obj.get("arguments").cloned().unwrap_or_else(|| json!({}));
    Ok(ToolRequest::new(
        RequestId::new("explain-1"),
        name,
        arguments,
        ActorContext::new(agent_id),
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use agent_guard_core::DecisionKind;
    use serde_json::json;

    use super::{
        DoctorOptions, DoctorSeverity, ExplainOptions, format_doctor_report, format_explain_report,
        run_doctor, run_explain,
    };

    #[test]
    fn doctor_detects_legacy_conflicts_unprotected_tools_and_control_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let policy_path = dir.path().join("policies.toml");
        fs::write(
            &policy_path,
            r#"
[[rules]]
type = "tool_list"
id = "tl"
allowlist = ["list_dir", "read_file", "custom_path_tool"]
denylist = ["delete_file"]
require_approval = ["read_file", "write_file"]
"#,
        )?;

        let tools_json = json!({
            "result": {
                "tools": [
                    { "name": "list_dir" },
                    { "name": "read_file" },
                    { "name": "delete_file" },
                    {
                        "name": "custom_path_tool",
                        "inputSchema": {
                            "type": "object",
                            "properties": { "file_path": { "type": "string" } }
                        }
                    }
                ]
            }
        })
        .to_string();

        let report = run_doctor(&DoctorOptions {
            policy_path: policy_path.clone(),
            workspace_root: Some(dir.path().to_path_buf()),
            allowed_roots: vec![],
            external_fs_sandbox: false,
            interactive_approval: false,
            approval_socket: None,
            hmac_key_file: None,
            tools_json: Some(tools_json),
            control_files: vec![],
        })?;

        assert!(report.has_errors);
        assert!(report.findings.iter().any(|f| f.code == "rule_conflict"));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "missing_approval_channel")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "exposed_control_file" && f.severity == DoctorSeverity::Error)
        );
        assert!(report.findings.iter().any(|f| f.code == "legacy_tool_name"));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "unprotected_path_tool" && f.severity == DoctorSeverity::Error)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "non_executable_strict_tool"
                    && f.severity == DoctorSeverity::Error)
        );
        assert!(
            report
                .excluded_tools
                .iter()
                .any(|t| t.name == "delete_file")
        );

        let formatted = format_doctor_report(&report);
        assert!(formatted.contains("delete_file"));
        Ok(())
    }

    #[test]
    fn explain_evaluates_shorthand_and_mcp_requests_in_isolation()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let policy_path = dir.path().join("policies.toml");
        fs::write(
            &policy_path,
            r#"
[[rules]]
type = "tool_list"
id = "tl"
allowlist = ["read_file"]
require_approval = ["write_file"]
"#,
        )?;

        let mcp_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": "src/main.rs" }
            }
        })
        .to_string();

        let report = run_explain(&ExplainOptions {
            policy_path: policy_path.clone(),
            request_json: mcp_req,
            environment: "local".to_owned(),
            agent_id: "test-agent".to_owned(),
            timestamp_ns: 42,
            workspace_root: None,
            external_fs_sandbox: false,
            interactive_approval: false,
            approval_socket: None,
        })?;
        assert_eq!(report.decision, DecisionKind::Allow);
        assert!(report.simulated_allow_does_not_guarantee_runtime_success);
        assert!(report.assumptions.isolated_simulation);
        assert!(report.assumptions.zero_side_effects);
        assert!(
            report
                .pending_runtime_checks
                .contains(&"guarded_fs_executor".to_owned())
        );

        let shorthand_req = json!({
            "name": "write_file",
            "arguments": { "path": "src/main.rs", "content": "hi" }
        })
        .to_string();
        let report_app = run_explain(&ExplainOptions {
            policy_path,
            request_json: shorthand_req,
            environment: "local".to_owned(),
            agent_id: "test-agent".to_owned(),
            timestamp_ns: 42,
            workspace_root: None,
            external_fs_sandbox: false,
            interactive_approval: true,
            approval_socket: None,
        })?;
        assert_eq!(report_app.decision, DecisionKind::RequireApproval);
        assert_eq!(report_app.approval_channel, "interactive_tty");
        let text = format_explain_report(&report_app);
        assert!(text.contains("RequireApproval"));
        Ok(())
    }

    #[test]
    fn explain_with_workspace_root_allows_relative_path_and_doctor_catches_legacy_and_ephemeral_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let ws = dir.path().canonicalize()?;
        let policy_path = dir.path().join("policies.toml");
        fs::write(
            &policy_path,
            format!(
                r#"
[[rules]]
type = "tool_list"
id = "tl"
allowlist = ["read_file"]
require_approval = ["write_file"]

[[rules]]
type = "path_traversal"
id = "pt"
tool_patterns = ["read_file", "write_file"]
allowed_roots = ["{}"]
protect_control_files = true
"#,
                ws.display()
            ),
        )?;

        let rel_req = json!({
            "name": "read_file",
            "arguments": { "path": "note.txt" }
        })
        .to_string();

        // Without workspace_root, relative path fails path_traversal; with workspace_root it succeeds.
        let report_without_ws = run_explain(&ExplainOptions {
            policy_path: policy_path.clone(),
            request_json: rel_req.clone(),
            environment: "local".to_owned(),
            agent_id: "a1".to_owned(),
            timestamp_ns: 1,
            workspace_root: None,
            external_fs_sandbox: false,
            interactive_approval: false,
            approval_socket: None,
        })?;
        assert_eq!(report_without_ws.decision, DecisionKind::Deny);
        assert!(report_without_ws.assumptions.workspace_root.is_none());

        let report_with_ws = run_explain(&ExplainOptions {
            policy_path: policy_path.clone(),
            request_json: rel_req,
            environment: "local".to_owned(),
            agent_id: "a1".to_owned(),
            timestamp_ns: 1,
            workspace_root: Some(ws.clone()),
            external_fs_sandbox: false,
            interactive_approval: false,
            approval_socket: None,
        })?;
        assert_eq!(report_with_ws.decision, DecisionKind::Allow);
        assert_eq!(
            report_with_ws.assumptions.workspace_root.as_deref(),
            Some(ws.display().to_string().as_str())
        );

        // Ephemeral approval HMAC key warning when approval channel is active without hmac_key_file.
        let doc_ephemeral = run_doctor(&DoctorOptions {
            policy_path,
            workspace_root: None,
            allowed_roots: vec![],
            external_fs_sandbox: false,
            interactive_approval: true,
            approval_socket: None,
            hmac_key_file: None,
            tools_json: None,
            control_files: vec![],
        })?;
        assert!(
            doc_ephemeral
                .findings
                .iter()
                .any(|f| f.code == "ephemeral_approval_hmac_key"
                    && f.severity == DoctorSeverity::Warning)
        );

        // Legacy policy fixture both without and with tools_list_filesystem.json.
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .ok_or("expected workspace root")?;
        let legacy_policy = repo_root.join("examples/fixtures/legacy_policy_mismatch.toml");
        let tools_json =
            fs::read_to_string(repo_root.join("examples/fixtures/tools_list_filesystem.json"))?;

        let doc_no_catalog = run_doctor(&DoctorOptions {
            policy_path: legacy_policy.clone(),
            workspace_root: None,
            allowed_roots: vec![],
            external_fs_sandbox: false,
            interactive_approval: false,
            approval_socket: None,
            hmac_key_file: None,
            tools_json: None,
            control_files: vec![],
        })?;
        assert!(
            doc_no_catalog
                .findings
                .iter()
                .any(|f| f.code == "legacy_tool_name")
        );

        let doc_with_catalog = run_doctor(&DoctorOptions {
            policy_path: legacy_policy,
            workspace_root: None,
            allowed_roots: vec![],
            external_fs_sandbox: false,
            interactive_approval: false,
            approval_socket: None,
            hmac_key_file: None,
            tools_json: Some(tools_json),
            control_files: vec![],
        })?;
        assert!(
            doc_with_catalog
                .findings
                .iter()
                .any(|f| f.code == "legacy_tool_name")
        );
        assert!(
            doc_with_catalog
                .findings
                .iter()
                .any(|f| f.code == "legacy_tool_name_missing_from_catalog")
        );

        // Policy + catalog overlapping unprotected path tools must be grouped once per (code, tool)
        // with merged `sources = ["catalog", "policy"]`.
        let overlap_policy = dir.path().join("overlap.toml");
        fs::write(
            &overlap_policy,
            r#"
[[rules]]
type = "tool_list"
id = "tools"
allowlist = [
  "read_text_file",
  "read_multiple_files",
  "list_directory",
  "list_directory_with_sizes",
  "directory_tree",
  "search_files",
  "get_file_info",
  "read_media_file",
]
require_approval = ["write_file"]
"#,
        )?;
        let tools_json_overlap =
            fs::read_to_string(repo_root.join("examples/fixtures/tools_list_filesystem.json"))?;
        let doc_overlap = run_doctor(&DoctorOptions {
            policy_path: overlap_policy,
            workspace_root: None,
            allowed_roots: vec![],
            external_fs_sandbox: false,
            interactive_approval: false,
            approval_socket: None,
            hmac_key_file: None,
            tools_json: Some(tools_json_overlap),
            control_files: vec![],
        })?;
        let unprotected: Vec<&super::DoctorFinding> = doc_overlap
            .findings
            .iter()
            .filter(|f| f.code == "unprotected_path_tool")
            .collect();
        assert_eq!(unprotected.len(), 9);
        for finding in unprotected {
            assert!(finding.tool.is_some());
            assert_eq!(
                finding.sources,
                vec!["catalog".to_owned(), "policy".to_owned()]
            );
        }

        Ok(())
    }
}
