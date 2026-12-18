use std::sync::{Arc, Mutex};

use agent_guard_audit::AuditSink;
use agent_guard_core::{
    ApprovalProvider, Clock, CoreError, DecisionKind, ExecutionOutcomeRecord, ExecutionTrace,
    GuardedExecutor, PolicyContext, PolicyDecision, PolicyEngine, ReasonCode, TRACE_SCHEMA_VERSION,
    ToolRequest,
};

/// Result of running a `ToolRequest` through `GuardPipeline`.
#[derive(Debug, Clone)]
pub enum PipelineOutcome<T = ()> {
    Executed {
        decision: PolicyDecision,
        trace: ExecutionTrace,
        output: T,
    },
    Denied {
        decision: PolicyDecision,
        trace: ExecutionTrace,
    },
    ApprovalRequired {
        decision: PolicyDecision,
        trace: ExecutionTrace,
        reason: String,
    },
    RuntimeBlocked {
        decision: PolicyDecision,
        trace: ExecutionTrace,
        reason: String,
    },
}

impl<T> PipelineOutcome<T> {
    #[must_use]
    pub fn trace(&self) -> &ExecutionTrace {
        match self {
            Self::Executed { trace, .. }
            | Self::Denied { trace, .. }
            | Self::ApprovalRequired { trace, .. }
            | Self::RuntimeBlocked { trace, .. } => trace,
        }
    }
}

/// Orchestrates policy evaluation, audit logging, optional approval, and guarded execution.
pub struct GuardPipeline {
    engine: PolicyEngine,
    audit_sink: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
    approval_provider: Option<Arc<dyn ApprovalProvider>>,
    eval_lock: Mutex<()>,
}

impl GuardPipeline {
    #[must_use]
    pub fn new(
        engine: PolicyEngine,
        audit_sink: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
        approval_provider: Option<Arc<dyn ApprovalProvider>>,
    ) -> Self {
        Self {
            engine,
            audit_sink,
            clock,
            approval_provider,
            eval_lock: Mutex::new(()),
        }
    }

    /// Returns the current timestamp in nanoseconds from the injected clock.
    #[must_use]
    pub fn now_ns(&self) -> i64 {
        self.clock.now_ns()
    }

    /// Appends a post-evaluation `ExecutionOutcomeRecord` to the audit sink under `eval_lock`.
    pub fn record_outcome(&self, outcome: &ExecutionOutcomeRecord) -> anyhow::Result<()> {
        let _eval_guard = self
            .eval_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("guard pipeline evaluation lock poisoned"))?;
        self.audit_sink.append_outcome(outcome)?;
        Ok(())
    }

    /// Evaluates `req` under `ctx`, records the audit trace, and executes via `executor`
    /// only if a valid `ExecutionPermit` is issued.
    pub fn process<E>(
        &self,
        req: &ToolRequest,
        ctx: &PolicyContext,
        executor: &E,
    ) -> anyhow::Result<PipelineOutcome<E::Output>>
    where
        E: GuardedExecutor<Error = anyhow::Error>,
    {
        let outcome = {
            let _eval_guard = self
                .eval_lock
                .lock()
                .map_err(|_| anyhow::anyhow!("guard pipeline evaluation lock poisoned"))?;
            let outcome = self.engine.evaluate(req, ctx, self.clock.as_ref())?;
            self.audit_sink.append(&outcome.trace)?;
            outcome
        };

        match outcome.decision.kind {
            DecisionKind::Allow => {
                let Some(permit) = outcome.permit else {
                    let reason =
                        "internal invariant failure: Allow without ExecutionPermit".to_owned();
                    let closure_trace = self.append_closure_trace(
                        req,
                        ctx,
                        outcome.trace.canonical_digest,
                        ReasonCode::RuntimeVerificationBlocked,
                        reason.clone(),
                        None,
                    )?;
                    return Ok(PipelineOutcome::RuntimeBlocked {
                        decision: closure_trace.decision.clone(),
                        trace: closure_trace,
                        reason,
                    });
                };

                match executor.execute(permit, req) {
                    Ok(output) => Ok(PipelineOutcome::Executed {
                        decision: outcome.decision,
                        trace: outcome.trace,
                        output,
                    }),
                    Err(err) => {
                        let reason = err.to_string();
                        let closure_trace = self.append_closure_trace(
                            req,
                            ctx,
                            outcome.trace.canonical_digest,
                            ReasonCode::RuntimeVerificationBlocked,
                            reason.clone(),
                            None,
                        )?;
                        Ok(PipelineOutcome::RuntimeBlocked {
                            decision: closure_trace.decision.clone(),
                            trace: closure_trace,
                            reason,
                        })
                    }
                }
            }
            DecisionKind::Deny => Ok(PipelineOutcome::Denied {
                decision: outcome.decision,
                trace: outcome.trace,
            }),
            DecisionKind::RequireApproval => {
                let Some(challenge) = outcome.approval_challenge else {
                    let reason = "approval challenge missing (fail-closed)".to_owned();
                    let closure_trace = self.append_closure_trace(
                        req,
                        ctx,
                        outcome.trace.canonical_digest,
                        ReasonCode::ApprovalDeniedOrUnavailable,
                        reason.clone(),
                        outcome.decision.deciding_rule_id.clone(),
                    )?;
                    return Ok(PipelineOutcome::ApprovalRequired {
                        decision: outcome.decision,
                        trace: closure_trace,
                        reason,
                    });
                };

                let Some(provider) = &self.approval_provider else {
                    let reason = outcome.decision.reason.clone();
                    let closure_trace = self.append_closure_trace(
                        req,
                        ctx,
                        outcome.trace.canonical_digest,
                        ReasonCode::ApprovalDeniedOrUnavailable,
                        reason.clone(),
                        outcome.decision.deciding_rule_id.clone(),
                    )?;
                    return Ok(PipelineOutcome::ApprovalRequired {
                        decision: outcome.decision,
                        trace: closure_trace,
                        reason,
                    });
                };

                let receipt = match provider.request_approval(&challenge, self.clock.as_ref()) {
                    Ok(receipt) => receipt,
                    Err(
                        CoreError::ApprovalRejected { reason, .. }
                        | CoreError::ApprovalAuthenticationFailed { reason },
                    ) => {
                        let closure_trace = self.append_closure_trace(
                            req,
                            ctx,
                            outcome.trace.canonical_digest,
                            ReasonCode::ApprovalDeniedOrUnavailable,
                            reason.clone(),
                            outcome.decision.deciding_rule_id.clone(),
                        )?;
                        return Ok(PipelineOutcome::ApprovalRequired {
                            decision: outcome.decision,
                            trace: closure_trace,
                            reason,
                        });
                    }
                    Err(err) => return Err(err.into()),
                };
                let approval_res = {
                    let _eval_guard = self
                        .eval_lock
                        .lock()
                        .map_err(|_| anyhow::anyhow!("guard pipeline evaluation lock poisoned"))?;
                    match self.engine.issue_approved_permit(
                        req,
                        ctx,
                        &challenge,
                        &receipt,
                        self.clock.as_ref(),
                    ) {
                        Ok((permit, approval_trace)) => {
                            self.audit_sink.append(&approval_trace)?;
                            Ok((permit, approval_trace))
                        }
                        Err(err) => {
                            let reason = err.to_string();
                            let closure_trace = self.build_closure_trace(
                                req,
                                ctx,
                                outcome.trace.canonical_digest.clone(),
                                ReasonCode::ApprovalDeniedOrUnavailable,
                                reason.clone(),
                                outcome.decision.deciding_rule_id.clone(),
                            );
                            self.audit_sink.append(&closure_trace)?;
                            Err((closure_trace, reason))
                        }
                    }
                };

                match approval_res {
                    Ok((permit, approval_trace)) => match executor.execute(permit, req) {
                        Ok(output) => Ok(PipelineOutcome::Executed {
                            decision: approval_trace.decision.clone(),
                            trace: approval_trace,
                            output,
                        }),
                        Err(err) => {
                            let reason = err.to_string();
                            let closure_trace = self.append_closure_trace(
                                req,
                                ctx,
                                approval_trace.canonical_digest,
                                ReasonCode::RuntimeVerificationBlocked,
                                reason.clone(),
                                None,
                            )?;
                            Ok(PipelineOutcome::RuntimeBlocked {
                                decision: closure_trace.decision.clone(),
                                trace: closure_trace,
                                reason,
                            })
                        }
                    },
                    Err((closure_trace, reason)) => Ok(PipelineOutcome::ApprovalRequired {
                        decision: outcome.decision,
                        trace: closure_trace,
                        reason,
                    }),
                }
            }
        }
    }

    fn build_closure_trace(
        &self,
        req: &ToolRequest,
        ctx: &PolicyContext,
        canonical_digest: String,
        reason_code: ReasonCode,
        reason: String,
        deciding_rule_id: Option<String>,
    ) -> ExecutionTrace {
        ExecutionTrace {
            schema_version: TRACE_SCHEMA_VERSION,
            timestamp_ns: self.clock.now_ns(),
            request: req.clone(),
            context: ctx.clone(),
            decision: PolicyDecision {
                kind: DecisionKind::Deny,
                reason_code,
                reason,
                deciding_rule_id,
            },
            rule_hits: Vec::new(),
            canonical_digest,
            approval_evidence: None,
        }
    }

    fn append_closure_trace(
        &self,
        req: &ToolRequest,
        ctx: &PolicyContext,
        canonical_digest: String,
        reason_code: ReasonCode,
        reason: String,
        deciding_rule_id: Option<String>,
    ) -> anyhow::Result<ExecutionTrace> {
        let _eval_guard = self
            .eval_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("guard pipeline evaluation lock poisoned"))?;
        let trace = self.build_closure_trace(
            req,
            ctx,
            canonical_digest,
            reason_code,
            reason,
            deciding_rule_id,
        );
        self.audit_sink.append(&trace)?;
        Ok(trace)
    }
}
