use std::sync::Arc;

use agent_guard_audit::AuditSink;
use agent_guard_core::{
    ApprovalProvider, Clock, DecisionKind, ExecutionTrace, GuardedExecutor, PolicyContext,
    PolicyDecision, PolicyEngine, ToolRequest,
};

/// Result of running a `ToolRequest` through `GuardPipeline`.
#[derive(Debug, Clone)]
pub enum PipelineOutcome {
    Executed {
        decision: PolicyDecision,
        trace: ExecutionTrace,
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

/// Orchestrates policy evaluation, audit logging, optional approval, and guarded execution.
pub struct GuardPipeline {
    engine: PolicyEngine,
    audit_sink: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
    approval_provider: Option<Arc<dyn ApprovalProvider>>,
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
        }
    }

    /// Evaluates `req` under `ctx`, records the audit trace, and executes via `executor`
    /// only if a valid `ExecutionPermit` is issued.
    pub fn process<E>(
        &self,
        req: &ToolRequest,
        ctx: &PolicyContext,
        executor: &E,
    ) -> anyhow::Result<PipelineOutcome>
    where
        E: GuardedExecutor<Error = anyhow::Error>,
    {
        let outcome = self.engine.evaluate(req, ctx, self.clock.as_ref())?;
        self.audit_sink.append(&outcome.trace)?;

        match outcome.decision.kind {
            DecisionKind::Allow => {
                let Some(permit) = outcome.permit else {
                    return Ok(PipelineOutcome::RuntimeBlocked {
                        decision: outcome.decision,
                        trace: outcome.trace,
                        reason: "internal invariant failure: Allow without ExecutionPermit"
                            .to_owned(),
                    });
                };

                match executor.execute(permit, req) {
                    Ok(_) => Ok(PipelineOutcome::Executed {
                        decision: outcome.decision,
                        trace: outcome.trace,
                    }),
                    Err(err) => Ok(PipelineOutcome::RuntimeBlocked {
                        decision: outcome.decision,
                        trace: outcome.trace,
                        reason: err.to_string(),
                    }),
                }
            }
            DecisionKind::Deny => Ok(PipelineOutcome::Denied {
                decision: outcome.decision,
                trace: outcome.trace,
            }),
            DecisionKind::RequireApproval => {
                let Some(challenge) = outcome.approval_challenge else {
                    return Ok(PipelineOutcome::ApprovalRequired {
                        decision: outcome.decision,
                        trace: outcome.trace,
                        reason: "approval challenge missing (fail-closed)".to_owned(),
                    });
                };

                let Some(provider) = &self.approval_provider else {
                    return Ok(PipelineOutcome::ApprovalRequired {
                        decision: outcome.decision.clone(),
                        trace: outcome.trace,
                        reason: outcome.decision.reason,
                    });
                };

                let receipt = provider.request_approval(&challenge, self.clock.as_ref())?;
                match self.engine.issue_approved_permit(
                    req,
                    ctx,
                    challenge,
                    &receipt,
                    self.clock.as_ref(),
                ) {
                    Ok((permit, approval_trace)) => {
                        self.audit_sink.append(&approval_trace)?;
                        match executor.execute(permit, req) {
                            Ok(_) => Ok(PipelineOutcome::Executed {
                                decision: approval_trace.decision.clone(),
                                trace: approval_trace,
                            }),
                            Err(err) => Ok(PipelineOutcome::RuntimeBlocked {
                                decision: approval_trace.decision.clone(),
                                trace: approval_trace,
                                reason: err.to_string(),
                            }),
                        }
                    }
                    Err(err) => Ok(PipelineOutcome::ApprovalRequired {
                        decision: outcome.decision,
                        trace: outcome.trace,
                        reason: err.to_string(),
                    }),
                }
            }
        }
    }
}
