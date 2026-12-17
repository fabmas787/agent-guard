use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Unique identifier for a single tool invocation request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(String);

impl RequestId {
    /// Creates a new `RequestId`.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the underlying string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identity and role metadata of the agent or principal invoking a tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorContext {
    pub agent_id: String,
    pub session_id: Option<String>,
    pub principal: Option<String>,
    pub roles: BTreeSet<String>,
    pub attributes: BTreeMap<String, String>,
}

impl ActorContext {
    /// Creates an `ActorContext` for the given `agent_id`.
    #[must_use]
    pub fn new(agent_id: impl Into<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            session_id: None,
            principal: None,
            roles: BTreeSet::new(),
            attributes: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    #[must_use]
    pub fn with_principal(mut self, principal: impl Into<String>) -> Self {
        self.principal = Some(principal.into());
        self
    }

    #[must_use]
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.roles.insert(role.into());
        self
    }

    #[must_use]
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }
}

/// Normalized representation of a tool invocation intercepted by `agent-guard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRequest {
    pub id: RequestId,
    pub tool_name: String,
    pub namespace: Option<String>,
    pub arguments: serde_json::Value,
    pub actor: ActorContext,
    pub metadata: BTreeMap<String, serde_json::Value>,
}

impl ToolRequest {
    /// Creates a new `ToolRequest`.
    #[must_use]
    pub fn new(
        id: RequestId,
        tool_name: impl Into<String>,
        arguments: serde_json::Value,
        actor: ActorContext,
    ) -> Self {
        Self {
            id,
            tool_name: tool_name.into(),
            namespace: None,
            arguments,
            actor,
            metadata: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = Some(namespace.into());
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.metadata.insert(key.into(), value);
        self
    }

    /// Validates structural invariants before policy evaluation.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.id.as_str().trim().is_empty() {
            return Err(CoreError::InvalidRequest {
                reason: "request id must not be empty".to_owned(),
            });
        }
        if self.id.as_str().chars().any(char::is_control) {
            return Err(CoreError::InvalidRequest {
                reason: "request id must not contain control characters".to_owned(),
            });
        }
        if self.tool_name.trim().is_empty() {
            return Err(CoreError::InvalidRequest {
                reason: "tool_name must not be empty".to_owned(),
            });
        }
        if self.tool_name.contains('\0') {
            return Err(CoreError::InvalidRequest {
                reason: "tool_name must not contain NUL bytes".to_owned(),
            });
        }
        if let Some(ns) = &self.namespace
            && ns.contains('\0')
        {
            return Err(CoreError::InvalidRequest {
                reason: "namespace must not contain NUL bytes".to_owned(),
            });
        }
        Ok(())
    }
}

/// Deterministic environment context passed alongside a `ToolRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyContext {
    pub environment: String,
    pub workspace_root: Option<String>,
    pub attributes: BTreeMap<String, serde_json::Value>,
}

impl PolicyContext {
    /// Creates a new `PolicyContext` for the specified `environment`.
    #[must_use]
    pub fn new(environment: impl Into<String>) -> Self {
        Self {
            environment: environment.into(),
            workspace_root: None,
            attributes: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_workspace_root(mut self, root: impl Into<String>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    #[must_use]
    pub fn with_attribute(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.attributes.insert(key.into(), value);
        self
    }
}
