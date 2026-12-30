//! Token routing: under a `bearer_routing` tenant the bearer token selects a
//! data tenant, created on first use.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::backend::ScimBackend;
use crate::config::{TenantConfig, TokenRoutingConfig, ROUTED_TENANT_ID_BASE};
use crate::error::{AppError, AppResult};

pub struct TokenRouter {
    backend: Arc<dyn ScimBackend>,
    /// Keyed by the routing key so that no plaintext token is retained.
    /// Holds only tenants whose tables this process has initialized.
    initialized: RwLock<HashMap<(u32, String), u32>>,
}

/// What identifies the data of `token`, or `None` when the token is not
/// accepted. The prefixes keep a configured name from matching a token hash
/// recorded while `accept_any_token` was set.
pub fn routing_key(routing: &TokenRoutingConfig, token: &str) -> Option<String> {
    if routing.accept_any_token {
        let hash: String = Sha256::digest(token.as_bytes())
            .iter()
            .map(|byte| format!("{:02x}", byte))
            .collect();
        return Some(format!("sha256:{}", hash));
    }
    routing
        .tenants
        .iter()
        .flatten()
        .find(|tenant| tenant.tokens.iter().any(|t| t == token))
        .map(|tenant| format!("name:{}", tenant.name))
}

impl TokenRouter {
    pub fn new(backend: Arc<dyn ScimBackend>) -> Self {
        Self {
            backend,
            initialized: RwLock::new(HashMap::new()),
        }
    }

    /// The data tenant id for `token`, which authentication has accepted,
    /// under `tenant`. `None` when the token is new and the tenant is full.
    pub async fn resolve(&self, tenant: &TenantConfig, token: &str) -> AppResult<Option<u32>> {
        let routing_key = tenant
            .auth
            .routing
            .as_ref()
            .and_then(|routing| routing_key(routing, token))
            .ok_or_else(|| AppError::Internal("Token has no routing key".to_string()))?;
        let key = (tenant.id, routing_key);
        if let Some(&id) = self.initialized.read().await.get(&key) {
            return Ok(Some(id));
        }

        // Held across creation: concurrent first requests must not run the
        // table DDL in parallel.
        let mut initialized = self.initialized.write().await;
        if let Some(&id) = initialized.get(&key) {
            return Ok(Some(id));
        }

        let Some(seq) = self
            .backend
            .find_or_create_routed_tenant(tenant.id, &key.1, tenant.max_routed_tenants())
            .await?
        else {
            return Ok(None);
        };
        let id = u32::try_from(seq)
            .ok()
            .and_then(|seq| ROUTED_TENANT_ID_BASE.checked_add(seq))
            .ok_or_else(|| AppError::Internal("Routed tenant ids are exhausted".to_string()))?;

        // Also run for an already recorded tenant, which repairs one whose
        // creation was interrupted between the record and the tables.
        self.backend.init_tenant(id).await?;
        initialized.insert(key, id);

        Ok(Some(id))
    }
}
