//! Persisted mapping from a routing key to a data tenant (token routing).

use crate::error::{AppError, AppResult};
use sqlx::SqlitePool;

pub async fn init(pool: &SqlitePool) -> AppResult<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS scim_routed_tenants (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_config_id BIGINT NOT NULL,
            tenant_key TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (tenant_config_id, tenant_key)
        )",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::Database(format!("Failed to create token routing table: {}", e)))?;
    Ok(())
}

async fn find(
    pool: &SqlitePool,
    tenant_config_id: u32,
    tenant_key: &str,
) -> AppResult<Option<i64>> {
    sqlx::query_scalar(
        "SELECT seq FROM scim_routed_tenants WHERE tenant_config_id = $1 AND tenant_key = $2",
    )
    .bind(i64::from(tenant_config_id))
    .bind(tenant_key)
    .fetch_optional(pool)
    .await
    .map_err(|e| AppError::Database(format!("Failed to look up routed tenant: {}", e)))
}

pub async fn find_or_create(
    pool: &SqlitePool,
    tenant_config_id: u32,
    tenant_key: &str,
    max_tenants: u32,
) -> AppResult<Option<i64>> {
    if let Some(seq) = find(pool, tenant_config_id, tenant_key).await? {
        return Ok(Some(seq));
    }

    // The limit is part of the INSERT so that a separate count cannot go
    // stale between checking and inserting. Named tenants do not use it up.
    sqlx::query(
        "INSERT INTO scim_routed_tenants (tenant_config_id, tenant_key)
         SELECT $1, $2
         WHERE (SELECT COUNT(*) FROM scim_routed_tenants
                WHERE tenant_config_id = $1 AND tenant_key LIKE 'sha256:%') < $3
         ON CONFLICT (tenant_config_id, tenant_key) DO NOTHING",
    )
    .bind(i64::from(tenant_config_id))
    .bind(tenant_key)
    .bind(i64::from(max_tenants))
    .execute(pool)
    .await
    .map_err(|e| AppError::Database(format!("Failed to allocate routed tenant: {}", e)))?;

    find(pool, tenant_config_id, tenant_key).await
}
