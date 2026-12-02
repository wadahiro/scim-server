use async_trait::async_trait;
use sqlx::{PgPool, Row};

use super::super::group_update::{GroupUpdater, PreparedGroupUpdateData};
use crate::backend::database::sql::audited;
use crate::error::{AppError, AppResult};
use crate::models::Group;

/// PostgreSQL-specific implementation of GroupUpdater
///
/// This handles PostgreSQL's UUID types, JSONB storage format,
/// and transactional group membership management.
pub struct PostgresGroupUpdater {
    pool: PgPool,
}

impl PostgresGroupUpdater {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Check for case-insensitive duplicate displayName excluding current group
    async fn check_duplicate_display_name(
        &self,
        tenant_id: u32,
        display_name: &str,
        exclude_id: &str,
    ) -> AppResult<()> {
        let table_name = format!("t{}_groups", tenant_id);
        let sql = format!(
            "SELECT COUNT(*) FROM {} WHERE LOWER(display_name) = LOWER($1) AND id != $2::uuid",
            table_name
        );

        let count: i64 = sqlx::query_scalar(audited(&sql))
            .bind(display_name)
            .bind(exclude_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| {
                AppError::Database(format!("Failed to check duplicate displayName: {}", e))
            })?;

        if count > 0 {
            // RFC 7644 §3.12 Table 9 "uniqueness" applies to PUT (§3.5.1) the
            // same as POST (§3.3); RFC 7643 §7 permits 400 for a uniqueness
            // violation, but this server uses 409 + scimType "uniqueness"
            // for consistency with the create path (see group_insert_impl.rs).
            return Err(AppError::Conflict("Group already exists".to_string()));
        }

        Ok(())
    }

    /// Helper function to fetch a group with its members
    async fn fetch_group_with_members(&self, tenant_id: u32, id: &str) -> AppResult<Option<Group>> {
        // Return None for empty IDs
        if id.is_empty() {
            return Ok(None);
        }

        // Already validated UUID format in calling functions, but double-check
        if uuid::Uuid::parse_str(id).is_err() {
            return Ok(None);
        }
        let table_name = format!("t{}_groups", tenant_id);
        let sql = format!(
            "SELECT id, display_name, external_id, data_orig, data_norm, version, created_at, updated_at FROM {} WHERE id = $1::uuid",
            table_name
        );

        let row = sqlx::query(audited(&sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to find group: {}", e)))?;

        match row {
            Some(row) => {
                let mut group: Group = serde_json::from_value(row.get("data_orig"))
                    .map_err(AppError::Serialization)?;

                // `resourceType`, `created`, `lastModified`, and `version` are
                // server-owned per RFC 7643 §7 (mutability: readOnly) and are
                // always rebuilt here from the authoritative `created_at`,
                // `updated_at`, and `version` database columns -- never from
                // whatever happens to be stored in `data_orig`'s `meta`.
                // `location` is set later by the resource handler, so any
                // existing value is preserved as-is.
                let version: i64 = row.get("version");
                let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");
                let updated_at: chrono::DateTime<chrono::Utc> = row.get("updated_at");
                let existing_location = group.meta().as_ref().and_then(|m| m.location.clone());
                let meta = scim_v2::models::scim_schema::Meta {
                    resource_type: Some("Group".to_string()),
                    created: Some(crate::utils::format_scim_datetime(created_at)),
                    last_modified: Some(crate::utils::format_scim_datetime(updated_at)),
                    location: existing_location,
                    version: Some(format!("W/\"{}\"", version)),
                };
                *group.meta_mut() = Some(meta);

                // Fetch members
                let members = self.fetch_group_members(tenant_id, id).await?;
                *group.members_mut() = if members.is_empty() {
                    None
                } else {
                    Some(members)
                };

                Ok(Some(group))
            }
            None => Ok(None),
        }
    }

    /// Helper function to fetch group members
    async fn fetch_group_members(
        &self,
        tenant_id: u32,
        group_id: &str,
    ) -> AppResult<Vec<scim_v2::models::group::Member>> {
        let users_table = format!("t{}_users", tenant_id);
        let groups_table = format!("t{}_groups", tenant_id);
        let memberships_table = format!("t{}_group_memberships", tenant_id);

        let sql = format!(
            r#"
            SELECT 
                m.member_id,
                m.member_type,
                CASE 
                    WHEN m.member_type = 'User' THEN COALESCE(u.data_orig->>'displayName', u.data_orig->'name'->>'formatted', CONCAT(u.data_orig->'name'->>'givenName', ' ', u.data_orig->'name'->>'familyName'))
                    WHEN m.member_type = 'Group' THEN g.data_orig->>'displayName'
                END as display_name
            FROM {} m
            LEFT JOIN {} u ON m.member_id = u.id AND m.member_type = 'User'
            LEFT JOIN {} g ON m.member_id = g.id AND m.member_type = 'Group'
            WHERE m.group_id = $1::uuid
            ORDER BY m.created_at
            "#,
            memberships_table, users_table, groups_table
        );

        let rows = sqlx::query(audited(&sql))
            .bind(group_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to fetch group members: {}", e)))?;

        let mut members = Vec::new();
        for row in rows {
            let member_id: uuid::Uuid = row.get("member_id");
            let member_id_string = member_id.to_string();
            let member_type: String = row.get("member_type");
            let display_name: Option<String> = row.get("display_name");

            // Construct the proper $ref path based on member type (base URL will be added later)
            let ref_path = match member_type.as_str() {
                "User" => format!("/{}/Users/{}", tenant_id, member_id_string),
                "Group" => format!("/{}/Groups/{}", tenant_id, member_id_string),
                _ => format!("/{}/Resources/{}", tenant_id, member_id_string),
            };

            members.push(scim_v2::models::group::Member {
                value: Some(member_id_string),
                ref_: Some(ref_path),
                display: display_name,
                type_: Some(member_type),
            });
        }

        Ok(members)
    }
}

#[async_trait]
impl GroupUpdater for PostgresGroupUpdater {
    async fn execute_group_update(
        &self,
        tenant_id: u32,
        id: &str,
        data: PreparedGroupUpdateData,
    ) -> AppResult<Option<Group>> {
        // Validate UUID format for PostgreSQL
        if uuid::Uuid::parse_str(id).is_err() {
            return Ok(None);
        }

        // Check for case-insensitive duplicate displayName before update
        self.check_duplicate_display_name(tenant_id, &data.display_name, &data.id)
            .await?;

        // Begin transaction for atomic group + membership update
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Database(format!("Failed to begin transaction: {}", e)))?;

        // Build table names
        let groups_table = format!("t{}_groups", tenant_id);
        let memberships_table = format!("t{}_group_memberships", tenant_id);

        // Update the group record
        let group_sql = format!(
            "UPDATE {} SET display_name = $1, external_id = $2, data_orig = $3, data_norm = $4, version = version + 1, updated_at = $5 WHERE id = $6::uuid",
            groups_table
        );

        let result = sqlx::query(audited(&group_sql))
            .bind(&data.display_name)
            .bind(&data.external_id)
            .bind(&data.data_orig) // PostgreSQL uses JSONB
            .bind(&data.data_norm) // PostgreSQL uses JSONB
            .bind(data.timestamp)
            .bind(&data.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| super::user_update_impl::map_database_error(e, "Group"))?;

        if result.rows_affected() == 0 {
            // Group not found
            return Ok(None);
        }

        // Delete existing group memberships
        let delete_members_sql = format!(
            "DELETE FROM {} WHERE group_id = $1::uuid",
            memberships_table
        );

        sqlx::query(audited(&delete_members_sql))
            .bind(&data.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AppError::Database(format!("Failed to delete group memberships: {}", e))
            })?;

        // Insert new group memberships if present
        if let Some(members) = &data.members {
            let insert_member_sql = format!(
                "INSERT INTO {} (group_id, member_id, member_type) VALUES ($1::uuid, $2::uuid, $3)",
                memberships_table
            );

            for member in members {
                if let Some(member_id) = &member.value {
                    let member_type = member.type_.as_deref().unwrap_or("User");

                    sqlx::query(audited(&insert_member_sql))
                        .bind(&data.id)
                        .bind(member_id)
                        .bind(member_type)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            AppError::Database(format!("Failed to insert group member: {}", e))
                        })?;
                }
            }
        }

        // Commit transaction
        tx.commit()
            .await
            .map_err(|e| AppError::Database(format!("Failed to commit transaction: {}", e)))?;

        // Fetch the updated group with properly populated members
        self.fetch_group_with_members(tenant_id, &data.id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(dead_code)]
    async fn create_test_pool() -> PgPool {
        // Note: This would need a real PostgreSQL instance for integration tests
        // For unit tests, we just verify the updater can be created
        PgPool::connect("postgresql://localhost/test")
            .await
            .unwrap()
    }

    #[test]
    fn test_validate_uuid_format() {
        // Valid UUID
        assert!(uuid::Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").is_ok());

        // Invalid UUID
        assert!(uuid::Uuid::parse_str("not-a-uuid").is_err());
        assert!(uuid::Uuid::parse_str("").is_err());
    }
}
