use async_trait::async_trait;
use scim_v2::models::user::Group as UserGroup;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::super::user_read::UserReader;
use crate::backend::database::filter::FilterConverter;
use crate::backend::database::sql::audited;
use crate::error::{AppError, AppResult};
use crate::models::User;
use crate::parser::filter_operator::FilterOperator;
use crate::parser::ResourceType;
use crate::parser::{SortOrder, SortSpec};

/// PostgreSQL-specific implementation of UserReader
pub struct PostgresUserReader {
    pool: PgPool,
}

impl PostgresUserReader {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Generate table name for a resource type and tenant
    fn table_name(&self, resource: &str, tenant_id: u32) -> String {
        format!("t{}_{}", tenant_id, resource)
    }

    /// Get users table name for a tenant
    fn users_table(&self, tenant_id: u32) -> String {
        self.table_name("users", tenant_id)
    }

    /// Get groups table name for a tenant
    fn groups_table(&self, tenant_id: u32) -> String {
        self.table_name("groups", tenant_id)
    }

    /// Get group memberships table name for a tenant
    fn memberships_table(&self, tenant_id: u32) -> String {
        self.table_name("group_memberships", tenant_id)
    }

    /// Convert SCIM attribute to PostgreSQL column or JSON path for sorting
    fn get_sort_column(&self, sort_spec: &SortSpec) -> AppResult<String> {
        match sort_spec.attribute.as_str() {
            // Special attributes stored in dedicated columns
            "userName" => Ok("LOWER(username)".to_string()),
            "displayName" => Ok("LOWER(display_name)".to_string()),
            "id" => Ok("id".to_string()),
            "externalId" => Ok("external_id".to_string()),
            "meta.created" => Ok("created_at".to_string()),
            "meta.lastModified" => Ok("updated_at".to_string()),
            // JSON attributes - use case-insensitive sorting
            _ => {
                // Normalize attribute name to lowercase for JSON path
                crate::backend::database::attr_path::validate_sort_attribute(&sort_spec.attribute)?;
                let normalized_attr = sort_spec.attribute.to_lowercase();
                let json_path = normalized_attr;
                Ok(format!("LOWER(data_orig->>'{}')", json_path))
            }
        }
    }

    /// Build ORDER BY clause from SortSpec
    fn build_order_by(&self, sort_spec: Option<&SortSpec>) -> AppResult<String> {
        match sort_spec {
            Some(spec) => {
                let column = self.get_sort_column(spec)?;
                let direction = match spec.order {
                    SortOrder::Ascending => "ASC",
                    SortOrder::Descending => "DESC",
                };
                Ok(format!(" ORDER BY {} {}", column, direction))
            }
            None => Ok(" ORDER BY created_at".to_string()), // Default sort
        }
    }

    /// Helper function to fetch a user with or without groups
    async fn fetch_user_with_groups_optional(
        &self,
        tenant_id: u32,
        id: &str,
        include_groups: bool,
    ) -> AppResult<Option<User>> {
        let table_name = self.users_table(tenant_id);
        let sql = format!(
            "SELECT id, username, external_id, data_orig, data_norm, version, created_at, updated_at FROM {} WHERE id = $1::uuid",
            table_name
        );

        let row = sqlx::query(audited(&sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to find user: {}", e)))?;

        match row {
            Some(row) => {
                let mut user: User = serde_json::from_value(row.get("data_orig"))
                    .map_err(AppError::Serialization)?;

                // Ensure ID is set from database (in case data_orig doesn't have it)
                let db_id: Uuid = row.get("id");
                *user.id_mut() = Some(db_id.to_string());

                // Remove password from response
                *user.password_mut() = None;

                // `resourceType`, `created`, `lastModified`, and `version` are
                // server-owned per RFC 7643 §7 (mutability: readOnly) and are
                // always rebuilt here from the authoritative `created_at`,
                // `updated_at`, and `version` database columns -- never from
                // whatever happens to be stored in `data_orig`'s `meta`
                // (which could otherwise carry a client-supplied value that
                // should have been ignored on write). `location` is set
                // later by the resource handler, so any existing value is
                // preserved as-is.
                let version: i64 = row.get("version");
                let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");
                let updated_at: chrono::DateTime<chrono::Utc> = row.get("updated_at");
                let existing_location = user.meta().as_ref().and_then(|m| m.location.clone());
                let meta = scim_v2::models::scim_schema::Meta {
                    resource_type: Some("User".to_string()),
                    created: Some(crate::utils::format_scim_datetime(created_at)),
                    last_modified: Some(crate::utils::format_scim_datetime(updated_at)),
                    location: existing_location,
                    version: Some(format!("W/\"{}\"", version)),
                };
                *user.meta_mut() = Some(meta);

                // Only fetch groups if include_groups is true
                if include_groups {
                    let groups = self.fetch_user_groups(tenant_id, id).await?;
                    *user.groups_mut() = Some(groups);
                } else {
                    // Set groups to None when not including groups (optimization)
                    *user.groups_mut() = None;
                }

                Ok(Some(user))
            }
            None => Ok(None),
        }
    }

    /// Helper function to fetch groups that a user belongs to
    async fn fetch_user_groups(&self, tenant_id: u32, user_id: &str) -> AppResult<Vec<UserGroup>> {
        let groups_table = self.groups_table(tenant_id);
        let memberships_table = self.memberships_table(tenant_id);

        let sql = format!(
            r#"
            SELECT 
                g.id,
                g.data_orig->>'displayName' as display_name
            FROM {} g
            INNER JOIN {} m ON g.id = m.group_id
            WHERE m.member_id = $1::uuid AND m.member_type = 'User'
            ORDER BY g.created_at
            "#,
            groups_table, memberships_table
        );

        let rows = sqlx::query(audited(&sql))
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to fetch user groups: {}", e)))?;

        let mut groups = Vec::new();
        for row in rows {
            let group_id: Uuid = row.get("id");
            let group_id_string = group_id.to_string();
            let display_name: Option<String> = row.get("display_name");

            // TODO: We should get the base URL from configuration/context
            // For now, we'll use a format that works with the test expectations
            // In production, this should come from the request context or configuration
            // Generate relative URL that will be fixed by the resource handler
            let ref_url = format!("/{}/Groups/{}", tenant_id, group_id_string);

            groups.push(UserGroup {
                value: Some(group_id_string),
                ref_: Some(ref_url),
                display: display_name,
                type_: Some("direct".to_string()),
            });
        }

        Ok(groups)
    }

    /// Create a filter converter for this tenant
    fn filter_converter(
        &self,
    ) -> crate::backend::database::postgres::filter_impl::PostgresFilterConverter {
        crate::backend::database::postgres::filter_impl::PostgresFilterConverter::new()
    }
}

#[async_trait]
impl UserReader for PostgresUserReader {
    async fn find_user_by_id(
        &self,
        tenant_id: u32,
        id: &str,
        include_groups: bool,
    ) -> AppResult<Option<User>> {
        self.fetch_user_with_groups_optional(tenant_id, id, include_groups)
            .await
    }

    async fn find_user_by_username(
        &self,
        tenant_id: u32,
        username: &str,
        include_groups: bool,
    ) -> AppResult<Option<User>> {
        let table_name = self.users_table(tenant_id);
        let sql = format!(
            "SELECT id FROM {} WHERE LOWER(username) = LOWER($1)",
            table_name
        );

        let row = sqlx::query(audited(&sql))
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to find user by username: {}", e)))?;

        match row {
            Some(row) => {
                let id: Uuid = row.get("id");
                let id_string = id.to_string();
                self.fetch_user_with_groups_optional(tenant_id, &id_string, include_groups)
                    .await
            }
            None => Ok(None),
        }
    }

    async fn find_all_users(
        &self,
        tenant_id: u32,
        start_index: Option<i64>,
        count: Option<i64>,
        include_groups: bool,
    ) -> AppResult<(Vec<User>, i64)> {
        let table_name = self.users_table(tenant_id);

        // Get total count
        let count_sql = format!("SELECT COUNT(*) FROM {}", table_name);
        let total: (i64,) = sqlx::query_as(audited(&count_sql))
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to count users: {}", e)))?;

        // Get users with pagination
        let offset = start_index.unwrap_or(1).saturating_sub(1).max(0);
        let limit = count.unwrap_or(100).min(1000); // Max 1000 per page

        let sql = format!(
            "SELECT id, username, external_id, data_orig, data_norm, created_at, updated_at FROM {} ORDER BY created_at LIMIT $1 OFFSET $2",
            table_name
        );

        let rows = sqlx::query(audited(&sql))
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to fetch users: {}", e)))?;

        let mut users = Vec::new();
        for row in rows {
            let id: Uuid = row.get("id");
            let id_string = id.to_string();
            if let Some(user) = self
                .fetch_user_with_groups_optional(tenant_id, &id_string, include_groups)
                .await?
            {
                users.push(user);
            }
        }

        Ok((users, total.0))
    }

    async fn find_all_users_sorted(
        &self,
        tenant_id: u32,
        start_index: Option<i64>,
        count: Option<i64>,
        sort_spec: Option<&SortSpec>,
        include_groups: bool,
    ) -> AppResult<(Vec<User>, i64)> {
        if sort_spec.is_none() {
            return self
                .find_all_users(tenant_id, start_index, count, include_groups)
                .await;
        }

        let table_name = self.users_table(tenant_id);

        // Get total count
        let count_sql = format!("SELECT COUNT(*) FROM {}", table_name);
        let total: (i64,) = sqlx::query_as(audited(&count_sql))
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to count users: {}", e)))?;

        // Get users with pagination and sorting
        let offset = start_index.unwrap_or(1).saturating_sub(1).max(0);
        let limit = count.unwrap_or(100).min(1000); // Max 1000 per page

        let order_by = self.build_order_by(sort_spec)?;
        let sql = format!(
            "SELECT id, username, external_id, data_orig, data_norm, created_at, updated_at FROM {}{} LIMIT $1 OFFSET $2",
            table_name, order_by
        );

        let rows = sqlx::query(audited(&sql))
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to fetch sorted users: {}", e)))?;

        let mut users = Vec::new();
        for row in rows {
            let id: Uuid = row.get("id");
            let id_string = id.to_string();
            if let Some(user) = self
                .fetch_user_with_groups_optional(tenant_id, &id_string, include_groups)
                .await?
            {
                users.push(user);
            }
        }

        Ok((users, total.0))
    }

    async fn find_users_by_filter(
        &self,
        tenant_id: u32,
        filter: &FilterOperator,
        start_index: Option<i64>,
        count: Option<i64>,
        sort_spec: Option<&SortSpec>,
        include_groups: bool,
    ) -> AppResult<(Vec<User>, i64)> {
        let table_name = self.users_table(tenant_id);

        // Convert filter to SQL
        let (where_clause, params) = self
            .filter_converter()
            .to_where_clause(filter, ResourceType::User)?;

        // Get total count with filter
        let count_sql = format!(
            "SELECT COUNT(*) FROM {} WHERE ({})",
            table_name, where_clause
        );

        let mut count_query = sqlx::query_as::<_, (i64,)>(audited(&count_sql));
        for param in &params {
            count_query = count_query.bind(param);
        }

        let total = count_query
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to count filtered users: {}", e)))?
            .0;

        // Get users with filter and pagination
        let offset = start_index.unwrap_or(1).saturating_sub(1).max(0);
        let limit = count.unwrap_or(100).min(1000);

        let order_by = self.build_order_by(sort_spec)?;
        let sql = format!(
            "SELECT id, username, external_id, data_orig, data_norm, created_at, updated_at FROM {} WHERE ({}){} LIMIT ${} OFFSET ${}",
            table_name, where_clause, order_by, params.len() + 1, params.len() + 2
        );

        let mut query = sqlx::query(audited(&sql));
        for param in &params {
            query = query.bind(param);
        }
        query = query.bind(limit).bind(offset);

        let rows = query
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to fetch filtered users: {}", e)))?;

        let mut users = Vec::new();
        for row in rows {
            let id: Uuid = row.get("id");
            let id_string = id.to_string();
            if let Some(user) = self
                .fetch_user_with_groups_optional(tenant_id, &id_string, include_groups)
                .await?
            {
                users.push(user);
            }
        }

        Ok((users, total))
    }

    async fn find_users_by_group_id(
        &self,
        tenant_id: u32,
        group_id: &str,
        include_groups: bool,
    ) -> AppResult<Vec<User>> {
        let users_table = self.users_table(tenant_id);
        let memberships_table = self.memberships_table(tenant_id);

        let sql = format!(
            r#"
            SELECT u.id, u.username, u.external_id, u.data_orig, u.data_norm, u.created_at, u.updated_at
            FROM {} u
            INNER JOIN {} m ON u.id = m.member_id
            WHERE m.group_id = $1::uuid AND m.member_type = 'User'
            ORDER BY u.created_at
            "#,
            users_table, memberships_table
        );

        let rows = sqlx::query(audited(&sql))
            .bind(group_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Database(format!("Failed to find users by group: {}", e)))?;

        let mut users = Vec::new();
        for row in rows {
            let id: Uuid = row.get("id");
            let id_string = id.to_string();
            if let Some(user) = self
                .fetch_user_with_groups_optional(tenant_id, &id_string, include_groups)
                .await?
            {
                users.push(user);
            }
        }

        Ok(users)
    }
}
