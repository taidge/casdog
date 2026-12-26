use chrono::Utc;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::{
    AssignPermissionRequest, CreatePermissionRequest, Permission, PermissionListResponse,
    PermissionQuery, PermissionResponse, UpdatePermissionRequest,
};

#[derive(Clone)]
pub struct PermissionService {
    pool: sqlx::PgPool,
}

impl PermissionService {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, req: CreatePermissionRequest) -> AppResult<PermissionResponse> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();

        let mut tx = self.pool.begin().await?;
        let row=sqlx::query_as::<_, Permission>("INSERT INTO permissions (id, owner, name, display_name, description, resource_type, resources, actions, effect, is_enabled, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING *")
.bind(&id)
.bind(&req.owner)
.bind(&req.name)
.bind(&req.display_name)
.bind(&req.description)
.bind(&req.resource_type)
.bind(&req.resources)
.bind(&req.actions)
.bind(req.effect.as_deref().unwrap_or("allow"))
.bind(req.is_enabled.unwrap_or(true))
.bind(now)
.bind(now).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(row.into())
    }
    pub async fn get_by_id(&self, id: &str) -> AppResult<PermissionResponse> {
        let row = sqlx::query_as::<_, Permission>(
            "SELECT * FROM permissions WHERE NOT is_deleted AND id=$1 LIMIT 1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(Into::into)
            .ok_or_else(|| AppError::NotFound("Permission not found".into()))
    }
    pub async fn list(&self, query: PermissionQuery) -> AppResult<PermissionListResponse> {
        let page = query.page.unwrap_or(1).max(1);
        let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
        let offset = (page - 1)
            .checked_mul(page_size)
            .ok_or_else(|| AppError::Validation("Page out of range".into()))?;
        let rows=sqlx::query_as::<_,Permission>("SELECT * FROM permissions WHERE NOT is_deleted AND ($1::text IS NULL OR owner=$1) ORDER BY created_at DESC,id LIMIT $2 OFFSET $3").bind(query.owner.as_deref()).bind(page_size).bind(offset).fetch_all(&self.pool).await?;
        let total=sqlx::query_scalar("SELECT count(*) FROM permissions WHERE NOT is_deleted AND ($1::text IS NULL OR owner=$1)").bind(query.owner.as_deref()).fetch_one(&self.pool).await?;
        Ok(PermissionListResponse {
            data: rows.into_iter().map(Into::into).collect(),
            total,
            page,
            page_size,
        })
    }
    pub async fn update(
        &self,
        id: &str,
        req: UpdatePermissionRequest,
    ) -> AppResult<PermissionResponse> {
        let mut tx = self.pool.begin().await?;
        let mut permission = sqlx::query_as::<_, Permission>(
            "SELECT * FROM permissions WHERE NOT is_deleted AND id=$1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("Permission not found".into()))?;
        if let Some(display_name) = req.display_name {
            permission.display_name = display_name;
        }
        if let Some(description) = req.description {
            permission.description = Some(description);
        }
        if let Some(resource_type) = req.resource_type {
            permission.resource_type = resource_type;
        }
        if let Some(resources) = req.resources {
            permission.resources = resources;
        }
        if let Some(actions) = req.actions {
            permission.actions = actions;
        }
        if let Some(effect) = req.effect {
            permission.effect = effect;
        }
        if let Some(is_enabled) = req.is_enabled {
            permission.is_enabled = is_enabled;
        }
        permission.updated_at = Utc::now();

        let row=sqlx::query_as::<_,Permission>("UPDATE permissions SET display_name=$2, description=$3, resource_type=$4, resources=$5, actions=$6, effect=$7, is_enabled=$8, updated_at=$9 WHERE id=$1 RETURNING *").bind(id)
.bind(&permission.display_name)
.bind(&permission.description)
.bind(&permission.resource_type)
.bind(&permission.resources)
.bind(&permission.actions)
.bind(&permission.effect)
.bind(permission.is_enabled)
.bind(permission.updated_at).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(row.into())
    }
    pub async fn delete(&self, id: &str) -> AppResult<()> {
        if sqlx::query("UPDATE permissions SET is_deleted=true,updated_at=now() WHERE id=$1 AND NOT is_deleted").bind(id).execute(&self.pool).await?.rows_affected()==0 {
 return Err(AppError::NotFound("Record not found".into()))
 }
        Ok(())
    }
    pub async fn assign_permission(&self, req: AssignPermissionRequest) -> AppResult<()> {
        sqlx::query("INSERT INTO role_permissions(id,role_id,permission_id) VALUES ($1,$2,$3) ON CONFLICT (role_id,permission_id) DO NOTHING").bind(Uuid::new_v4().to_string()).bind(req.role_id).bind(req.permission_id).execute(&self.pool).await?;
        Ok(())
    }
    pub async fn remove_permission(&self, role_id: &str, permission_id: &str) -> AppResult<()> {
        if sqlx::query("DELETE FROM role_permissions WHERE role_id=$1 AND permission_id=$2")
            .bind(role_id)
            .bind(permission_id)
            .execute(&self.pool)
            .await?
            .rows_affected()
            == 0
        {
            return Err(AppError::NotFound("Assignment not found".into()));
        }
        Ok(())
    }
    pub async fn get_role_permissions(&self, role_id: &str) -> AppResult<Vec<PermissionResponse>> {
        let rows=sqlx::query_as::<_,Permission>("SELECT p.* FROM permissions p JOIN role_permissions rp ON p.id=rp.permission_id WHERE rp.role_id=$1 AND NOT p.is_deleted ORDER BY p.id").bind(role_id).fetch_all(&self.pool).await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}
