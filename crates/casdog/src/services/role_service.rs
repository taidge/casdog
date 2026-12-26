use chrono::Utc;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::{
    AssignRoleRequest, CreateRoleRequest, Role, RoleListResponse, RoleQuery, RoleResponse,
    UpdateRoleRequest,
};

#[derive(Clone)]
pub struct RoleService {
    pool: sqlx::PgPool,
}

impl RoleService {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, req: CreateRoleRequest) -> AppResult<RoleResponse> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();

        let mut tx = self.pool.begin().await?;
        let row=sqlx::query_as::<_, Role>("INSERT INTO roles (id, owner, name, display_name, description, is_enabled, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *")
.bind(&id)
.bind(&req.owner)
.bind(&req.name)
.bind(&req.display_name)
.bind(&req.description)
.bind(req.is_enabled.unwrap_or(true))
.bind(now)
.bind(now).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(row.into())
    }
    pub async fn get_by_id(&self, id: &str) -> AppResult<RoleResponse> {
        let row =
            sqlx::query_as::<_, Role>("SELECT * FROM roles WHERE NOT is_deleted AND id=$1 LIMIT 1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        row.map(Into::into)
            .ok_or_else(|| AppError::NotFound("Role not found".into()))
    }
    pub async fn list(&self, query: RoleQuery) -> AppResult<RoleListResponse> {
        let page = query.page.unwrap_or(1).max(1);
        let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
        let offset = (page - 1)
            .checked_mul(page_size)
            .ok_or_else(|| AppError::Validation("Page out of range".into()))?;
        let rows=sqlx::query_as::<_,Role>("SELECT * FROM roles WHERE NOT is_deleted AND ($1::text IS NULL OR owner=$1) ORDER BY created_at DESC,id LIMIT $2 OFFSET $3").bind(query.owner.as_deref()).bind(page_size).bind(offset).fetch_all(&self.pool).await?;
        let total = sqlx::query_scalar(
            "SELECT count(*) FROM roles WHERE NOT is_deleted AND ($1::text IS NULL OR owner=$1)",
        )
        .bind(query.owner.as_deref())
        .fetch_one(&self.pool)
        .await?;
        Ok(RoleListResponse {
            data: rows.into_iter().map(Into::into).collect(),
            total,
            page,
            page_size,
        })
    }
    pub async fn update(&self, id: &str, req: UpdateRoleRequest) -> AppResult<RoleResponse> {
        let mut tx = self.pool.begin().await?;
        let mut role = sqlx::query_as::<_, Role>(
            "SELECT * FROM roles WHERE NOT is_deleted AND id=$1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("Role not found".into()))?;
        if let Some(display_name) = req.display_name {
            role.display_name = display_name;
        }
        if let Some(description) = req.description {
            role.description = Some(description);
        }
        if let Some(is_enabled) = req.is_enabled {
            role.is_enabled = is_enabled;
        }
        role.updated_at = Utc::now();

        let row=sqlx::query_as::<_,Role>("UPDATE roles SET display_name=$2, description=$3, is_enabled=$4, updated_at=$5 WHERE id=$1 RETURNING *").bind(id)
.bind(&role.display_name)
.bind(&role.description)
.bind(role.is_enabled)
.bind(role.updated_at).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(row.into())
    }
    pub async fn delete(&self, id: &str) -> AppResult<()> {
        if sqlx::query(
            "UPDATE roles SET is_deleted=true,updated_at=now() WHERE id=$1 AND NOT is_deleted",
        )
        .bind(id)
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 0
        {
            return Err(AppError::NotFound("Record not found".into()));
        }
        Ok(())
    }
    pub async fn assign_role(&self, req: AssignRoleRequest) -> AppResult<()> {
        sqlx::query("INSERT INTO user_roles(id,user_id,role_id) VALUES ($1,$2,$3) ON CONFLICT (user_id,role_id) DO NOTHING").bind(Uuid::new_v4().to_string()).bind(req.user_id).bind(req.role_id).execute(&self.pool).await?;
        Ok(())
    }
    pub async fn remove_role(&self, user_id: &str, role_id: &str) -> AppResult<()> {
        if sqlx::query("DELETE FROM user_roles WHERE user_id=$1 AND role_id=$2")
            .bind(user_id)
            .bind(role_id)
            .execute(&self.pool)
            .await?
            .rows_affected()
            == 0
        {
            return Err(AppError::NotFound("Assignment not found".into()));
        }
        Ok(())
    }
    pub async fn get_user_roles(&self, user_id: &str) -> AppResult<Vec<RoleResponse>> {
        let rows=sqlx::query_as::<_,Role>("SELECT r.* FROM roles r JOIN users u ON u.id=$1 AND u.owner=r.owner WHERE r.is_deleted=false AND (EXISTS(SELECT 1 FROM user_roles ur WHERE ur.user_id=u.id AND ur.role_id=r.id) OR EXISTS(SELECT 1 FROM active_subscription_roles sr WHERE sr.user_id=u.id AND sr.role_id=r.id)) ORDER BY r.owner,r.name").bind(user_id).fetch_all(&self.pool).await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}
