use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHasher, SaltString};
use chrono::Utc;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::{
    CreateUserRequest, PageQuery, UpdateUserRequest, User, UserListResponse, UserResponse,
};

#[derive(Clone)]
pub struct UserService {
    pool: sqlx::PgPool,
}

impl UserService {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &sqlx::PgPool {
        &self.pool
    }

    pub fn hash_password(password: &str) -> AppResult<String> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        let password_hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| AppError::Internal(format!("Password hashing failed: {}", e)))?
            .to_string();
        Ok(password_hash)
    }

    pub fn verify_password(password: &str, password_hash: &str) -> AppResult<bool> {
        crate::services::password_service::PasswordService::verify_password(
            password,
            password_hash,
            "argon2",
            None,
        )
    }

    pub async fn create(&self, req: CreateUserRequest) -> AppResult<UserResponse> {
        self.create_with_invitation(req, None).await
    }
    pub(crate) async fn create_with_invitation(
        &self,
        req: CreateUserRequest,
        code: Option<&str>,
    ) -> AppResult<UserResponse> {
        let id = Uuid::new_v4().to_string();
        let pw_hash = req
            .password
            .as_deref()
            .map(Self::hash_password)
            .transpose()?
            .unwrap_or_default();
        let now = Utc::now();
        let mut tx = self.pool.begin().await?;
        let invitation = match code.filter(|v| !v.is_empty()) {
            Some(c) => Some(
                super::InvitationService::redeem(
                    &mut tx,
                    &req.owner,
                    c,
                    req.signup_application.as_deref(),
                )
                .await?,
            ),
            None => None,
        };
        let user=sqlx::query_as::<_, User>("INSERT INTO users (id, owner, name, password_hash, display_name, email, phone, avatar, is_admin, user_type, first_name, last_name, country_code, region, location, affiliation, tag, language, gender, birthday, education, bio, homepage, signup_application, id_card_type, id_card, real_name, properties, created_at, updated_at, invitation) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31) RETURNING *")
.bind(&id)
.bind(&req.owner)
.bind(&req.name)
.bind(&pw_hash)
.bind(&req.display_name)
.bind(&req.email)
.bind(&req.phone)
.bind(&req.avatar)
.bind(req.is_admin.unwrap_or(false))
.bind(&req.user_type)
.bind(&req.first_name)
.bind(&req.last_name)
.bind(&req.country_code)
.bind(&req.region)
.bind(&req.location)
.bind(&req.affiliation)
.bind(&req.tag)
.bind(&req.language)
.bind(&req.gender)
.bind(&req.birthday)
.bind(&req.education)
.bind(&req.bio)
.bind(&req.homepage)
.bind(&req.signup_application)
.bind(&req.id_card_type)
.bind(&req.id_card)
.bind(&req.real_name)
.bind(&req.properties)
.bind(now)
.bind(now)
.bind(invitation).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(user.into())
    }
    pub async fn get_by_id(&self, id: &str) -> AppResult<UserResponse> {
        Ok(self.get_by_id_internal(id).await?.into())
    }
    pub async fn get_by_id_internal(&self, id: &str) -> AppResult<User> {
        let row =
            sqlx::query_as::<_, User>("SELECT * FROM users WHERE NOT is_deleted AND id=$1 LIMIT 1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        row.ok_or_else(|| AppError::NotFound("User not found".into()))
    }
    pub async fn get_by_name(&self, owner: &str, name: &str) -> AppResult<User> {
        let row = sqlx::query_as::<_, User>(
            "SELECT * FROM users WHERE NOT is_deleted AND owner=$1 AND name=$2 LIMIT 1",
        )
        .bind(owner)
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        row.ok_or_else(|| AppError::NotFound("User not found".into()))
    }
    pub async fn get_by_email(&self, email: &str) -> AppResult<Option<User>> {
        let row = sqlx::query_as::<_, User>(
            "SELECT * FROM users WHERE NOT is_deleted AND email=$1 LIMIT 1",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }
    pub async fn get_by_phone(&self, phone: &str) -> AppResult<Option<User>> {
        let row = sqlx::query_as::<_, User>(
            "SELECT * FROM users WHERE NOT is_deleted AND phone=$1 LIMIT 1",
        )
        .bind(phone)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }
    pub async fn list(
        &self,
        owner: Option<&str>,
        user: Option<&str>,
        query: PageQuery,
    ) -> AppResult<UserListResponse> {
        let rows=sqlx::query_as::<_,User>("SELECT * FROM users WHERE NOT is_deleted AND ($1::text IS NULL OR owner=$1) AND ($2::text IS NULL OR id=$2)
 AND ($3::timestamptz IS NULL OR (created_at,id)<($3,$4))
 AND strpos(lower(concat_ws(' ',name,display_name,email,owner,id)),lower($5))>0
 ORDER BY created_at DESC,id DESC LIMIT $6")
 .bind(owner).bind(user).bind(query.before).bind(&query.id).bind(&query.search).bind(query.limit+1).fetch_all(&self.pool).await?;
        Ok(
            query.page(rows.into_iter().map(UserResponse::from).collect(), |v| {
                (v.created_at, &v.id)
            }),
        )
    }

    pub async fn update(&self, id: &str, req: UpdateUserRequest) -> AppResult<UserResponse> {
        let mut q = sqlx::QueryBuilder::new(
            "UPDATE users SET updated_at=clock_timestamp(),profile_version=profile_version+1",
        );
        macro_rules! patch {
    ($($field:ident),* $(,)?)=>{$(if let Some(value)=req.$field {
        q.push(concat!(", ",stringify!($field),"=")).push_bind(value);
    })*}
 }
        patch!(
            display_name,
            email,
            phone,
            avatar,
            first_name,
            last_name,
            avatar_type,
            permanent_avatar,
            country_code,
            region,
            location,
            address,
            affiliation,
            title,
            homepage,
            bio,
            id_card_type,
            id_card,
            real_name,
            tag,
            language,
            gender,
            birthday,
            education,
            score,
            karma,
            signup_application,
            properties,
            custom,
            groups,
            managed_accounts,
            ip_whitelist
        );
        q.push(" WHERE NOT is_deleted AND id=").push_bind(id);
        if let Some(version) = req.profile_version {
            q.push(" AND profile_version=").push_bind(version);
        }
        q.push(" RETURNING *");
        let updated = q
            .build_query_as::<User>()
            .fetch_optional(&self.pool)
            .await?;
        match updated {
            Some(u) => Ok(u.into()),
            None if req.profile_version.is_some() => Err(AppError::Conflict(
                "User changed since it was loaded".into(),
            )),
            None => Err(AppError::NotFound("User not found".into())),
        }
    }
    pub async fn change_access(
        &self,
        id: &str,
        req: crate::models::user::ChangeUserAccess,
    ) -> AppResult<UserResponse> {
        let row = sqlx::query_as::<_, User>(
            "UPDATE users SET is_admin=COALESCE($3,is_admin),
        is_forbidden=COALESCE($4,is_forbidden),is_verified=COALESCE($5,is_verified),
        need_update_password=COALESCE($6,need_update_password),
        updated_at=now(),profile_version=profile_version+1
        WHERE id=$1 AND NOT is_deleted AND profile_version=$2 RETURNING *",
        )
        .bind(id)
        .bind(req.profile_version)
        .bind(req.is_admin)
        .bind(req.is_forbidden)
        .bind(req.is_verified)
        .bind(req.need_update_password)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| AppError::Conflict("User changed since it was loaded".into()))?;
        Ok(row.into())
    }

    pub async fn delete(&self, id: &str) -> AppResult<()> {
        if sqlx::query(
            "UPDATE users SET is_deleted=true,updated_at=now() WHERE id=$1 AND NOT is_deleted",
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

    pub async fn update_signin_tracking(
        &self,
        id: &str,
        success: bool,
        ip: Option<&str>,
    ) -> AppResult<()> {
        let now = Utc::now().to_rfc3339();
        if success {
            sqlx::query("UPDATE users SET last_signin_time=$2,last_signin_ip=$3,signin_wrong_times=0,is_online=true,updated_at=now() WHERE id=$1").bind(id).bind(now).bind(ip).execute(&self.pool).await?;
        } else {
            sqlx::query("UPDATE users SET last_signin_wrong_time=$2,signin_wrong_times=signin_wrong_times+1,updated_at=now() WHERE id=$1").bind(id).bind(now).execute(&self.pool).await?;
        }
        Ok(())
    }
    pub async fn set_online_status(&self, id: &str, online: bool) -> AppResult<()> {
        sqlx::query("UPDATE users SET is_online=$2,updated_at=now() WHERE id=$1")
            .bind(id)
            .bind(online)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
    pub async fn link_provider(
        &self,
        id: &str,
        provider_name: &str,
        provider_user_id: &str,
    ) -> AppResult<()> {
        sqlx::query("UPDATE users SET provider_ids=coalesce(provider_ids,'{}'::jsonb)||jsonb_build_object($2::text,$3::text),updated_at=now() WHERE id=$1").bind(id).bind(provider_name).bind(provider_user_id).execute(&self.pool).await?;
        Ok(())
    }
    pub async fn unlink_provider(&self, id: &str, provider_name: &str) -> AppResult<()> {
        sqlx::query(
            "UPDATE users SET provider_ids=provider_ids-$2::text,updated_at=now() WHERE id=$1",
        )
        .bind(id)
        .bind(provider_name)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
