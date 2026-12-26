use chrono::Utc;
use rand::Rng;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::error::{AppError, AppResult};
use crate::models::{
    Application, CreateTokenRequest, IntrospectResponse, OAuthTokenResponse, Token, TokenResponse,
    UpdateTokenRequest,
};
use crate::services::UserService;
use crate::services::id_token_service::IdTokenService;

pub struct TokenService;

impl TokenService {
    pub async fn list(
        pool: &sqlx::PgPool,
        owner: Option<&str>,
        page: i64,
        page_size: i64,
    ) -> AppResult<(Vec<TokenResponse>, i64)> {
        let page_size = page_size.clamp(1, 100);
        let offset = (page.max(1) - 1)
            .checked_mul(page_size)
            .ok_or_else(|| AppError::Validation("Invalid page".into()))?;
        let token_list=sqlx::query_as::<_,Token>("SELECT * FROM tokens WHERE $1::text IS NULL OR owner=$1 ORDER BY created_at DESC,id LIMIT $2 OFFSET $3").bind(owner).bind(page_size).bind(offset).fetch_all(pool).await?;
        let total =
            sqlx::query_scalar("SELECT count(*) FROM tokens WHERE $1::text IS NULL OR owner=$1")
                .bind(owner)
                .fetch_one(pool)
                .await?;
        Ok((token_list.into_iter().map(Into::into).collect(), total))
    }
    pub async fn get_by_id(pool: &sqlx::PgPool, id: &str) -> AppResult<TokenResponse> {
        let row = sqlx::query_as::<_, Token>("SELECT * FROM tokens WHERE id=$1")
            .bind(id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::NotFound("Token not found".into()))?;
        Ok(row.into())
    }
    pub async fn get_by_access_token(pool: &sqlx::PgPool, access_token: &str) -> AppResult<Token> {
        let row = sqlx::query_as::<_, Token>("SELECT * FROM tokens WHERE access_token=$1")
            .bind(access_token)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::NotFound("Token not found".into()))?;
        Ok(row)
    }
    pub async fn get_by_refresh_token(
        pool: &sqlx::PgPool,
        refresh_token: &str,
    ) -> AppResult<Token> {
        let row = sqlx::query_as::<_, Token>("SELECT * FROM tokens WHERE refresh_token=$1")
            .bind(refresh_token)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::NotFound("Token not found".into()))?;
        Ok(row)
    }
    pub async fn get_by_code(pool: &sqlx::PgPool, code: &str) -> AppResult<Token> {
        let row =
            sqlx::query_as::<_, Token>("SELECT * FROM tokens WHERE code=$1 AND NOT code_is_used")
                .bind(code)
                .fetch_optional(pool)
                .await?
                .ok_or_else(|| AppError::Authentication("Invalid authorization code".into()))?;
        Ok(row)
    }
    pub async fn create(pool: &sqlx::PgPool, req: CreateTokenRequest) -> AppResult<TokenResponse> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let access_token = Self::generate_token();
        let refresh_token = Self::generate_token();
        let expires_in = req.expires_in.unwrap_or(3600 * 24);
        let scope = req.scope.unwrap_or_else(|| "openid profile".to_string());

        let token=sqlx::query_as::<_, Token>("INSERT INTO tokens (id, owner, name, created_at, application, organization, user_id, access_token, refresh_token, expires_in, scope, token_type, code_is_used) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING *")
.bind(&id)
.bind(&req.owner)
.bind(&req.name)
.bind(now)
.bind(&req.application)
.bind(&req.organization)
.bind(&req.user)
.bind(&access_token)
.bind(&refresh_token)
.bind(expires_in)
.bind(&scope)
.bind("Bearer")
.bind(false).fetch_one(pool).await?;
        Ok(token.into())
    }
    pub async fn update(
        pool: &sqlx::PgPool,
        id: &str,
        req: UpdateTokenRequest,
    ) -> AppResult<TokenResponse> {
        let token=sqlx::query_as::<_,Token>("UPDATE tokens SET scope=coalesce($2,scope),expires_in=coalesce($3,expires_in) WHERE id=$1 RETURNING *").bind(id).bind(req.scope).bind(req.expires_in).fetch_one(pool).await?;
        Ok(token.into())
    }
    pub async fn delete(pool: &sqlx::PgPool, id: &str) -> AppResult<()> {
        sqlx::query("DELETE FROM tokens WHERE id=$1")
            .bind(id)
            .execute(pool)
            .await?;
        Ok(())
    }
    pub async fn persist_issued_access_token(
        pool: &mut sqlx::PgConnection,
        owner: &str,
        name: &str,
        application: &str,
        organization: &str,
        user_id: &str,
        access_token: &str,
        expires_in: i64,
        scope: Option<&str>,
    ) -> AppResult<TokenResponse> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let scope = scope.unwrap_or("openid profile");

        let token=sqlx::query_as::<_, Token>("INSERT INTO tokens (id, owner, name, created_at, application, organization, user_id, access_token, expires_in, scope, token_type, code_is_used) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING *")
.bind(&id)
.bind(owner)
.bind(name)
.bind(now)
.bind(application)
.bind(organization)
.bind(user_id)
.bind(access_token)
.bind(expires_in)
.bind(scope)
.bind("Bearer")
.bind(false).fetch_one(pool).await?;
        Ok(token.into())
    }
    pub async fn delete_by_user(pool: &sqlx::PgPool, user_id: &str) -> AppResult<u64> {
        Ok(sqlx::query("DELETE FROM tokens WHERE user_id=$1")
            .bind(user_id)
            .execute(pool)
            .await?
            .rows_affected())
    }
    /// Create an authorization code for the OAuth code flow
    pub async fn create_authorization_code(
        pool: &sqlx::PgPool,
        application: &Application,
        user_id: &str,
        scope: &str,
        nonce: Option<&str>,
        redirect_uri: &str,
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
    ) -> AppResult<String> {
        let user = UserService::new(pool.clone())
            .get_by_id_internal(user_id)
            .await?;
        if user.owner != application.organization || user.is_forbidden || user.is_deleted {
            return Err(AppError::Authorization(
                "User cannot authorize this application".into(),
            ));
        }
        if !application
            .redirect_uris
            .split(|c: char| c == ',' || c.is_whitespace())
            .any(|uri| !uri.is_empty() && uri == redirect_uri)
        {
            return Err(AppError::Authentication("Unregistered redirect URI".into()));
        }
        if code_challenge.is_some()
            && !matches!(code_challenge_method.unwrap_or("plain"), "plain" | "S256")
        {
            return Err(AppError::Validation("Unsupported PKCE method".into()));
        }
        let id = Uuid::new_v4().to_string();
        let code = Self::generate_token();
        let now = Utc::now();

        sqlx::query("INSERT INTO tokens (id, owner, name, created_at, application, organization, user_id, code, access_token, expires_in, scope, token_type, code_challenge, code_challenge_method, code_is_used, code_expire_in, nonce, redirect_uri) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)")
.bind(&id)
.bind(&application.owner)
.bind(&format!("code_{}", id))
.bind(now)
.bind(&application.name)
.bind(&application.organization)
.bind(user_id)
.bind(&code)
.bind("")
.bind(0i64)
.bind(scope)
.bind("Bearer")
.bind(code_challenge)
.bind(code_challenge_method)
.bind(false)
.bind(Some(300i64))
.bind(nonce)
.bind(Some(redirect_uri)).execute(pool).await?;
        Ok(code)
    }
    pub async fn exchange_authorization_code(
        pool: &sqlx::PgPool,
        application: &Application,
        code: &str,
        redirect_uri: Option<&str>,
        code_verifier: Option<&str>,
    ) -> AppResult<OAuthTokenResponse> {
        let token = Self::get_by_code(pool, code).await?;

        let user = UserService::new(pool.clone())
            .get_by_id_internal(&token.user)
            .await?;
        if user.is_deleted || user.is_forbidden || user.owner != application.organization {
            return Err(AppError::Authentication("Account unavailable".into()));
        }
        // Verify the code belongs to this application
        if token.application != application.name
            || token.owner != application.owner
            || token.organization != application.organization
        {
            return Err(AppError::Authentication(
                "Code does not match application".to_string(),
            ));
        }

        if redirect_uri != token.redirect_uri.as_deref() {
            return Err(AppError::Authentication("Redirect URI mismatch".into()));
        }
        if application.client_secret.is_empty() && token.code_challenge.is_none() {
            return Err(AppError::Authentication(
                "PKCE is required for public clients".into(),
            ));
        }

        // Verify PKCE code_challenge
        if let Some(ref challenge) = token.code_challenge {
            let verifier = code_verifier
                .ok_or_else(|| AppError::Authentication("Missing code_verifier".to_string()))?;

            let method = token.code_challenge_method.as_deref().unwrap_or("plain");
            let computed = match method {
                "S256" => {
                    use sha2::{Digest, Sha256};
                    let hash = Sha256::digest(verifier.as_bytes());
                    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, hash)
                }
                _ => verifier.to_string(), // plain
            };

            if &computed != challenge {
                return Err(AppError::Authentication(
                    "PKCE verification failed".to_string(),
                ));
            }
        }

        // Check code expiration
        if let Some(code_expire) = token.code_expire_in {
            let created = token.created_at.timestamp();
            let now = Utc::now().timestamp();
            if now - created >= code_expire {
                return Err(AppError::Authentication(
                    "Authorization code expired".to_string(),
                ));
            }
        }

        // Generate new access_token and refresh_token
        let access_token = Self::generate_token();
        let refresh_token = Self::generate_token();
        let expires_in = application.expire_in_hours as i64 * 3600;

        let consumed=sqlx::query("UPDATE tokens SET code_is_used=true,access_token=$2,refresh_token=$3,expires_in=$4,created_at=NOW() WHERE id=$1 AND NOT code_is_used").bind(&token.id).bind(&access_token).bind(&refresh_token).bind(expires_in).execute(pool).await?.rows_affected();
        if consumed != 1 {
            return Err(AppError::Authentication(
                "Authorization code already consumed".into(),
            ));
        }

        // Generate ID token if scope includes openid
        let id_token = if token.scope.split_whitespace().any(|s| s == "openid") {
            let id_token = IdTokenService::generate_id_token(
                &mut *pool.acquire().await?,
                &token.user,
                &token.user,
                &application.client_id,
                token.nonce.as_deref(),
                Some(&access_token),
                application.cert.as_deref(),
            )
            .await?;
            Some(id_token)
        } else {
            None
        };

        Ok(OAuthTokenResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in,
            refresh_token: Some(refresh_token),
            scope: Some(token.scope),
            id_token,
        })
    }

    /// Refresh an access token
    pub async fn refresh_access_token(
        pool: &sqlx::PgPool,
        application: &Application,
        refresh_token_str: &str,
    ) -> AppResult<OAuthTokenResponse> {
        let token = Self::get_by_refresh_token(pool, refresh_token_str)
            .await
            .map_err(|_| AppError::Authentication("Invalid refresh token".to_string()))?;

        if token.application != application.name
            || token.owner != application.owner
            || token.organization != application.organization
        {
            return Err(AppError::Authentication(
                "Refresh token does not match application".to_string(),
            ));
        }

        if token.created_at
            + chrono::Duration::hours(i64::from(application.refresh_expire_in_hours))
            <= Utc::now()
        {
            return Err(AppError::Authentication("Refresh token expired".into()));
        }
        let user = UserService::new(pool.clone())
            .get_by_id_internal(&token.user)
            .await?;
        if user.is_forbidden || user.is_deleted || user.owner != application.organization {
            return Err(AppError::Authentication("Account unavailable".into()));
        }
        let new_access_token = Self::generate_token();
        let new_refresh_token = Self::generate_token();
        let expires_in = application.expire_in_hours as i64 * 3600;

        let consumed=sqlx::query("UPDATE tokens SET access_token=$2,refresh_token=$3,expires_in=$4,created_at=NOW() WHERE id=$1 AND refresh_token=$5").bind(&token.id).bind(&new_access_token).bind(&new_refresh_token).bind(expires_in).bind(refresh_token_str).execute(pool).await?.rows_affected();
        if consumed != 1 {
            return Err(AppError::Authentication(
                "Refresh token already consumed".into(),
            ));
        }

        // Generate ID token if scope includes openid
        let id_token = if token.scope.split_whitespace().any(|s| s == "openid") {
            let id_token = IdTokenService::generate_id_token(
                &mut *pool.acquire().await?,
                &token.user,
                &token.user,
                &application.client_id,
                None,
                Some(&new_access_token),
                application.cert.as_deref(),
            )
            .await?;
            Some(id_token)
        } else {
            None
        };

        Ok(OAuthTokenResponse {
            access_token: new_access_token,
            token_type: "Bearer".to_string(),
            expires_in,
            refresh_token: Some(new_refresh_token),
            scope: Some(token.scope),
            id_token,
        })
    }

    /// Client credentials grant - creates a token for the application itself
    pub async fn exchange_client_credentials(
        pool: &sqlx::PgPool,
        application: &Application,
        scope: Option<&str>,
    ) -> AppResult<OAuthTokenResponse> {
        let id = Uuid::new_v4().to_string();
        let access_token = Self::generate_token();
        let expires_in = application.expire_in_hours as i64 * 3600;
        let scope = scope.unwrap_or("openid profile");
        let now = Utc::now();

        sqlx::query("INSERT INTO tokens (id, owner, name, created_at, application, organization, user_id, access_token, expires_in, scope, token_type, code_is_used) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)")
.bind(&id)
.bind(&application.owner)
.bind(&format!("client_cred_{}", id))
.bind(now)
.bind(&application.name)
.bind(&application.organization)
.bind("")
.bind(&access_token)
.bind(expires_in)
.bind(scope)
.bind("Bearer")
.bind(false).execute(pool).await?;
        Ok(OAuthTokenResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in,
            refresh_token: None,
            scope: Some(scope.to_string()),
            id_token: None,
        })
    }

    /// Password grant - authenticates user and creates tokens
    pub async fn exchange_password(
        pool: &sqlx::PgPool,
        application: &Application,
        username: &str,
        password: &str,
        scope: Option<&str>,
    ) -> AppResult<OAuthTokenResponse> {
        let user = UserService::new(pool.clone())
            .get_by_name(&application.organization, username)
            .await
            .map_err(|_| AppError::Authentication("Invalid credentials".into()))?;
        if user.is_deleted
            || user.is_forbidden
            || user.mfa_enabled
            || user.mfa_phone_enabled
            || user.mfa_email_enabled
            || user.need_update_password
            || !application.enable_password
        {
            return Err(AppError::Authentication(
                "Interactive sign-in required".into(),
            ));
        }
        let mfa: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM user_mfa WHERE user_id=$1 AND is_enabled)",
        )
        .bind(&user.id)
        .fetch_one(pool)
        .await?;
        if mfa
            || !crate::services::PasswordService::verify_password(
                password,
                &user.password_hash,
                user.password_type.as_deref().unwrap_or("argon2"),
                user.password_salt.as_deref(),
            )?
        {
            return Err(AppError::Authentication(
                "Invalid credentials or interactive sign-in required".into(),
            ));
        }
        let user_id = user.id;
        let user_name = user.name;

        let id = Uuid::new_v4().to_string();
        let access_token = Self::generate_token();
        let refresh_token = Self::generate_token();
        let expires_in = application.expire_in_hours as i64 * 3600;
        let scope = scope.unwrap_or("openid profile");
        let now = Utc::now();

        sqlx::query("INSERT INTO tokens (id, owner, name, created_at, application, organization, user_id, access_token, refresh_token, expires_in, scope, token_type, code_is_used) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)")
.bind(&id)
.bind(&application.owner)
.bind(&format!("password_{}", id))
.bind(now)
.bind(&application.name)
.bind(&application.organization)
.bind(&user_id)
.bind(&access_token)
.bind(&refresh_token)
.bind(expires_in)
.bind(scope)
.bind("Bearer")
.bind(false).execute(pool).await?;
        // Generate ID token if scope includes openid
        let id_token = if scope.split_whitespace().any(|s| s == "openid") {
            let id_token = IdTokenService::generate_id_token(
                &mut *pool.acquire().await?,
                &user_id,
                &user_name,
                &application.client_id,
                None,
                Some(&access_token),
                application.cert.as_deref(),
            )
            .await?;
            Some(id_token)
        } else {
            None
        };

        Ok(OAuthTokenResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in,
            refresh_token: Some(refresh_token),
            scope: Some(scope.to_string()),
            id_token,
        })
    }

    /// RFC 7662 Token Introspection
    pub async fn introspect_token(
        pool: &sqlx::PgPool,
        token_str: &str,
        token_type_hint: Option<&str>,
    ) -> AppResult<IntrospectResponse> {
        let config = AppConfig::get();
        let issuer = config
            .server
            .public_url
            .clone()
            .unwrap_or_else(|| format!("http://{}:{}", config.server.host, config.server.port));

        let token = match token_type_hint {
            Some("refresh_token") => Self::get_by_refresh_token(pool, token_str).await.ok(),
            _ => {
                let t = Self::get_by_access_token(pool, token_str).await.ok();
                if t.is_none() {
                    Self::get_by_refresh_token(pool, token_str).await.ok()
                } else {
                    t
                }
            }
        };

        match token {
            Some(t) => {
                let created = t.created_at.timestamp();
                let exp = created + t.expires_in;
                let account_active = if t.user.is_empty() {
                    true
                } else {
                    UserService::new(pool.clone())
                        .get_by_id_internal(&t.user)
                        .await
                        .is_ok_and(|u| {
                            !u.is_deleted && !u.is_forbidden && u.owner == t.organization
                        })
                };
                let is_active = Utc::now().timestamp() < exp && account_active;

                Ok(IntrospectResponse {
                    active: is_active,
                    scope: Some(t.scope),
                    client_id: Some(t.application.clone()),
                    username: Some(t.user),
                    token_type: Some(t.token_type),
                    exp: Some(exp),
                    iat: Some(created),
                    sub: None,
                    aud: Some(t.application),
                    iss: Some(issuer),
                })
            }
            None => Ok(IntrospectResponse {
                active: false,
                scope: None,
                client_id: None,
                username: None,
                token_type: None,
                exp: None,
                iat: None,
                sub: None,
                aud: None,
                iss: None,
            }),
        }
    }

    /// Revoke a token
    pub async fn revoke_token(
        pool: &sqlx::PgPool,
        token_str: &str,
        token_type_hint: Option<&str>,
    ) -> AppResult<()> {
        let count = if token_type_hint == Some("refresh_token") {
            0
        } else {
            sqlx::query("DELETE FROM tokens WHERE access_token=$1")
                .bind(token_str)
                .execute(pool)
                .await?
                .rows_affected()
        };
        if count == 0 {
            sqlx::query("DELETE FROM tokens WHERE refresh_token=$1")
                .bind(token_str)
                .execute(pool)
                .await?;
        }
        Ok(())
    }
    pub async fn mark_code_used(pool: &sqlx::PgPool, code: &str) -> AppResult<()> {
        sqlx::query("UPDATE tokens SET code_is_used=true WHERE code=$1 AND NOT code_is_used")
            .bind(code)
            .execute(pool)
            .await?;
        Ok(())
    }
    pub async fn expire_tokens_by_user(pool: &sqlx::PgPool, user_id: &str) -> AppResult<()> {
        Self::delete_by_user(pool, user_id).await?;
        Ok(())
    }
    pub async fn expire_tokens_by_application(
        pool: &sqlx::PgPool,
        app_name: &str,
    ) -> AppResult<()> {
        sqlx::query("DELETE FROM tokens WHERE application=$1")
            .bind(app_name)
            .execute(pool)
            .await?;
        Ok(())
    }
    pub fn generate_token() -> String {
        let mut rng = rand::thread_rng();
        let bytes: Vec<u8> = (0..32).map(|_| rng.r#gen()).collect();
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &bytes)
    }
}
