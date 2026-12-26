use crate::error::{AppError, AppResult};
use crate::hoops::authz::Principal;
use crate::models::{Application, User, UserResponse};
use crate::services::id_token_service::IdTokenService;
use crate::services::parity_resource_service as resources;
use crate::services::social_state_service::proof_hash;
use crate::services::{AuthService, CheckService, UserService};
use chrono::{DateTime, Utc};
use rand::{Rng, RngCore};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
pub const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const DEVICE_LIFETIME: i64 = 600;

fn secret() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
fn invalid() -> AppError {
    AppError::Authentication("Invalid or expired device authorization".into())
}
fn grant_enabled(app: &Application) -> AppResult<()> {
    if app.is_deleted
        || app
            .grant_types
            .as_ref()
            .and_then(Value::as_array)
            .is_none_or(|grants| !grants.iter().any(|g| g.as_str() == Some(DEVICE_GRANT)))
    {
        return Err(AppError::Authorization(
            "Device authorization grant is not enabled".into(),
        ));
    }
    Ok(())
}
#[derive(sqlx::FromRow)]
pub struct DeviceState {
    pub device_hash: String,
    pub application_id: String,
    pub organization: String,
    pub scope: String,
    pub status: String,
    pub user_id: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub approved_at: Option<DateTime<Utc>>,
    pub approval_token_hash: Option<String>,
    pub approval_expires_at: Option<DateTime<Utc>>,
    pub last_poll_at: Option<DateTime<Utc>>,
    pub poll_interval: i32,
    pub token_id: Option<String>,
}
pub async fn begin_device(
    pool: &PgPool,
    app: &Application,
    scope: &str,
    origin: &str,
) -> AppResult<Value> {
    grant_enabled(app)?;
    if scope.len() > 2048 || scope.chars().any(char::is_control) {
        return Err(AppError::Validation("Invalid scope".into()));
    }
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("device:{}", app.id))
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM device_authorizations WHERE expires_at < clock_timestamp()")
        .execute(&mut *tx)
        .await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_authorizations WHERE application_id=$1 AND status IN ('pending','approved')")
        .bind(&app.id).fetch_one(&mut *tx).await?;
    if count >= 1000 {
        return Err(AppError::Validation(
            "Too many pending device requests".into(),
        ));
    }
    let device = secret();
    let cancel = secret();
    const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
    let mut rng = rand::rngs::OsRng;
    let letters: String = (0..8)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect();
    let user_code = format!("{}-{}", &letters[..4], &letters[4..]);
    sqlx::query("INSERT INTO device_authorizations(device_hash,user_code,cancel_hash,application_id,organization,scope) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(proof_hash(&device)).bind(&user_code).bind(proof_hash(&cancel))
        .bind(&app.id).bind(&app.organization).bind(scope).execute(&mut *tx).await?;
    tx.commit().await?;
    let uri = format!("{}/?user_code={user_code}", origin.trim_end_matches('/'));
    Ok(
        json!({"device_code":device,"user_code":user_code,"cancel_token":cancel,"verification_uri":format!("{}/",origin.trim_end_matches('/')),"verification_uri_complete":uri,"expires_in":DEVICE_LIFETIME,"interval":5}),
    )
}
pub async fn application_for_user_code(pool: &PgPool, code: &str) -> AppResult<String> {
    sqlx::query_scalar("SELECT application_id FROM device_authorizations WHERE user_code=$1 AND expires_at>clock_timestamp() AND status='pending'")
        .bind(code.to_ascii_uppercase()).fetch_optional(pool).await?.ok_or_else(invalid)
}
pub async fn verify_device(pool: &PgPool, principal: &Principal, code: &str) -> AppResult<Value> {
    let row: Option<(String,String,String,String)> = sqlx::query_as("SELECT d.application_id,a.display_name,d.scope,d.organization FROM device_authorizations d JOIN applications a ON a.id=d.application_id WHERE d.user_code=$1 AND d.status='pending' AND d.expires_at>clock_timestamp() AND NOT a.is_deleted")
        .bind(code.trim().to_ascii_uppercase()).fetch_optional(pool).await?;
    let (app, display, scope, organization) = row.ok_or_else(invalid)?;
    if organization != principal.owner {
        return Err(AppError::Authorization(
            "Device belongs to another organization".into(),
        ));
    }
    CheckService::check_login_permission(pool, &principal.id, &app).await?;
    // The browser receives the human code as its approval handle, never the device secret.
    Ok(json!({"device_code":code.trim().to_ascii_uppercase(),"application":display,"scope":scope}))
}
pub async fn authorize_device(
    pool: &PgPool,
    principal: &Principal,
    code: &str,
    approved: bool,
    claims: &crate::services::auth_service::Claims,
    bearer: &str,
) -> AppResult<()> {
    let mut tx = pool.begin().await?;
    if claims.impersonator_user_id.is_some() {
        return Err(AppError::Authorization(
            "Impersonated sessions cannot authorize devices".into(),
        ));
    }
    resources::validate_mcp_session_conn(&mut tx, principal, claims, bearer).await?;
    let user: User = sqlx::query_as("SELECT * FROM users WHERE id=$1 AND owner=$2 AND NOT is_deleted AND NOT is_forbidden FOR UPDATE")
        .bind(&principal.id).bind(&principal.owner).fetch_optional(&mut *tx).await?.ok_or_else(invalid)?;
    let row: Option<(String,String)> = sqlx::query_as("SELECT application_id,organization FROM device_authorizations WHERE user_code=$1 AND status='pending' AND expires_at>clock_timestamp() FOR UPDATE")
        .bind(code.trim().to_ascii_uppercase()).fetch_optional(&mut *tx).await?;
    let (app_id, org) = row.ok_or_else(invalid)?;
    if org != user.owner {
        return Err(AppError::Authorization(
            "Device belongs to another organization".into(),
        ));
    }
    let app: Application = sqlx::query_as("SELECT * FROM applications WHERE id=$1 FOR SHARE")
        .bind(&app_id)
        .fetch_one(&mut *tx)
        .await?;
    grant_enabled(&app)?;
    crate::services::social_state_service::ensure_social_account_policy_conn(&mut tx, &user)
        .await?;
    CheckService::check_login_permission_conn(&mut tx, &user.id, &app.id).await?;
    if user.need_update_password {
        return Err(AppError::Authentication(
            "Update your password before authorizing a device".into(),
        ));
    }
    sqlx::query("UPDATE device_authorizations SET status=$2,user_id=$3,approved_at=clock_timestamp(),approval_token_hash=$4,approval_expires_at=to_timestamp($5) WHERE user_code=$1")
        .bind(code.trim().to_ascii_uppercase()).bind(if approved {"approved"} else {"denied"})
        .bind(&user.id).bind(crate::hoops::auth::session_fingerprint(bearer))
        .bind(claims.exp as f64).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
pub async fn cancel_device(pool: &PgPool, code: &str, cancel: &str) -> AppResult<()> {
    let affected = sqlx::query("UPDATE device_authorizations SET status='cancelled' WHERE user_code=$1 AND cancel_hash=$2 AND status IN ('pending','approved','denied') AND expires_at>clock_timestamp()")
        .bind(code.to_ascii_uppercase()).bind(proof_hash(cancel)).execute(pool).await?.rows_affected();
    if affected != 1 {
        return Err(invalid());
    }
    Ok(())
}
async fn current_device_user(
    conn: &mut PgConnection,
    state: &DeviceState,
    app: &Application,
) -> AppResult<User> {
    grant_enabled(app)?;
    if state.organization != app.organization || state.expires_at <= Utc::now() {
        return Err(invalid());
    }
    let user: User = sqlx::query_as("SELECT * FROM users WHERE id=$1 AND owner=$2 AND NOT is_deleted AND NOT is_forbidden FOR UPDATE")
        .bind(&state.user_id).bind(&state.organization).fetch_optional(&mut *conn).await?.ok_or_else(invalid)?;
    crate::services::social_state_service::ensure_social_account_policy_conn(conn, &user).await?;
    CheckService::check_login_permission_conn(conn, &user.id, &app.id).await?;
    let approved = state.approved_at.ok_or_else(invalid)?;
    if state
        .approval_expires_at
        .is_none_or(|expires| expires <= Utc::now())
    {
        return Err(invalid());
    }
    let revoked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM revoked_session_tokens WHERE token_hash=$1 AND expires_at>clock_timestamp())")
        .bind(&state.approval_token_hash).fetch_one(&mut *conn).await?;
    if revoked {
        return Err(invalid());
    }

    let epoch: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT invalid_before FROM user_session_epochs WHERE user_id=$1")
            .bind(&user.id)
            .fetch_optional(&mut *conn)
            .await?;
    let changed = user
        .last_change_password_time
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(DateTime::parse_from_rfc3339)
        .transpose()
        .map_err(|_| invalid())?;
    if user.need_update_password
        || epoch.is_some_and(|cutoff| approved <= cutoff)
        || changed.is_some_and(|cutoff| approved <= cutoff)
    {
        return Err(invalid());
    }
    Ok(user)
}
pub async fn poll_device(pool: &PgPool, app: &Application, code: &str) -> AppResult<Value> {
    let mut tx = pool.begin().await?;
    // Match logout's user -> proof lock order to avoid deadlocks.
    let user_id: Option<String> =
        sqlx::query_scalar("SELECT user_id FROM device_authorizations WHERE device_hash=$1")
            .bind(proof_hash(code))
            .fetch_optional(&mut *tx)
            .await?
            .flatten();
    if let Some(user_id) = user_id {
        sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
    }
    let state: Option<DeviceState> =
        sqlx::query_as("SELECT * FROM device_authorizations WHERE device_hash=$1 FOR UPDATE")
            .bind(proof_hash(code))
            .fetch_optional(&mut *tx)
            .await?;
    let Some(state) = state else {
        return Ok(json!({"error":"expired_token"}));
    };
    if state.application_id != app.id {
        return Err(invalid());
    }
    let current_app: Application =
        sqlx::query_as("SELECT * FROM applications WHERE id=$1 FOR SHARE")
            .bind(&app.id)
            .fetch_one(&mut *tx)
            .await?;
    if current_app.client_id != app.client_id || current_app.client_secret != app.client_secret {
        return Err(invalid());
    }
    let app = &current_app;
    grant_enabled(app)?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    if state.expires_at <= now {
        return Ok(json!({"error":"expired_token"}));
    }
    if matches!(state.status.as_str(), "denied" | "cancelled") {
        return Ok(json!({"error":"access_denied"}));
    }
    if matches!(state.status.as_str(), "token_issued" | "completed") {
        return Ok(json!({"error":"invalid_grant"}));
    }
    let fast = state.last_poll_at.is_some_and(|last| {
        now.signed_duration_since(last).num_milliseconds() < i64::from(state.poll_interval) * 1000
    });
    let interval = if fast {
        state.poll_interval.saturating_add(5)
    } else {
        state.poll_interval
    };
    sqlx::query(
        "UPDATE device_authorizations SET last_poll_at=$2,poll_interval=$3 WHERE device_hash=$1",
    )
    .bind(&state.device_hash)
    .bind(now)
    .bind(interval)
    .execute(&mut *tx)
    .await?;
    if fast || state.status == "pending" {
        tx.commit().await?;
        return Ok(json!({"error":if fast {"slow_down"} else {"authorization_pending"}}));
    }
    let user = current_device_user(&mut tx, &state, app).await?;
    let response: UserResponse = user.clone().into();
    let auth = AuthService::new(UserService::new(pool.clone()));
    let mut claims = auth.claims_for_user(&response);
    let expires = (i64::from(app.expire_in_hours) * 3600)
        .min(auth.expires_in_seconds())
        .max(1);
    claims.exp = now.timestamp() + expires;
    let access = auth.generate_token_from_claims(&claims)?;
    let refresh = secret();
    let id_token = if state
        .scope
        .split_whitespace()
        .any(|scope| scope == "openid")
    {
        Some(
            IdTokenService::generate_id_token(
                &mut tx,
                &user.id,
                &user.name,
                &app.client_id,
                None,
                Some(&access),
                app.cert.as_deref(),
            )
            .await?,
        )
    } else {
        None
    };
    let token_id = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tokens(id,owner,name,application,organization,user_id,access_token,refresh_token,expires_in,scope,token_type,created_at,code_is_used) VALUES($1,$2,$1,$3,$4,$5,$6,$7,$8,$9,'Bearer',clock_timestamp(),true)")
        .bind(&token_id).bind(&app.owner).bind(&app.name).bind(&app.organization).bind(&user.id)
        .bind(&access).bind(&refresh).bind(expires).bind(&state.scope).execute(&mut *tx).await?;
    let issued = sqlx::query(
        "UPDATE device_authorizations SET status='token_issued',token_id=$2 WHERE device_hash=$1 AND expires_at>clock_timestamp() AND approval_expires_at>clock_timestamp()",
    )
    .bind(&state.device_hash)
    .bind(&token_id)
    .execute(&mut *tx)
    .await?.rows_affected();
    if issued != 1 {
        return Err(invalid());
    }
    tx.commit().await?;
    Ok(
        json!({"access_token":access,"refresh_token":refresh,"token_type":"Bearer","expires_in":expires,"scope":state.scope,"id_token":id_token}),
    )
}
pub async fn complete_device(pool: &PgPool, code: &str) -> AppResult<Value> {
    let hash = proof_hash(code);
    let mut tx = pool.begin().await?;
    let user_id: Option<String> =
        sqlx::query_scalar("SELECT user_id FROM device_authorizations WHERE device_hash=$1")
            .bind(&hash)
            .fetch_optional(&mut *tx)
            .await?
            .flatten();
    let user_id = user_id.ok_or_else(invalid)?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    let state: DeviceState = sqlx::query_as("SELECT * FROM device_authorizations WHERE device_hash=$1 AND status='token_issued' FOR UPDATE")
        .bind(&hash).fetch_optional(&mut *tx).await?.ok_or_else(invalid)?;
    let app: Application = sqlx::query_as("SELECT * FROM applications WHERE id=$1 FOR SHARE")
        .bind(&state.application_id)
        .fetch_one(&mut *tx)
        .await?;
    let user = current_device_user(&mut tx, &state, &app).await?;
    let token: String = sqlx::query_scalar("SELECT access_token FROM tokens WHERE id=$1 AND created_at+expires_in*INTERVAL '1 second'>clock_timestamp()")
        .bind(&state.token_id).fetch_optional(&mut *tx).await?.ok_or_else(invalid)?;
    let completed = sqlx::query("UPDATE device_authorizations SET status='completed' WHERE device_hash=$1 AND expires_at>clock_timestamp() AND approval_expires_at>clock_timestamp()")
        .bind(hash).execute(&mut *tx).await?.rows_affected();
    if completed != 1 {
        return Err(invalid());
    }
    tx.commit().await?;
    Ok(json!({"token":token,"user":UserResponse::from(user),"token_type":"Bearer"}))
}
