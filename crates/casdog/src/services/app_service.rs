use chrono::Utc;
use rand::Rng;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::{
    Application, ApplicationListResponse, ApplicationQuery, ApplicationResponse,
    CreateApplicationRequest, UpdateApplicationRequest,
};

#[derive(Clone)]
pub struct AppService {
    pool: sqlx::PgPool,
}

impl AppService {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    fn generate_client_id() -> String {
        let mut rng = rand::thread_rng();
        let bytes: Vec<u8> = (0..32).map(|_| rng.r#gen()).collect();
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &bytes)
    }

    fn generate_client_secret() -> String {
        let mut rng = rand::thread_rng();
        let bytes: Vec<u8> = (0..48).map(|_| rng.r#gen()).collect();
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &bytes)
    }

    pub async fn create(&self, req: CreateApplicationRequest) -> AppResult<ApplicationResponse> {
        let id = Uuid::new_v4().to_string();
        let client_id = Self::generate_client_id();
        let client_secret = Self::generate_client_secret();
        let now = Utc::now();

        let mut tx = self.pool.begin().await?;
        let row=sqlx::query_as::<_, Application>("INSERT INTO applications (id, owner, name, display_name, logo, homepage_url, description, organization, client_id, client_secret, redirect_uris, token_format, expire_in_hours, cert, signup_items, signin_items, signin_methods, grant_types, providers, enable_password, enable_signin_session, enable_code_signin, enable_web_authn, enable_internal_signup, enable_idp_signup, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27) RETURNING *")
.bind(&id)
.bind(&req.owner)
.bind(&req.name)
.bind(&req.display_name)
.bind(&req.logo)
.bind(&req.homepage_url)
.bind(&req.description)
.bind(&req.organization)
.bind(&client_id)
.bind(&client_secret)
.bind(req.redirect_uris.as_deref().unwrap_or(""))
.bind(req.token_format.as_deref().unwrap_or("JWT"))
.bind(req.expire_in_hours.unwrap_or(24))
.bind(&req.cert)
.bind(&req.signup_items)
.bind(&req.signin_items)
.bind(&req.signin_methods)
.bind(&req.grant_types)
.bind(&req.providers)
.bind(req.enable_password.unwrap_or(true))
.bind(req.enable_signin_session.unwrap_or(false))
.bind(req.enable_code_signin.unwrap_or(false))
.bind(req.enable_web_authn.unwrap_or(false))
.bind(req.enable_internal_signup.unwrap_or(true))
.bind(req.enable_idp_signup.unwrap_or(true))
.bind(now)
.bind(now).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(row.into())
    }
    pub async fn get_by_id(&self, id: &str) -> AppResult<ApplicationResponse> {
        let row = sqlx::query_as::<_, Application>(
            "SELECT * FROM applications WHERE NOT is_deleted AND id=$1 LIMIT 1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(Into::into)
            .ok_or_else(|| AppError::NotFound("Application not found".into()))
    }
    pub async fn get_internal_by_id(&self, id: &str) -> AppResult<Application> {
        let row = sqlx::query_as::<_, Application>(
            "SELECT * FROM applications WHERE NOT is_deleted AND id=$1 LIMIT 1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.ok_or_else(|| AppError::NotFound("Application not found".into()))
    }
    pub async fn get_by_client_id(&self, client_id: &str) -> AppResult<Application> {
        let row = sqlx::query_as::<_, Application>(
            "SELECT * FROM applications WHERE NOT is_deleted AND client_id=$1 LIMIT 1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        row.ok_or_else(|| AppError::NotFound("Application not found".into()))
    }
    pub async fn get_by_name(&self, owner: &str, name: &str) -> AppResult<Application> {
        let row = sqlx::query_as::<_, Application>(
            "SELECT * FROM applications WHERE NOT is_deleted AND owner=$1 AND name=$2 LIMIT 1",
        )
        .bind(owner)
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        row.ok_or_else(|| AppError::NotFound("Application not found".into()))
    }
    pub async fn find_internal(
        &self,
        reference: &str,
        owner: Option<&str>,
    ) -> AppResult<Application> {
        if let Some((parsed_owner, name)) = reference.split_once('/') {
            return self.get_by_name(parsed_owner, name).await;
        }

        if let Some(owner) = owner {
            if let Ok(app) = self.get_by_name(owner, reference).await {
                return Ok(app);
            }
        }

        sqlx::query_as("SELECT * FROM applications WHERE NOT is_deleted AND (id=$1 OR name=$1) ORDER BY (id=$1) DESC,id LIMIT 1").bind(reference).fetch_optional(&self.pool).await?.ok_or_else(||AppError::NotFound("Application not found".into()))
    }
    pub async fn list(&self, query: ApplicationQuery) -> AppResult<ApplicationListResponse> {
        let page = query.page.unwrap_or(1).max(1);
        let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
        let offset = (page - 1)
            .checked_mul(page_size)
            .ok_or_else(|| AppError::Validation("Page out of range".into()))?;
        let rows=sqlx::query_as::<_,Application>("SELECT * FROM applications WHERE NOT is_deleted AND ($1::text IS NULL OR owner=$1) AND ($2::text IS NULL OR organization=$2) ORDER BY created_at DESC,id LIMIT $3 OFFSET $4").bind(query.owner.as_deref()).bind(query.organization.as_deref()).bind(page_size).bind(offset).fetch_all(&self.pool).await?;
        let total=sqlx::query_scalar("SELECT count(*) FROM applications WHERE NOT is_deleted AND ($1::text IS NULL OR owner=$1) AND ($2::text IS NULL OR organization=$2)").bind(query.owner.as_deref()).bind(query.organization.as_deref()).fetch_one(&self.pool).await?;
        Ok(ApplicationListResponse {
            data: rows.into_iter().map(Into::into).collect(),
            total,
            page,
            page_size,
        })
    }
    pub async fn update(
        &self,
        id: &str,
        req: UpdateApplicationRequest,
    ) -> AppResult<ApplicationResponse> {
        let mut tx = self.pool.begin().await?;
        let mut app = sqlx::query_as::<_, Application>(
            "SELECT * FROM applications WHERE NOT is_deleted AND id=$1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("Application not found".into()))?;
        if let Some(v) = req.display_name {
            app.display_name = v;
        }
        if let Some(v) = req.logo {
            app.logo = Some(v);
        }
        if let Some(v) = req.homepage_url {
            app.homepage_url = Some(v);
        }
        if let Some(v) = req.description {
            app.description = Some(v);
        }
        if let Some(v) = req.redirect_uris {
            app.redirect_uris = v;
        }
        if let Some(v) = req.token_format {
            app.token_format = v;
        }
        if let Some(v) = req.expire_in_hours {
            app.expire_in_hours = v;
        }
        if let Some(v) = req.refresh_expire_in_hours {
            app.refresh_expire_in_hours = v;
        }
        if let Some(v) = req.cert {
            app.cert = Some(v);
        }
        if let Some(v) = req.signup_url {
            app.signup_url = Some(v);
        }
        if let Some(v) = req.signin_url {
            app.signin_url = Some(v);
        }
        if let Some(v) = req.forget_url {
            app.forget_url = Some(v);
        }
        if let Some(v) = req.terms_of_use {
            app.terms_of_use = Some(v);
        }
        if let Some(v) = req.signup_html {
            app.signup_html = Some(v);
        }
        if let Some(v) = req.signin_html {
            app.signin_html = Some(v);
        }
        if let Some(v) = req.signup_items {
            app.signup_items = Some(v);
        }
        if let Some(v) = req.signin_items {
            app.signin_items = Some(v);
        }
        if let Some(v) = req.signin_methods {
            app.signin_methods = Some(v);
        }
        if let Some(v) = req.grant_types {
            app.grant_types = Some(v);
        }
        if let Some(v) = req.providers {
            app.providers = Some(v);
        }
        if let Some(v) = req.saml_reply_url {
            app.saml_reply_url = Some(v);
        }
        if let Some(v) = req.enable_password {
            app.enable_password = v;
        }
        if let Some(v) = req.enable_signin_session {
            app.enable_signin_session = v;
        }
        if let Some(v) = req.enable_auto_signin {
            app.enable_auto_signin = v;
        }
        if let Some(v) = req.enable_code_signin {
            app.enable_code_signin = v;
        }
        if let Some(v) = req.enable_saml_compress {
            app.enable_saml_compress = v;
        }
        if let Some(v) = req.enable_web_authn {
            app.enable_web_authn = v;
        }
        if let Some(v) = req.enable_link_with_email {
            app.enable_link_with_email = v;
        }
        if let Some(v) = req.enable_internal_signup {
            app.enable_internal_signup = v;
        }
        if let Some(v) = req.enable_idp_signup {
            app.enable_idp_signup = v;
        }
        if let Some(v) = req.form_offset {
            app.form_offset = v;
        }
        if let Some(v) = req.form_side_html {
            app.form_side_html = Some(v);
        }
        if let Some(v) = req.form_background_url {
            app.form_background_url = Some(v);
        }
        if let Some(v) = req.form_css {
            app.form_css = Some(v);
        }
        if let Some(v) = req.tags {
            app.tags = Some(v);
        }
        if let Some(v) = req.footer_text {
            app.footer_text = Some(v);
        }
        if let Some(v) = req.logout_url {
            app.logout_url = Some(v);
        }
        if let Some(v) = req.logout_redirect_uris {
            app.logout_redirect_uris = Some(v);
        }
        app.updated_at = Utc::now();

        let row=sqlx::query_as::<_,Application>("UPDATE applications SET display_name=$2, logo=$3, homepage_url=$4, description=$5, redirect_uris=$6, token_format=$7, expire_in_hours=$8, refresh_expire_in_hours=$9, cert=$10, signup_url=$11, signin_url=$12, forget_url=$13, terms_of_use=$14, signup_html=$15, signin_html=$16, signup_items=$17, signin_items=$18, signin_methods=$19, grant_types=$20, providers=$21, saml_reply_url=$22, enable_password=$23, enable_signin_session=$24, enable_auto_signin=$25, enable_code_signin=$26, enable_saml_compress=$27, enable_web_authn=$28, enable_link_with_email=$29, enable_internal_signup=$30, enable_idp_signup=$31, form_offset=$32, form_side_html=$33, form_background_url=$34, form_css=$35, tags=$36, footer_text=$37, logout_url=$38, logout_redirect_uris=$39, updated_at=$40 WHERE id=$1 RETURNING *").bind(id)
.bind(&app.display_name)
.bind(&app.logo)
.bind(&app.homepage_url)
.bind(&app.description)
.bind(&app.redirect_uris)
.bind(&app.token_format)
.bind(app.expire_in_hours)
.bind(app.refresh_expire_in_hours)
.bind(&app.cert)
.bind(&app.signup_url)
.bind(&app.signin_url)
.bind(&app.forget_url)
.bind(&app.terms_of_use)
.bind(&app.signup_html)
.bind(&app.signin_html)
.bind(&app.signup_items)
.bind(&app.signin_items)
.bind(&app.signin_methods)
.bind(&app.grant_types)
.bind(&app.providers)
.bind(&app.saml_reply_url)
.bind(app.enable_password)
.bind(app.enable_signin_session)
.bind(app.enable_auto_signin)
.bind(app.enable_code_signin)
.bind(app.enable_saml_compress)
.bind(app.enable_web_authn)
.bind(app.enable_link_with_email)
.bind(app.enable_internal_signup)
.bind(app.enable_idp_signup)
.bind(app.form_offset)
.bind(&app.form_side_html)
.bind(&app.form_background_url)
.bind(&app.form_css)
.bind(&app.tags)
.bind(&app.footer_text)
.bind(&app.logout_url)
.bind(&app.logout_redirect_uris)
.bind(app.updated_at).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(row.into())
    }
    pub async fn delete(&self, id: &str) -> AppResult<()> {
        if sqlx::query("UPDATE applications SET is_deleted=true,updated_at=now() WHERE id=$1 AND NOT is_deleted").bind(id).execute(&self.pool).await?.rows_affected()==0 {
 return Err(AppError::NotFound("Record not found".into()))
 }
        Ok(())
    }
}
