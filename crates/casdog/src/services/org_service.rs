use chrono::Utc;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::{
    CreateOrganizationRequest, Organization, OrganizationListResponse, OrganizationQuery,
    OrganizationResponse, UpdateOrganizationRequest,
};

#[derive(Clone)]
pub struct OrgService {
    pool: sqlx::PgPool,
}

impl OrgService {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, req: CreateOrganizationRequest) -> AppResult<OrganizationResponse> {
        if req
            .record_retention_days
            .is_some_and(|days| !(0..=365000).contains(&days))
        {
            return Err(AppError::Validation(
                "Record retention days must be between 0 and 365000".into(),
            ));
        }
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();

        if req.kerberos_keytab.as_deref() == Some("***") {
            return Err(AppError::Validation(
                "Provide an unmasked Kerberos keytab".into(),
            ));
        }
        let mut tx = self.pool.begin().await?;
        let row=sqlx::query_as::<_, Organization>("INSERT INTO organizations (id, owner, name, display_name, website_url, logo, logo_dark, favicon, password_type, default_avatar, default_application, country_codes, languages, tags, init_score, password_options, password_expire_days, default_password, account_items, mfa_items, created_at, updated_at, record_retention_days, kerberos_realm, kerberos_kdc_host, kerberos_keytab, kerberos_service_name) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27) RETURNING *")
.bind(&id)
.bind(&req.owner)
.bind(&req.name)
.bind(&req.display_name)
.bind(&req.website_url)
.bind(&req.logo)
.bind(&req.logo_dark)
.bind(&req.favicon)
.bind(req.password_type.unwrap_or_else(|| "argon2".to_string()))
.bind(&req.default_avatar)
.bind(&req.default_application)
.bind(&req.country_codes)
.bind(&req.languages)
.bind(&req.tags)
.bind(req.init_score.unwrap_or(0))
.bind(&req.password_options)
.bind(req.password_expire_days.unwrap_or(0))
.bind(&req.default_password)
.bind(&req.account_items)
.bind(&req.mfa_items)
.bind(now)
.bind(now)
.bind(req.record_retention_days.unwrap_or(0))
.bind(&req.kerberos_realm)
.bind(&req.kerberos_kdc_host)
.bind(&req.kerberos_keytab)
.bind(&req.kerberos_service_name).fetch_one(&mut *tx).await?;
        super::kerberos_service::KerberosService::validate_configuration(&row)?;
        tx.commit().await?;
        Ok(row.into())
    }
    pub async fn get_by_id(&self, id: &str) -> AppResult<OrganizationResponse> {
        let row = sqlx::query_as::<_, Organization>(
            "SELECT * FROM organizations WHERE NOT is_deleted AND id=$1 LIMIT 1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(Into::into)
            .ok_or_else(|| AppError::NotFound("Organization not found".into()))
    }
    pub async fn get_internal(&self, name: &str) -> AppResult<Organization> {
        let row = sqlx::query_as::<_, Organization>(
            "SELECT * FROM organizations WHERE NOT is_deleted AND name=$1 LIMIT 1",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        row.ok_or_else(|| AppError::NotFound("Organization not found".into()))
    }
    pub async fn get_by_name(&self, name: &str) -> AppResult<OrganizationResponse> {
        Ok(self.get_internal(name).await?.into())
    }
    pub async fn list(&self, query: OrganizationQuery) -> AppResult<OrganizationListResponse> {
        let page = query.page.unwrap_or(1).max(1);
        let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
        let offset = (page - 1)
            .checked_mul(page_size)
            .ok_or_else(|| AppError::Validation("Page out of range".into()))?;
        let rows=sqlx::query_as::<_,Organization>("SELECT * FROM organizations WHERE NOT is_deleted AND ($1::text IS NULL OR owner=$1) ORDER BY created_at DESC,id LIMIT $2 OFFSET $3").bind(query.owner.as_deref()).bind(page_size).bind(offset).fetch_all(&self.pool).await?;
        let total=sqlx::query_scalar("SELECT count(*) FROM organizations WHERE NOT is_deleted AND ($1::text IS NULL OR owner=$1)").bind(query.owner.as_deref()).fetch_one(&self.pool).await?;
        Ok(OrganizationListResponse {
            data: rows.into_iter().map(Into::into).collect(),
            total,
            page,
            page_size,
        })
    }
    pub async fn update(
        &self,
        id: &str,
        req: UpdateOrganizationRequest,
    ) -> AppResult<OrganizationResponse> {
        let mut tx = self.pool.begin().await?;
        let mut org = sqlx::query_as::<_, Organization>(
            "SELECT * FROM organizations WHERE NOT is_deleted AND id=$1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("Organization not found".into()))?;
        if let Some(v) = req.display_name {
            org.display_name = v;
        }
        if let Some(v) = req.website_url {
            org.website_url = Some(v);
        }
        if let Some(v) = req.logo {
            org.logo = Some(v);
        }
        if let Some(v) = req.logo_dark {
            org.logo_dark = Some(v);
        }
        if let Some(v) = req.favicon {
            org.favicon = Some(v);
        }
        if let Some(v) = req.password_type {
            org.password_type = v;
        }
        if let Some(v) = req.default_avatar {
            org.default_avatar = Some(v);
        }
        if let Some(v) = req.password_salt.filter(|value| value != "***") {
            org.password_salt = Some(v);
        }
        if let Some(v) = req.password_options {
            org.password_options = Some(v);
        }
        if let Some(v) = req.password_obfuscator_type {
            org.password_obfuscator_type = Some(v);
        }
        if let Some(v) = req.password_obfuscator_key.filter(|value| value != "***") {
            org.password_obfuscator_key = Some(v);
        }
        if let Some(v) = req.password_expire_days {
            org.password_expire_days = v;
        }
        if let Some(v) = req.default_password.filter(|value| value != "***") {
            org.default_password = Some(v);
        }
        if let Some(v) = req.master_password.filter(|value| value != "***") {
            org.master_password = Some(v);
        }
        if let Some(v) = req.user_types {
            org.user_types = Some(v);
        }
        if let Some(v) = req.tags {
            org.tags = Some(v);
        }
        if let Some(v) = req.country_codes {
            org.country_codes = Some(v);
        }
        if let Some(v) = req.default_application {
            org.default_application = Some(v);
        }
        if let Some(v) = req.init_score {
            org.init_score = v;
        }
        if let Some(v) = req.languages {
            org.languages = Some(v);
        }
        if let Some(v) = req.theme_data {
            org.theme_data = Some(v);
        }
        if let Some(v) = req.account_menu {
            org.account_menu = Some(v);
        }
        if let Some(v) = req.enable_soft_deletion {
            org.enable_soft_deletion = v;
        }
        if let Some(v) = req.is_profile_public {
            org.is_profile_public = v;
        }
        if let Some(v) = req.use_email_as_username {
            org.use_email_as_username = v;
        }
        if let Some(v) = req.enable_tour {
            org.enable_tour = v;
        }
        if let Some(v) = req.disable_signin {
            org.disable_signin = v;
        }
        if let Some(v) = req.ip_restriction {
            org.ip_restriction = Some(v);
        }
        if let Some(v) = req.ip_whitelist {
            org.ip_whitelist = Some(v);
        }
        if let Some(v) = req.has_privilege_consent {
            org.has_privilege_consent = v;
        }
        if let Some(v) = req.account_items {
            org.account_items = Some(v);
        }
        if let Some(v) = req.nav_items {
            org.nav_items = Some(v);
        }
        if let Some(v) = req.mfa_items {
            org.mfa_items = Some(v);
        }
        if let Some(v) = req.mfa_remember_in_hours {
            org.mfa_remember_in_hours = v;
        }
        if let Some(v) = req.balance_currency {
            org.balance_currency = Some(v);
        }
        if let Some(days) = req.record_retention_days {
            if !(0..=365000).contains(&days) {
                return Err(AppError::Validation(
                    "Record retention days must be between 0 and 365000".into(),
                )
                .into());
            }
            org.record_retention_days = days;
        }
        if let Some(value) = req.kerberos_realm {
            org.kerberos_realm = Some(value);
        }
        if let Some(value) = req.kerberos_kdc_host {
            org.kerberos_kdc_host = Some(value);
        }
        if let Some(value) = req.kerberos_service_name {
            org.kerberos_service_name = Some(value);
        }
        if let Some(value) = req.kerberos_keytab.filter(|value| value != "***") {
            org.kerberos_keytab = Some(value);
        }
        crate::services::kerberos_service::KerberosService::validate_configuration(&org)?;
        org.updated_at = Utc::now();

        let row=sqlx::query_as::<_,Organization>("UPDATE organizations SET display_name=$2, website_url=$3, logo=$4, logo_dark=$5, favicon=$6, password_type=$7, default_avatar=$8, password_salt=$9, password_options=$10, password_obfuscator_type=$11, password_obfuscator_key=$12, password_expire_days=$13, default_password=$14, master_password=$15, user_types=$16, tags=$17, country_codes=$18, default_application=$19, init_score=$20, languages=$21, theme_data=$22, account_menu=$23, enable_soft_deletion=$24, is_profile_public=$25, use_email_as_username=$26, enable_tour=$27, disable_signin=$28, ip_restriction=$29, ip_whitelist=$30, has_privilege_consent=$31, account_items=$32, nav_items=$33, mfa_items=$34, mfa_remember_in_hours=$35, balance_currency=$36, updated_at=$37, record_retention_days=$38, kerberos_realm=$39, kerberos_kdc_host=$40, kerberos_keytab=$41, kerberos_service_name=$42 WHERE id=$1 RETURNING *").bind(id)
.bind(&org.display_name)
.bind(&org.website_url)
.bind(&org.logo)
.bind(&org.logo_dark)
.bind(&org.favicon)
.bind(&org.password_type)
.bind(&org.default_avatar)
.bind(&org.password_salt)
.bind(&org.password_options)
.bind(&org.password_obfuscator_type)
.bind(&org.password_obfuscator_key)
.bind(org.password_expire_days)
.bind(&org.default_password)
.bind(&org.master_password)
.bind(&org.user_types)
.bind(&org.tags)
.bind(&org.country_codes)
.bind(&org.default_application)
.bind(org.init_score)
.bind(&org.languages)
.bind(&org.theme_data)
.bind(&org.account_menu)
.bind(org.enable_soft_deletion)
.bind(org.is_profile_public)
.bind(org.use_email_as_username)
.bind(org.enable_tour)
.bind(org.disable_signin)
.bind(&org.ip_restriction)
.bind(&org.ip_whitelist)
.bind(org.has_privilege_consent)
.bind(&org.account_items)
.bind(&org.nav_items)
.bind(&org.mfa_items)
.bind(org.mfa_remember_in_hours)
.bind(&org.balance_currency)
.bind(org.updated_at)
.bind(org.record_retention_days)
.bind(&org.kerberos_realm)
.bind(&org.kerberos_kdc_host)
.bind(&org.kerberos_keytab)
.bind(&org.kerberos_service_name).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(row.into())
    }
    pub async fn delete(&self, id: &str) -> AppResult<()> {
        if sqlx::query("UPDATE organizations SET is_deleted=true,updated_at=now() WHERE id=$1 AND NOT is_deleted").bind(id).execute(&self.pool).await?.rows_affected()==0 {
 return Err(AppError::NotFound("Record not found".into()))
 }
        Ok(())
    }
}
