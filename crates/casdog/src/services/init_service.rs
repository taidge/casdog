use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppResult;
use crate::services::cert_service::CertService;
use crate::services::user_service::UserService;

pub struct InitService;

impl InitService {
    /// Initialize the database with built-in seed data if not already present.
    ///
    /// This mirrors Casdoor's `object/init.go` InitDb() function, creating the
    /// built-in organization, admin user, application, certificate, permission,
    /// Casbin model, adapter, and enforcer records needed for first startup.
    pub async fn init_db(pool: &PgPool) -> AppResult<()> {
        if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM seed_versions WHERE version=1)")
            .fetch_one(pool)
            .await?
        {
            return Ok(());
        }
        let missing_keys:bool=sqlx::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM certificates WHERE owner='admin' AND name='cert-built-in' AND certificate<>'' AND private_key<>'')").fetch_one(pool).await?;
        let (hash, keys) = tokio::task::spawn_blocking(move || -> AppResult<_> {
            Ok((
                UserService::hash_password("123")?,
                missing_keys
                    .then(|| CertService::generate_key_pair("RS256", 4096))
                    .transpose()?,
            ))
        })
        .await
        .map_err(|e| crate::error::AppError::Internal(e.to_string()))??;
        let mut tx = pool.begin().await?;
        // Concurrent initializers wait on this unique key. A failed seed rolls
        // back both the claim and every seed row.
        if sqlx::query("INSERT INTO seed_versions(version) VALUES(1) ON CONFLICT DO NOTHING")
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 0
        {
            return Ok(());
        }
        Self::upsert_built_in_org(&mut tx).await?;
        Self::upsert_built_in_user(&mut tx, &hash).await?;
        if let Some(keys) = keys {
            Self::upsert_built_in_cert(&mut tx, keys).await?;
        }
        Self::upsert_built_in_app(&mut tx).await?;
        tx.commit().await?;
        Ok(())
    }

    // ─── Organization ───────────────────────────────────────────────

    async fn upsert_built_in_org(pool: &mut sqlx::PgConnection) -> AppResult<()> {
        let account_items = serde_json::json!([
            {"name": "Organization", "visible": true, "viewRule": "Public", "modifyRule": "Admin"},
            {"name": "ID", "visible": true, "viewRule": "Public", "modifyRule": "Immutable"},
            {"name": "Name", "visible": true, "viewRule": "Public", "modifyRule": "Admin"},
            {"name": "Display name", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "Avatar", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "User type", "visible": true, "viewRule": "Public", "modifyRule": "Admin"},
            {"name": "Password", "visible": true, "viewRule": "Self", "modifyRule": "Self"},
            {"name": "Email", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "Phone", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "Country code", "visible": true, "viewRule": "Public", "modifyRule": "Admin"},
            {"name": "Country/Region", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "Location", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "Address", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "Affiliation", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "Title", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "ID card type", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "ID card", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "Real name", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "ID verification", "visible": true, "viewRule": "Self", "modifyRule": "Self"},
            {"name": "Homepage", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "Bio", "visible": true, "viewRule": "Public", "modifyRule": "Self"},
            {"name": "Tag", "visible": true, "viewRule": "Public", "modifyRule": "Admin"},
            {"name": "Signup application", "visible": true, "viewRule": "Public", "modifyRule": "Admin"},
            {"name": "Register type", "visible": true, "viewRule": "Public", "modifyRule": "Admin"},
            {"name": "Register source", "visible": true, "viewRule": "Public", "modifyRule": "Admin"},
            {"name": "Roles", "visible": true, "viewRule": "Public", "modifyRule": "Immutable"},
            {"name": "Permissions", "visible": true, "viewRule": "Public", "modifyRule": "Immutable"},
            {"name": "Groups", "visible": true, "viewRule": "Public", "modifyRule": "Admin"},
            {"name": "3rd-party logins", "visible": true, "viewRule": "Self", "modifyRule": "Self"},
            {"name": "Properties", "visible": true, "viewRule": "Admin", "modifyRule": "Admin"},
            {"name": "Is admin", "visible": true, "viewRule": "Admin", "modifyRule": "Admin"},
            {"name": "Is forbidden", "visible": true, "viewRule": "Admin", "modifyRule": "Admin"},
            {"name": "Is deleted", "visible": true, "viewRule": "Admin", "modifyRule": "Admin"},
            {"name": "Multi-factor authentication", "visible": true, "viewRule": "Self", "modifyRule": "Self"},
            {"name": "WebAuthn credentials", "visible": true, "viewRule": "Self", "modifyRule": "Self"},
            {"name": "Managed accounts", "visible": true, "viewRule": "Self", "modifyRule": "Self"},
            {"name": "MFA accounts", "visible": true, "viewRule": "Self", "modifyRule": "Self"},
        ]);

        let country_codes = serde_json::json!([
            "US", "ES", "FR", "DE", "GB", "CN", "JP", "KR", "VN", "ID", "SG", "IN"
        ]);
        let password_options = serde_json::json!(["AtLeast6"]);
        let languages = serde_json::json!([
            "en", "es", "fr", "de", "ja", "zh", "vi", "pt", "tr", "pl", "uk"
        ]);

        // Upsert: the row may already exist from migration 001 with minimal data
        sqlx::query(
            r#"INSERT INTO organizations (
                id, owner, name, display_name, website_url,
                password_type, password_options,
                country_codes, languages, tags, user_types,
                init_score, enable_soft_deletion, is_profile_public,
                use_email_as_username, enable_tour,
                account_items,
                created_at, updated_at
            ) VALUES (
                $1, 'admin', 'built-in', 'Built-in Organization', 'https://example.com',
                'argon2', $2,
                $3, $4, '[]'::jsonb, '[]'::jsonb,
                2000, false, false,
                false, true,
                $5,
                NOW(), NOW()
            )
            ON CONFLICT (name) DO UPDATE SET
                display_name = EXCLUDED.display_name,
                website_url = EXCLUDED.website_url,
                password_type = EXCLUDED.password_type,
                password_options = EXCLUDED.password_options,
                country_codes = EXCLUDED.country_codes,
                languages = EXCLUDED.languages,
                tags = EXCLUDED.tags,
                user_types = EXCLUDED.user_types,
                init_score = EXCLUDED.init_score,
                enable_soft_deletion = EXCLUDED.enable_soft_deletion,
                is_profile_public = EXCLUDED.is_profile_public,
                use_email_as_username = EXCLUDED.use_email_as_username,
                enable_tour = EXCLUDED.enable_tour,
                account_items = EXCLUDED.account_items,
                updated_at = NOW() WHERE organizations.id = 'org_default' AND organizations.updated_at = organizations.created_at"#,
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&password_options)
        .bind(&country_codes)
        .bind(&languages)
        .bind(&account_items)
        .execute(&mut *pool)
        .await?;

        tracing::info!("Created/updated built-in organization");
        Ok(())
    }

    // ─── User ───────────────────────────────────────────────────────

    async fn upsert_built_in_user(
        pool: &mut sqlx::PgConnection,
        password_hash: &str,
    ) -> AppResult<()> {
        sqlx::query(
            r#"INSERT INTO users (
                id, owner, name, display_name, password_hash,
                user_type, avatar, email, phone,
                country_code, affiliation, tag,
                is_admin, is_forbidden, is_deleted,
                signup_application, register_type, register_source,
                score, ranking,
                created_ip, properties,
                created_at, updated_at
            ) VALUES (
                $1, 'built-in', 'admin', 'Admin', $2,
                'normal-user', '', 'admin@example.com', '12345678910',
                'US', 'Example Inc.', 'staff',
                true, false, false,
                'app-built-in', 'Add User', 'built-in/admin',
                2000, 1,
                '127.0.0.1', '{}'::jsonb,
                NOW(), NOW()
            )
            ON CONFLICT (owner, name) DO UPDATE SET
                display_name = EXCLUDED.display_name,
                password_hash = CASE WHEN users.register_type IS NULL THEN EXCLUDED.password_hash ELSE users.password_hash END,
                user_type = EXCLUDED.user_type,
                email = EXCLUDED.email,
                phone = EXCLUDED.phone,
                country_code = EXCLUDED.country_code,
                affiliation = EXCLUDED.affiliation,
                tag = EXCLUDED.tag,
                is_admin = EXCLUDED.is_admin,
                signup_application = EXCLUDED.signup_application,
                register_type = EXCLUDED.register_type,
                register_source = EXCLUDED.register_source,
                score = EXCLUDED.score,
                ranking = EXCLUDED.ranking,
                created_ip = EXCLUDED.created_ip,
                properties = EXCLUDED.properties,
                updated_at = NOW() WHERE users.id='user_admin' AND users.password_hash='$argon2id$v=19$m=19456,t=2,p=1$bG9jYWxzYWx0MTIzNDU2$7j4yvNfOlvMYsPTQqEf3fvBLqkJRsZ5g5NvAIKJGGdY'"#,
        )
        .bind(Uuid::new_v4().to_string())
        .bind(password_hash)
        .execute(&mut *pool)
        .await?;

        Ok(())
    }

    // ─── Certificate ────────────────────────────────────────────────

    async fn upsert_built_in_cert(
        pool: &mut sqlx::PgConnection,
        (public_pem, private_pem): (String, String),
    ) -> AppResult<()> {
        // Check if cert already exists with keys populated
        let existing: Option<(String, String)> = sqlx::query_as(
            "SELECT certificate, private_key FROM certificates WHERE owner = 'admin' AND name = 'cert-built-in'",
        )
        .fetch_optional(&mut *pool)
        .await?;

        if let Some((cert, key)) = &existing {
            if !cert.is_empty() && !key.is_empty() {
                tracing::info!("Built-in certificate already exists with keys, skipping");
                return Ok(());
            }
        }

        sqlx::query(
            r#"INSERT INTO certificates (
                id, owner, name, created_at, display_name, scope,
                type, crypto_algorithm, bit_size, expire_in_years,
                certificate, private_key
            ) VALUES (
                $1, 'admin', 'cert-built-in', NOW(), 'Built-in Cert', 'JWT',
                'x509', 'RS256', 4096, 20,
                $2, $3
            )
            ON CONFLICT (owner, name) DO UPDATE SET
                certificate = EXCLUDED.certificate,
                private_key = EXCLUDED.private_key"#,
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&public_pem)
        .bind(&private_pem)
        .execute(&mut *pool)
        .await?;

        tracing::info!("Created/updated built-in certificate (RS256 4096-bit)");
        Ok(())
    }

    // ─── Application ────────────────────────────────────────────────

    async fn upsert_built_in_app(pool: &mut sqlx::PgConnection) -> AppResult<()> {
        // Check if application already exists
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM applications WHERE owner = 'admin' AND name = 'app-built-in')",
        )
        .fetch_one(&mut *pool)
        .await?;

        if exists {
            tracing::info!("Built-in application already exists, skipping");
            return Ok(());
        }

        let client_id = Uuid::new_v4().to_string().replace('-', "");
        let client_secret = Uuid::new_v4().to_string().replace('-', "");
        let application_id = Uuid::new_v4().to_string();

        let signup_items = serde_json::json!([
            {"name": "ID", "visible": false, "required": true, "prompted": false, "rule": "Random"},
            {"name": "Username", "visible": true, "required": true, "prompted": false, "rule": "None"},
            {"name": "Display name", "visible": true, "required": true, "prompted": false, "rule": "None"},
            {"name": "Password", "visible": true, "required": true, "prompted": false, "rule": "None"},
            {"name": "Confirm password", "visible": true, "required": true, "prompted": false, "rule": "None"},
            {"name": "Email", "visible": true, "required": true, "prompted": false, "rule": "Normal"},
            {"name": "Phone", "visible": true, "required": true, "prompted": false, "rule": "None"},
            {"name": "Agreement", "visible": true, "required": true, "prompted": false, "rule": "None"},
        ]);

        let signin_methods = serde_json::json!([
            {"name": "Password", "displayName": "Password", "rule": "All"},
            {"name": "Verification code", "displayName": "Verification code", "rule": "All"},
            {"name": "WebAuthn", "displayName": "WebAuthn", "rule": "None"},
            {"name": "Face ID", "displayName": "Face ID", "rule": "None"},
        ]);

        let signin_items = serde_json::json!([
            {"name": "Username", "visible": true, "label": "", "placeholder": "", "rule": "None"},
            {"name": "Password", "visible": true, "label": "", "placeholder": "", "rule": "None"},
        ]);

        let providers = serde_json::json!([
            {"name": "provider_captcha_default", "canSignUp": false, "canSignIn": false, "canUnlink": false, "prompted": false, "signupGroup": "", "rule": "None"},
        ]);

        sqlx::query(
            r#"INSERT INTO applications (
                id, owner, name, display_name,
                logo, homepage_url, organization,
                client_id, client_secret, redirect_uris,
                token_format, expire_in_hours, refresh_expire_in_hours,
                cert, enable_password, enable_signin_session,
                enable_code_signin, enable_internal_signup, enable_idp_signup,
                form_offset,
                signup_items, signin_methods, signin_items,
                grant_types, providers, tags,
                created_at, updated_at
            ) VALUES (
                $1, 'admin', 'app-built-in', 'Casdog',
                '', 'https://casdog.org', 'built-in',
                $2, $3, '',
                'JWT', 168, 336,
                'cert-built-in', true, true,
                true, true, true,
                2,
                $4, $5, $6,
                '["authorization_code","password","client_credentials","token","id_token","refresh_token"]'::jsonb,
                $7, '[]'::jsonb,
                NOW(), NOW()
            )"#,
        )
        .bind(&application_id)
        .bind(&client_id)
        .bind(&client_secret)
        .bind(&signup_items)
        .bind(&signin_methods)
        .bind(&signin_items)
        .bind(&providers)
        .execute(&mut *pool)
        .await?;
        let actor:Option<(String,String,String,bool)>=sqlx::query_as("SELECT id,owner,name,is_admin FROM users WHERE owner='built-in' AND name='admin' AND is_admin AND NOT is_deleted AND NOT is_forbidden")
            .fetch_optional(&mut *pool).await?;
        if let Some((id, owner, name, admin)) = actor {
            crate::services::key_credentials_service::mark_static_application_conn(
                &mut *pool,
                &application_id,
                &crate::hoops::authz::Principal {
                    application_identity: false,
                    id,
                    owner,
                    name,
                    admin,
                },
            )
            .await?;
        }

        tracing::info!("Created built-in application (client_id: {})", client_id);
        Ok(())
    }
}
