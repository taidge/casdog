//! HTTP behavior uses exact responses. Route inventory is checked independently.
use salvo::prelude::*;
use salvo::test::{ResponseExt, TestClient};
fn test_service() -> Service {
    initialize_config();
    let router = casdog::routes::create_router();
    Service::new(router)
}

fn initialize_config() {
    static INITIALIZED: std::sync::Once = std::sync::Once::new();
    INITIALIZED.call_once(|| {
        casdog::config::AppConfig::load().expect("Tests must run from the casdog crate directory");
    });
}

// ===================================================================
// 1.  Health endpoint
// ===================================================================

#[tokio::test]
async fn health_returns_ok_with_json() {
    let service = test_service();
    let mut res = TestClient::get("http://127.0.0.1:8000/api/health")
        .send(&service)
        .await;

    assert_eq!(res.status_code.unwrap(), StatusCode::OK);

    let body: serde_json::Value = res.take_json::<serde_json::Value>().await.unwrap();
    assert_eq!(body["status"], "ok");
    assert!(body["version"].is_string());
}
#[tokio::test]
async fn openapi_spec_route_exists() {
    let service = test_service();
    let mut res = TestClient::get("http://127.0.0.1:8000/api-doc/openapi.json")
        .send(&service)
        .await;

    let status = res.status_code.unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "GET /api-doc/openapi.json should return the OpenAPI spec"
    );

    let body: serde_json::Value = res.take_json::<serde_json::Value>().await.unwrap();
    // OpenAPI 3.x root keys
    assert!(body["openapi"].is_string() || body["swagger"].is_string());
    assert!(body["info"].is_object());
    assert!(body["paths"].is_object());
}

#[tokio::test]
async fn openapi_doc_contains_health_path() {
    let service = test_service();
    let mut res = TestClient::get("http://127.0.0.1:8000/api-doc/openapi.json")
        .send(&service)
        .await;

    let body: serde_json::Value = res.take_json::<serde_json::Value>().await.unwrap();
    let paths = body["paths"].as_object().expect("paths must be an object");
    assert!(
        paths.contains_key("/api/health"),
        "OpenAPI spec must list /api/health"
    );
}
#[tokio::test]
async fn protected_resources_require_a_session() {
    let service = test_service();
    for path in [
        "users",
        "applications",
        "organizations",
        "providers",
        "syncers",
        "orders",
        "payments",
        "records",
    ] {
        let response = TestClient::get(format!("http://localhost/api/{path}"))
            .send(&service)
            .await;
        assert_eq!(
            response.status_code,
            Some(StatusCode::UNAUTHORIZED),
            "{path}"
        );
    }
}
struct DatabaseFixture {
    service: Service,
    pool: sqlx::PgPool,
    owner: String,
    admin_id: String,
    application_id: String,
    client_id: String,
    secret: String,
    auth: String,
}

async fn expect_json(mut response: Response) -> serde_json::Value {
    let status = response.status_code.unwrap();
    let body = response.take_string().await.unwrap();
    assert_eq!(status, StatusCode::OK, "Unexpected HTTP response: {body}");
    serde_json::from_str(&body).expect("Expected JSON response")
}

impl DatabaseFixture {
    async fn new() -> Self {
        initialize_config();
        let url = std::env::var("CASDOG_TEST_DATABASE_URL")
            .expect("Set CASDOG_TEST_DATABASE_URL to a disposable database with all migrations");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .unwrap();
        let service = Service::new(casdog::routes::create_router())
            .hoop(salvo::affix_state::AffixList::new().inject(pool.clone()));
        let owner = format!("parity-{}", uuid::Uuid::new_v4());
        let admin_id = uuid::Uuid::new_v4().to_string();
        let application_id = uuid::Uuid::new_v4().to_string();
        let client_id = uuid::Uuid::new_v4().to_string();
        let secret = uuid::Uuid::new_v4().to_string();
        let hash =
            casdog::services::PasswordService::hash_password("Fixture42!", "argon2", None).unwrap();
        sqlx::query("INSERT INTO organizations (id,owner,name,display_name,password_options) VALUES ($1,$2,$2,'Parity tenant',$3)")
            .bind(uuid::Uuid::new_v4().to_string()).bind(&owner).bind(serde_json::json!(["AtLeast8","Aa","AtLeastOneDigit"])).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO users (id,owner,name,display_name,email,password_hash,password_type,is_admin) VALUES ($1,$2,'fixture-admin','Fixture Admin','admin@example.test',$3,'argon2',true)")
            .bind(&admin_id).bind(&owner).bind(hash).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO applications (id,owner,name,display_name,organization,client_id,client_secret,redirect_uris,enable_password,enable_internal_signup) VALUES ($1,$2,'fixture-app','Fixture App',$2,$3,$4,'https://client.example.test/callback',true,true)")
            .bind(&application_id).bind(&owner).bind(&client_id).bind(&secret).execute(&pool).await.unwrap();
        let login = expect_json(TestClient::post("http://127.0.0.1:8000/api/login")
            .json(&serde_json::json!({"organization":owner,"username":"fixture-admin","password":"Fixture42!","application":"fixture-app","type":"login"}))
            .send(&service).await).await;
        assert_eq!(login["user"]["id"], admin_id);
        let auth = format!("Bearer {}", login["token"].as_str().unwrap());
        Self {
            service,
            pool,
            owner,
            admin_id,
            application_id,
            client_id,
            secret,
            auth,
        }
    }

    async fn cleanup(self) {
        // Every row belongs to a UUID tenant; no seed records are read or modified.
        for table in [
            "forms",
            "tokens",
            "sessions",
            "applications",
            "users",
            "organizations",
        ] {
            sqlx::query(&format!("DELETE FROM {table} WHERE owner=$1"))
                .bind(&self.owner)
                .execute(&self.pool)
                .await
                .unwrap();
        }
        drop(self.service);
        self.pool.close().await;
    }

    async fn grant_code(&self, challenge: &str) -> String {
        let body = expect_json(TestClient::post("http://127.0.0.1:8000/api/grant-consent")
            .add_header("Authorization", &self.auth, true)
            .json(&serde_json::json!({
                "application":format!("{}/fixture-app", self.owner),
                "grantedScopes":["openid","profile","email"], "clientId":self.client_id,
                "responseType":"code", "redirectUri":"https://client.example.test/callback",
                "state":"test-state", "nonce":"test-nonce", "challenge":challenge,"codeChallengeMethod":"S256"
            })).send(&self.service).await).await;
        assert_eq!(body["application"], self.application_id);
        assert_eq!(body["state"], "test-state");
        assert_eq!(body["redirect_uri"], "https://client.example.test/callback");
        body["code"]
            .as_str()
            .expect("Consent must issue a real authorization code")
            .to_string()
    }

    async fn exchange(&self, code: &str, verifier: &str, secret: &str, redirect: &str) -> Response {
        use base64::Engine;
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{secret}", self.client_id));
        let body = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(redirect),
            urlencoding::encode(verifier)
        );
        TestClient::post("http://127.0.0.1:8000/api/login/oauth/access_token")
            .add_header("Authorization", format!("Basic {basic}"), true)
            .add_header("Content-Type", "application/x-www-form-urlencoded", true)
            .body(body)
            .send(&self.service)
            .await
    }
}

#[tokio::test]
#[ignore = "migrated disposable database"]
async fn form_resource_round_trip() {
    let f = DatabaseFixture::new().await;
    let url = "http://localhost/api/forms";
    let created = expect_json(
        TestClient::post(url)
            .add_header("Authorization", &f.auth, true)
            .json(&serde_json::json!({"owner":f.owner,"name":"test-form","display_name":"Form"}))
            .send(&f.service)
            .await,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let path = format!("{url}/{id}");
    let updated = expect_json(
        TestClient::put(&path)
            .add_header("Authorization", &f.auth, true)
            .json(&serde_json::json!({"display_name":"Saved"}))
            .send(&f.service)
            .await,
    )
    .await;
    assert_eq!(updated["display_name"], "Saved");
    let read = expect_json(
        TestClient::get(&path)
            .add_header("Authorization", &f.auth, true)
            .send(&f.service)
            .await,
    )
    .await;
    assert_eq!(read["display_name"], "Saved");
    let response = TestClient::delete(&path)
        .add_header("Authorization", &f.auth, true)
        .send(&f.service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::NO_CONTENT));
    let missing = TestClient::get(&path)
        .add_header("Authorization", &f.auth, true)
        .send(&f.service)
        .await;
    assert_eq!(missing.status_code, Some(StatusCode::NOT_FOUND));
    f.cleanup().await;
}
#[tokio::test]
#[ignore = "requires CASDOG_TEST_DATABASE_URL and all migrations"]
async fn full_login_flow() {
    let f = DatabaseFixture::new().await;
    let signup = expect_json(TestClient::post("http://127.0.0.1:8000/api/signup")
        .json(&serde_json::json!({"organization":f.owner,"username":"new-user","name":"New Display Name","password":"Signup42!","email":"new@example.test","application":"fixture-app"}))
        .send(&f.service).await).await;
    let id = signup["user"]["id"].as_str().unwrap();
    assert_eq!(signup["user"]["name"], "new-user");
    assert_eq!(signup["user"]["display_name"], "New Display Name");
    let login = expect_json(TestClient::post("http://127.0.0.1:8000/api/login")
        .json(&serde_json::json!({"organization":f.owner,"username":"new-user","password":"Signup42!","application":"fixture-app","type":"login"}))
        .send(&f.service).await).await;
    assert_eq!(login["user"]["id"], id);
    let auth = format!("Bearer {}", login["token"].as_str().unwrap());
    let account = expect_json(
        TestClient::get("http://127.0.0.1:8000/api/get-account")
            .add_header("Authorization", &auth, true)
            .send(&f.service)
            .await,
    )
    .await;
    assert_eq!(account["id"], id);
    assert_eq!(account["owner"], f.owner);
    let logout = TestClient::get("http://127.0.0.1:8000/api/logout")
        .add_header("Authorization", &auth, true)
        .send(&f.service)
        .await;
    assert_eq!(logout.status_code, Some(StatusCode::OK));
    for old in [
        auth,
        format!("Bearer {}", signup["token"].as_str().unwrap()),
    ] {
        let rejected = TestClient::get("http://127.0.0.1:8000/api/get-account")
            .add_header("Authorization", old, true)
            .send(&f.service)
            .await;
        assert_eq!(rejected.status_code, Some(StatusCode::UNAUTHORIZED));
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CASDOG_TEST_DATABASE_URL and all migrations"]
async fn crud_users_full_cycle() {
    let f = DatabaseFixture::new().await;
    let created = expect_json(TestClient::post("http://127.0.0.1:8000/api/users")
        .add_header("Authorization", &f.auth, true)
        .json(&serde_json::json!({"owner":f.owner,"name":"crud-user","display_name":"CRUD User","password":"Created42!","email":"crud@example.test"}))
        .send(&f.service).await).await;
    let id = created["id"].as_str().unwrap();
    assert_eq!(created["name"], "crud-user");
    assert_eq!(created["owner"], f.owner);
    assert!(created.get("password_hash").is_none());
    let route = format!("http://127.0.0.1:8000/api/users/{id}");
    let read = expect_json(
        TestClient::get(&route)
            .add_header("Authorization", &f.auth, true)
            .send(&f.service)
            .await,
    )
    .await;
    assert_eq!(read["email"], "crud@example.test");
    let list = expect_json(
        TestClient::get(format!("http://127.0.0.1:8000/api/users?owner={}", f.owner))
            .add_header("Authorization", &f.auth, true)
            .send(&f.service)
            .await,
    )
    .await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
    assert!(
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["id"] == id)
    );
    let updated = expect_json(
        TestClient::put(&route)
            .add_header("Authorization", &f.auth, true)
            .json(&serde_json::json!({"display_name":"Updated CRUD User"}))
            .send(&f.service)
            .await,
    )
    .await;
    assert_eq!(updated["display_name"], "Updated CRUD User");
    let stored: String = sqlx::query_scalar("SELECT display_name FROM users WHERE id=$1")
        .bind(id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert_eq!(stored, "Updated CRUD User");
    let deleted = TestClient::delete(&route)
        .add_header("Authorization", &f.auth, true)
        .send(&f.service)
        .await;
    assert_eq!(deleted.status_code, Some(StatusCode::NO_CONTENT));
    let missing = TestClient::get(&route)
        .add_header("Authorization", &f.auth, true)
        .send(&f.service)
        .await;
    assert_eq!(missing.status_code, Some(StatusCode::NOT_FOUND));
    let removed: bool = sqlx::query_scalar("SELECT is_deleted FROM users WHERE id=$1")
        .bind(id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert!(removed);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CASDOG_TEST_DATABASE_URL and all migrations"]
async fn oauth2_authorization_code_flow() {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let f = DatabaseFixture::new().await;
    let verifier = "test-pkce-verifier-with-at-least-forty-three-characters";
    let challenge =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
    let code = f.grant_code(&challenge).await;
    let redirect = "https://client.example.test/callback";
    for (candidate, secret, target) in [
        (verifier, "wrong-secret", redirect),
        ("wrong-verifier", f.secret.as_str(), redirect),
        (
            verifier,
            f.secret.as_str(),
            "https://evil.example.test/callback",
        ),
    ] {
        let denied = f.exchange(&code, candidate, secret, target).await;
        assert!(
            denied.status_code.unwrap().is_client_error(),
            "Invalid OAuth proof must fail"
        );
    }
    let issued = expect_json(f.exchange(&code, verifier, &f.secret, redirect).await).await;
    let access = issued["access_token"].as_str().unwrap();
    let refresh = issued["refresh_token"].as_str().unwrap();
    assert!(!access.is_empty());
    assert!(!refresh.is_empty());
    let config = casdog::config::AppConfig::get();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.set_audience(&[f.client_id.as_str()]);
    validation.set_issuer(&[config
        .server
        .public_url
        .unwrap_or_else(|| format!("http://{}:{}", config.server.host, config.server.port))]);
    let id_claims = jsonwebtoken::decode::<serde_json::Value>(
        issued["id_token"].as_str().unwrap(),
        &jsonwebtoken::DecodingKey::from_secret(config.jwt.secret.as_bytes()),
        &validation,
    )
    .unwrap()
    .claims;
    assert_eq!(id_claims["sub"], f.admin_id);
    assert_eq!(id_claims["nonce"], "test-nonce");
    assert_eq!(id_claims["email_verified"], false);

    let replay = f.exchange(&code, verifier, &f.secret, redirect).await;
    assert!(replay.status_code.unwrap().is_client_error());
    let userinfo = expect_json(
        TestClient::get("http://127.0.0.1:8000/api/userinfo")
            .add_header("Authorization", format!("Bearer {access}"), true)
            .send(&f.service)
            .await,
    )
    .await;
    assert_eq!(userinfo["sub"], f.admin_id);
    assert_eq!(userinfo["email"], "admin@example.test");
    let refresh_body = serde_json::json!({"grant_type":"refresh_token","client_id":f.client_id,"client_secret":f.secret,"refresh_token":refresh});
    let rotated = expect_json(
        TestClient::post("http://127.0.0.1:8000/api/login/oauth/access_token")
            .json(&refresh_body)
            .send(&f.service)
            .await,
    )
    .await;
    let next_access = rotated["access_token"].as_str().unwrap();
    assert_ne!(next_access, access);
    assert_ne!(rotated["refresh_token"], refresh);
    let old_refresh = TestClient::post("http://127.0.0.1:8000/api/login/oauth/access_token")
        .json(&refresh_body)
        .send(&f.service)
        .await;
    assert!(old_refresh.status_code.unwrap().is_client_error());
    let old_access = TestClient::get("http://127.0.0.1:8000/api/userinfo")
        .add_header("Authorization", format!("Bearer {access}"), true)
        .send(&f.service)
        .await;
    assert_eq!(old_access.status_code, Some(StatusCode::UNAUTHORIZED));
    let refreshed_info = expect_json(
        TestClient::get("http://127.0.0.1:8000/api/userinfo")
            .add_header("Authorization", format!("Bearer {next_access}"), true)
            .send(&f.service)
            .await,
    )
    .await;
    assert_eq!(refreshed_info["sub"], f.admin_id);
    let consent: serde_json::Value = sqlx::query_scalar(
        "SELECT granted_scopes FROM consent_records WHERE user_id=$1 AND application_id=$2",
    )
    .bind(&f.admin_id)
    .bind(&f.application_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(
        consent
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("email"))
    );
    // Selective SSO logout must never revoke another user's tokens for this app.
    let other = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users(id,owner,name,display_name,password_hash) VALUES($1,$2,'other-user','Other','unused')")
        .bind(&other).bind(&f.owner).execute(&f.pool).await.unwrap();
    sqlx::query("INSERT INTO tokens(id,owner,name,application,organization,user_id,access_token) VALUES($1,$2,'other-token','fixture-app',$2,$3,$1)")
        .bind(uuid::Uuid::new_v4().to_string()).bind(&f.owner).bind(&other).execute(&f.pool).await.unwrap();
    let logout = TestClient::post(
        "http://127.0.0.1:8000/api/sso-logout?logout_all=false&application=fixture-app",
    )
    .add_header("Authorization", &f.auth, true)
    .send(&f.service)
    .await;
    assert_eq!(logout.status_code, Some(StatusCode::OK));
    let other_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tokens WHERE user_id=$1")
        .bind(&other)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert_eq!(other_count, 1);
    let own_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tokens WHERE user_id=$1")
        .bind(&f.admin_id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert_eq!(own_count, 0);
    f.cleanup().await;
}

#[test]
fn openapi_matches_business_routes() {
    use std::collections::BTreeSet;
    initialize_config();
    let routes = casdog::routes::route_inventory();
    let actual: BTreeSet<_> = routes
        .iter()
        .map(|r| (r.path.clone(), format!("{:?}", r.method).to_lowercase()))
        .collect();
    assert!(
        routes
            .iter()
            .any(|r| r.path == "/api/users" && r.access == casdog::routes::Access::Authenticated)
    );
    let spec = serde_json::to_value(casdog::routes::create_openapi_doc()).unwrap();
    let mut documented = BTreeSet::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            if !matches!(
                method.as_str(),
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
            ) {
                continue;
            }
            assert!(op["operationId"].is_string(), "{method} {path}");
            documented.insert((path.clone(), method.clone()));
        }
    }
    assert_eq!(actual, documented);
    assert!(spec["paths"]["/api/login"]["post"]["requestBody"].is_object());
    assert!(
        spec["components"]["schemas"]
            .to_string()
            .contains("mfa_types")
    );
    for path in ["/api/orders", "/api/payments", "/api/records"] {
        assert!(!actual.contains(&(path.into(), "post".into())));
    }
}
