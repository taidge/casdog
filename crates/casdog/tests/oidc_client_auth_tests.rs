//! Registered private-key client assertions and P-384 identities over real HTTP/PG.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use casdog::{
    config::AppConfig,
    models::Provider,
    services::providers::{
        generic_oauth::{self as generic, GenericOAuthProvider},
        oauth_provider::{OAuthExchangeContext, OAuthProviderTrait},
        oidc_identity,
    },
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p384::elliptic_curve::sec1::ToEncodedPoint;
use rsa::{
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
    traits::PublicKeyParts,
};
use salvo::{
    prelude::*,
    test::{ResponseExt, TestClient},
};
use serde_json::{Value, json};
use sha2::Digest;
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicU8, AtomicUsize, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
const NONCE: &str = "bound-oidc-p384-nonce-0123456789abcdef";
const SUBJECT: &str = "p384-private-client-subject";
const ACCESS: &str = "p384-bound-access-token";
static CLIENT_RSA: LazyLock<rsa::RsaPrivateKey> =
    LazyLock::new(|| rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap());
static ID_EC: LazyLock<p384::SecretKey> =
    LazyLock::new(|| p384::SecretKey::random(&mut rand::rngs::OsRng));
fn private_credential(algorithm: &str) -> String {
    let pem = match algorithm {
        "ES384" => ID_EC
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string(),
        "ES256" => p256::SecretKey::random(&mut rand::rngs::OsRng)
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string(),
        _ => CLIENT_RSA
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string(),
    };
    json!({"private_key":pem,"algorithm":algorithm,"kid":"client-key"}).to_string()
}
fn client_key() -> DecodingKey {
    DecodingKey::from_rsa_raw_components(
        &CLIENT_RSA.n().to_bytes_be(),
        &CLIENT_RSA.e().to_bytes_be(),
    )
}
fn ec_jwk() -> Value {
    let point = ID_EC.public_key().to_encoded_point(false);
    json!({"kty":"EC","kid":"identity-p384","use":"sig","alg":"ES384","crv":"P-384","x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),"y":URL_SAFE_NO_PAD.encode(point.y().unwrap())})
}
fn identity(issuer: &str, nonce: &str) -> Value {
    let now = chrono::Utc::now().timestamp();
    let digest = sha2::Sha384::digest(ACCESS.as_bytes());
    json!({"iss":issuer,"sub":SUBJECT,"aud":"client-id","iat":now,"exp":now+300,"nonce":nonce,"at_hash":URL_SAFE_NO_PAD.encode(&digest[..24]),"name":"P384 Identity","preferred_username":"p384-user","email":"same@example.test","email_verified":true})
}
fn sign_identity(claims: &Value) -> String {
    let mut header = Header::new(Algorithm::ES384);
    header.kid = Some("identity-p384".into());
    let pem = ID_EC.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
    jsonwebtoken::encode(
        &header,
        claims,
        &EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
    )
    .unwrap()
}
fn verified(raw: &str, key: &Value) -> bool {
    oidc_identity::verify(
        raw,
        &json!({"keys":[key]}),
        "https://p384.test/issuer",
        "client-id",
        NONCE,
        chrono::Utc::now().timestamp(),
        &["ES384".into()],
        ACCESS,
    )
    .is_ok()
}
#[test]
fn es384_requires_p384_signature_point_and_sha384_access_token_binding() {
    let good = identity("https://p384.test/issuer", NONCE);
    let token = sign_identity(&good);
    assert!(verified(&token, &ec_jwk()));
    for (field, value) in [
        ("crv", json!("P-256")),
        ("alg", json!("ES256")),
        ("x", json!(URL_SAFE_NO_PAD.encode([0u8; 48]))),
        ("y", json!(URL_SAFE_NO_PAD.encode([0u8; 32]))),
        ("d", json!("private-material")),
    ] {
        let mut key = ec_jwk();
        key[field] = value;
        assert!(!verified(&token, &key), "{field}");
    }
    let mut claims = good;
    let digest = sha2::Sha256::digest(ACCESS.as_bytes());
    claims["at_hash"] = json!(URL_SAFE_NO_PAD.encode(&digest[..16]));
    assert!(!verified(&sign_identity(&claims), &ec_jwk()));
    let mut altered = token.into_bytes();
    let index = altered.len() - 9;
    altered[index] = if altered[index] == b'A' { b'B' } else { b'A' };
    assert!(!verified(std::str::from_utf8(&altered).unwrap(), &ec_jwk()));
}
#[test]
fn private_client_credentials_validate_real_keys_and_create_short_unique_bound_assertions() {
    let endpoint = "https://auth.test/token";
    for name in [
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384",
    ] {
        let raw = private_credential(name);
        assert_eq!(
            oidc_identity::validate_client_credential(&raw).unwrap(),
            name
        );
        let first = oidc_identity::client_assertion(&raw, "registered-client", endpoint).unwrap();
        let second = oidc_identity::client_assertion(&raw, "registered-client", endpoint).unwrap();
        let algorithm = oidc_identity::supported_alg(name).unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        let key = if name.starts_with('E') {
            let bytes = if name == "ES384" {
                p384::SecretKey::from_pkcs8_pem(parsed["private_key"].as_str().unwrap())
                    .unwrap()
                    .public_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec()
            } else {
                p256::SecretKey::from_pkcs8_pem(parsed["private_key"].as_str().unwrap())
                    .unwrap()
                    .public_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec()
            };
            DecodingKey::from_ec_der(&bytes)
        } else {
            client_key()
        };
        let mut validation = Validation::new(algorithm);
        validation.leeway = 0;
        validation.set_issuer(&["registered-client"]);
        validation.set_audience(&[endpoint]);
        validation.sub = Some("registered-client".into());
        let first = jsonwebtoken::decode::<Value>(&first, &key, &validation).unwrap();
        let second = jsonwebtoken::decode::<Value>(&second, &key, &validation).unwrap();
        assert_eq!(first.header.kid.as_deref(), Some("client-key"));
        assert_eq!(
            first.claims["exp"].as_i64().unwrap() - first.claims["iat"].as_i64().unwrap(),
            120
        );
        assert_ne!(first.claims["jti"], second.claims["jti"]);
        assert!(uuid::Uuid::parse_str(first.claims["jti"].as_str().unwrap()).is_ok());
    }
    for raw in [
        "not-json".to_owned(),
        "***".into(),
        json!({"private_key":"secret","algorithm":"RS256"}).to_string(),
        private_credential("HS256"),
        json!({"private_key":"secret","algorithm":"none"}).to_string(),
        json!({"private_key":"secret","algorithm":"ES384","unknown":"value"}).to_string(),
    ] {
        let error = oidc_identity::validate_client_credential(&raw)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("BEGIN"));
        assert!(!error.contains("secret"));
    }
    let mut mismatch: Value = serde_json::from_str(&private_credential("ES384")).unwrap();
    mismatch["algorithm"] = json!("ES256");
    assert!(oidc_identity::validate_client_credential(&mismatch.to_string()).is_err());
    let weak = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024)
        .unwrap()
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .unwrap();
    assert!(
        oidc_identity::validate_client_credential(
            &json!({"private_key":weak.as_str(),"algorithm":"RS256"}).to_string()
        )
        .is_err()
    );
}
fn record(origin: &str) -> Provider {
    let now = chrono::Utc::now();
    serde_json::from_value(json!({"id":"private-oidc","owner":"tenant","name":"private-oidc","display_name":"Private OIDC","created_at":now,"updated_at":now,"category":"OAuth","type":"OIDC","disable_ssl":false,"enable_sign_authn_request":false,"domain":format!("{origin}/issuer"),"method":"private_key_jwt","client_id":"client-id","client_secret":private_credential("RS256")})).unwrap()
}
struct Wire {
    origin: String,
    mode: Arc<AtomicU8>,
    hits: Arc<AtomicUsize>,
    assertions: Arc<Mutex<Vec<Value>>>,
    expected: Arc<Mutex<(String, String)>>,
    task: tokio::task::JoinHandle<()>,
}
impl Wire {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mode = Arc::new(AtomicU8::new(0));
        let hits = Arc::new(AtomicUsize::new(0));
        let assertions = Arc::new(Mutex::new(Vec::<Value>::new()));
        let expected = Arc::new(Mutex::new((NONCE.to_owned(), String::new())));
        let (o, m, h, a, e) = (
            origin.clone(),
            mode.clone(),
            hits.clone(),
            assertions.clone(),
            expected.clone(),
        );
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (o, m, h, a, e) = (o.clone(), m.clone(), h.clone(), a.clone(), e.clone());
                tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    let end = loop {
                        let mut chunk = [0; 4096];
                        let n = stream.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&chunk[..n]);
                        assert!(bytes.len() < 131072);
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            let size = String::from_utf8_lossy(&bytes[..end])
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            if bytes.len() >= end + 4 + size {
                                break end;
                            }
                        }
                    };
                    h.fetch_add(1, Ordering::SeqCst);
                    let head = String::from_utf8_lossy(&bytes[..end]);
                    let path = head.lines().next().unwrap().split(' ').nth(1).unwrap();
                    let mode = m.load(Ordering::SeqCst);
                    let mut status = "200 OK";
                    let body;
                    if path == "/issuer/.well-known/openid-configuration" {
                        body=json!({"issuer":format!("{o}/issuer"),"authorization_endpoint":format!("{o}/authorize"),"token_endpoint":format!("{o}/token"),"jwks_uri":format!("{o}/jwks"),"id_token_signing_alg_values_supported":["ES384"],"token_endpoint_auth_methods_supported":[if mode==1{"client_secret_post"}else{"private_key_jwt"}],"token_endpoint_auth_signing_alg_values_supported":[if mode==2{"ES384"}else{"RS256"}],"code_challenge_methods_supported":["S256"]}).to_string();
                    } else if path == "/token" {
                        assert!(head.starts_with("POST /token "));
                        assert!(!head.to_ascii_lowercase().contains("authorization:"));
                        let body_text = String::from_utf8_lossy(&bytes[end + 4..]);
                        assert!(!body_text.contains("PRIVATE"));
                        let parsed =
                            reqwest::Url::parse(&format!("http://form/?{body_text}")).unwrap();
                        let form: std::collections::BTreeMap<_, _> =
                            parsed.query_pairs().into_owned().collect();
                        assert!(!form.contains_key("client_secret"));
                        assert_eq!(form["client_id"], "client-id");
                        assert_eq!(
                            form["client_assertion_type"],
                            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        );
                        assert_eq!(form["code"], "good-code");
                        let endpoint = format!("{o}/token");
                        let mut validation = Validation::new(Algorithm::RS256);
                        validation.leeway = 0;
                        validation.set_audience(&[endpoint]);
                        validation.set_issuer(&["client-id"]);
                        validation.sub = Some("client-id".into());
                        if let Ok(assertion) = jsonwebtoken::decode::<Value>(
                            &form["client_assertion"],
                            &client_key(),
                            &validation,
                        ) {
                            assert_eq!(assertion.header.kid.as_deref(), Some("client-key"));
                            let now = chrono::Utc::now().timestamp();
                            assert!(
                                (now - 5..=now + 5)
                                    .contains(&assertion.claims["iat"].as_i64().unwrap())
                            );
                            assert_eq!(
                                assertion.claims["exp"].as_i64().unwrap()
                                    - assertion.claims["iat"].as_i64().unwrap(),
                                120
                            );
                            {
                                let mut saved = a.lock().unwrap();
                                assert!(!saved.iter().any(|v| v["jti"] == assertion.claims["jti"]));
                                saved.push(assertion.claims);
                            }
                            let expected = e.lock().unwrap().clone();
                            if !expected.1.is_empty() {
                                assert_eq!(
                                    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(
                                        form["code_verifier"].as_bytes()
                                    )),
                                    expected.1
                                );
                            }
                            let mut claims = identity(&format!("{o}/issuer"), &expected.0);
                            if mode == 3 {
                                claims["nonce"] = json!("wrong-flow-nonce");
                            }
                            if mode == 6 {
                                claims["at_hash"] = json!("not-a-sha384-binding");
                            }
                            body=json!({"access_token":ACCESS,"token_type":"Bearer","id_token":sign_identity(&claims)}).to_string();
                        } else {
                            status = "400 Bad Request";
                            body = json!({"error":"invalid_client"}).to_string();
                        }
                    } else if path == "/jwks" {
                        let mut key = ec_jwk();
                        if mode == 5 {
                            key["crv"] = json!("P-256");
                        }
                        if mode == 7 {
                            key["x"] = json!(URL_SAFE_NO_PAD.encode([0u8; 48]));
                            key["y"] = json!(URL_SAFE_NO_PAD.encode([0u8; 48]));
                        }
                        body = json!({"keys":[key]}).to_string();
                    } else {
                        status = "404 Not Found";
                        body = "{}".into();
                    }
                    let _=stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await;
                });
            }
        });
        Self {
            origin,
            mode,
            hits,
            assertions,
            expected,
            task,
        }
    }
    fn expect_url(&self, url: &str) -> String {
        let url = reqwest::Url::parse(url).unwrap();
        let values: std::collections::BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        assert!(!url.as_str().contains("PRIVATE"));
        *self.expected.lock().unwrap() =
            (values["nonce"].clone(), values["code_challenge"].clone());
        values["state"].clone()
    }
}
impl Drop for Wire {
    fn drop(&mut self) {
        self.task.abort();
    }
}
#[tokio::test]
async fn private_assertion_and_es384_identity_use_real_registered_keys_and_discovery_algorithm_policy()
 {
    let wire = Wire::start().await;
    let mut provider = record(&wire.origin);
    let endpoints = generic::resolve_endpoints(&provider, true).await.unwrap();
    assert_eq!(endpoints.client_auth, "private_key_jwt");
    assert_eq!(
        endpoints.client_assertion_algorithm.as_deref(),
        Some("RS256")
    );
    let context = OAuthExchangeContext {
        nonce: Some(NONCE.into()),
        started_at: Some(chrono::Utc::now().timestamp()),
        ..Default::default()
    };
    for _ in 0..2 {
        let client = GenericOAuthProvider::from_resolved(&provider, &endpoints, true).unwrap();
        let token = client
            .exchange_code_token("good-code", "https://app.test/callback", &context)
            .await
            .unwrap();
        let info = user_info(&client, &token, &context).await.unwrap();
        assert_eq!(info.id, SUBJECT);
    }
    assert_eq!(wire.assertions.lock().unwrap().len(), 2);
    for mode in [1, 2] {
        wire.mode.store(mode, Ordering::SeqCst);
        assert!(generic::resolve_endpoints(&provider, true).await.is_err());
    }
    for mode in [3, 5, 6, 7] {
        wire.mode.store(mode, Ordering::SeqCst);
        let client = GenericOAuthProvider::from_resolved(&provider, &endpoints, true).unwrap();
        let token = client
            .exchange_code_token("good-code", "https://app.test/callback", &context)
            .await
            .unwrap();
        assert!(
            user_info(&client, &token, &context).await.is_err(),
            "mode {mode}"
        );
    }
    wire.mode.store(0, Ordering::SeqCst);
    let wrong = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)
        .unwrap()
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .unwrap();
    provider.client_secret = Some(
        json!({"private_key":wrong.as_str(),"algorithm":"RS256","kid":"client-key"}).to_string(),
    );
    let client = GenericOAuthProvider::from_resolved(&provider, &endpoints, true).unwrap();
    let error = client
        .exchange_code_token("good-code", "https://app.test/callback", &context)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("PRIVATE"));
    assert!(!error.contains("client_assertion"));
}

fn server_origin() -> String {
    let cfg = AppConfig::get();
    reqwest::Url::parse(
        &cfg.server
            .public_url
            .unwrap_or_else(|| format!("http://{}:{}", cfg.server.host, cfg.server.port)),
    )
    .unwrap()
    .origin()
    .ascii_serialization()
}
fn jwt(id: &str, owner: &str, name: &str, admin: bool) -> String {
    let now = chrono::Utc::now();
    jsonwebtoken::encode(&Header::default(),&json!({"sub":id,"owner":owner,"name":name,"is_admin":admin,"iat":now.timestamp(),"issued_at_ms":now.timestamp_millis(),"exp":now.timestamp()+3600,"iss":AppConfig::get().jwt.issuer}),&EncodingKey::from_secret(AppConfig::get().jwt.secret.as_bytes())).unwrap()
}
fn cookie(response: &Response, prefix: &str) -> String {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(prefix))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}
struct Fixture {
    pool: PgPool,
    service: Service,
    other: Service,
    wire: Wire,
    owner: String,
    foreign: String,
    app: String,
    other_app: String,
    provider: String,
    name: String,
    admin: String,
    admin_name: String,
    user: String,
}
impl Fixture {
    async fn new() -> Self {
        AppConfig::load().unwrap();
        let database = std::env::var("CASDOG_TEST_DATABASE_URL").unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&database)
            .await
            .unwrap();
        let other_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&database)
            .await
            .unwrap();
        let service = Service::new(casdog::routes::create_router())
            .hoop(salvo::affix_state::AffixList::new().inject(pool.clone()));
        let other = Service::new(casdog::routes::create_router())
            .hoop(salvo::affix_state::AffixList::new().inject(other_pool));
        let owner = format!("private-oidc-{}", uuid::Uuid::new_v4().simple());
        let foreign = format!("foreign-{}", uuid::Uuid::new_v4().simple());
        let app = uuid::Uuid::new_v4().to_string();
        let other_app = uuid::Uuid::new_v4().to_string();
        let admin = uuid::Uuid::new_v4().to_string();
        let admin_name = format!("private-admin-{}", uuid::Uuid::new_v4().simple());
        let user = uuid::Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO organizations(id,owner,name,display_name) VALUES($1,'admin','built-in','Built in') ON CONFLICT(name) DO NOTHING").bind(uuid::Uuid::new_v4().to_string()).execute(&pool).await.unwrap();
        for org in [&owner, &foreign] {
            sqlx::query("INSERT INTO organizations(id,owner,name,display_name) VALUES($1,'admin',$2,'Private OIDC')").bind(uuid::Uuid::new_v4().to_string()).bind(org).execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO users(id,owner,name,display_name,password_hash,is_admin) VALUES($1,'built-in',$2,'Admin','unused',true)").bind(&admin).bind(&admin_name).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO users(id,owner,name,display_name,password_hash,email,email_verified) VALUES($1,$2,'existing','Existing','unused','same@example.test',false)").bind(&user).bind(&owner).execute(&pool).await.unwrap();
        let wire = Wire::start().await;
        let name = format!("private-oidc-{}", uuid::Uuid::new_v4().simple());
        let mut response=TestClient::post("http://localhost/api/providers").bearer_auth(jwt(&admin,"built-in",&admin_name,true)).json(&json!({"owner":owner,"name":name,"display_name":"Private OIDC","category":"OAuth","type":"OIDC","domain":format!("{}/issuer",wire.origin),"method":"private_key_jwt","client_id":"client-id","client_secret":private_credential("RS256")})).send(&service).await;
        let status = response.status_code;
        let body: Value = response.take_json().await.unwrap();
        assert_eq!(status, Some(StatusCode::OK), "{body}");
        assert_eq!(body["client_secret"], "***");
        assert!(!body.to_string().contains("PRIVATE"));
        let provider = body["id"].as_str().unwrap().to_owned();
        sqlx::query("INSERT INTO applications(id,owner,name,display_name,organization,client_id,client_secret,redirect_uris,enable_idp_signup,providers) VALUES($1,$2,$1,'Private OIDC',$2,$1,'secret','',true,$3)").bind(&app).bind(&owner).bind(json!([{"name":format!("{owner}/{name}"),"canSignIn":true,"canSignUp":true}])).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO applications(id,owner,name,display_name,organization,client_id,client_secret,redirect_uris,enable_idp_signup,providers) VALUES($1,$2,$1,'Foreign',$2,$1,'secret','',true,'[]')").bind(&other_app).bind(&foreign).execute(&pool).await.unwrap();
        Self {
            pool,
            service,
            other,
            wire,
            owner,
            foreign,
            app,
            other_app,
            provider,
            name,
            admin,
            admin_name,
            user,
        }
    }
    async fn request(&self, method: &str, path: &str, body: Option<Value>) -> Response {
        let url = format!("http://localhost{path}");
        let req = match method {
            "GET" => TestClient::get(url),
            "POST" => TestClient::post(url),
            "PUT" => TestClient::put(url),
            "DELETE" => TestClient::delete(url),
            _ => unreachable!(),
        }
        .bearer_auth(jwt(&self.admin, "built-in", &self.admin_name, true));
        if let Some(body) = body {
            req.json(&body).send(&self.service).await
        } else {
            req.send(&self.service).await
        }
    }
    async fn ok(&self, method: &str, path: &str, body: Option<Value>) -> Value {
        let mut response = self.request(method, path, body).await;
        let status = response.status_code;
        let value: Value = response.take_json().await.unwrap();
        assert_eq!(status, Some(StatusCode::OK), "{value}");
        value
    }
    async fn approve(&self) {
        assert_eq!(
            self.ok(
                "POST",
                &format!("/api/providers/{}/network-approval", self.provider),
                Some(json!({"allow_private":true}))
            )
            .await["allow_private"],
            true
        );
    }
    async fn begin(&self) -> (String, String) {
        let mut response = TestClient::get(format!(
            "http://localhost/api/auth/{}?application={}",
            self.name, self.app
        ))
        .send(&self.service)
        .await;
        let status = response.status_code;
        let browser = cookie(&response, "casdog_oauth_browser=");
        let body: Value = response.take_json().await.unwrap();
        assert_eq!(status, Some(StatusCode::OK), "{body}");
        let state = self.wire.expect_url(body["url"].as_str().unwrap());
        (state, browser)
    }
    async fn callback(&self, state: &str, browser: &str) -> Response {
        TestClient::get(format!(
            "http://localhost/api/auth/{}/callback?state={state}&code=good-code&application={}",
            self.name, self.other_app
        ))
        .add_header("cookie", browser, true)
        .send(&self.other)
        .await
    }
    async fn complete(&self, proof: &str, body: Value) -> Response {
        TestClient::post("http://localhost/api/auth/session")
            .add_header("cookie", proof, true)
            .add_header("origin", server_origin(), true)
            .json(&body)
            .send(&self.service)
            .await
    }
    async fn saved(&self) -> String {
        sqlx::query_scalar("SELECT client_secret FROM providers WHERE id=$1")
            .bind(&self.provider)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
    async fn cleanup(&self) {
        for org in [&self.owner, &self.foreign] {
            for sql in [
                "DELETE FROM social_oauth_completions WHERE organization=$1",
                "DELETE FROM social_oauth_flows WHERE organization=$1",
                "DELETE FROM users WHERE owner=$1",
                "DELETE FROM applications WHERE organization=$1",
                "DELETE FROM providers WHERE owner=$1",
                "DELETE FROM organizations WHERE name=$1",
            ] {
                sqlx::query(sql)
                    .bind(org)
                    .execute(&self.pool)
                    .await
                    .unwrap();
            }
        }
        sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(&self.admin)
            .execute(&self.pool)
            .await
            .unwrap();
    }
}
#[tokio::test]
#[ignore = "requires disposable migrated PostgreSQL"]
async fn private_key_native_mask_retain_validation_and_rotation_invalidate_pending_proofs() {
    let f = Fixture::new().await;
    let original = f.saved().await;
    let path = format!("/api/providers/{}", f.provider);
    let native = f.ok("GET", &path, None).await;
    assert_eq!(native["client_secret"], "***");
    assert!(!native.to_string().contains("PRIVATE"));
    f.ok(
        "PUT",
        &path,
        Some(json!({"display_name":"Reviewed private OIDC","client_secret":"***"})),
    )
    .await;
    assert_eq!(f.saved().await, original);
    for patch in [
        json!({"client_secret":json!({"private_key":"bad-secret","algorithm":"RS256"}).to_string()}),
        json!({"method":"client_secret_post","client_secret":"***"}),
        json!({"method":"none"}),
        json!({"client_secret":json!({"private_key":"bad-secret","algorithm":"none"}).to_string()}),
    ] {
        let mut response = f.request("PUT", &path, Some(patch)).await;
        assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
        let text = response.take_string().await.unwrap();
        assert!(!text.contains("bad-secret"));
        assert_eq!(f.saved().await, original);
    }
    let invalid = f
        .request(
            "PUT",
            &path,
            Some(json!({"client_secret":"bad-secret","method":"private_key_jwt"})),
        )
        .await;
    assert_eq!(invalid.status_code, Some(StatusCode::BAD_REQUEST));
    assert_eq!(f.saved().await, original);
    f.approve().await;
    for mode in [1, 2] {
        f.wire.mode.store(mode, Ordering::SeqCst);
        let response = TestClient::get(format!(
            "http://localhost/api/auth/{}?application={}",
            f.name, f.app
        ))
        .send(&f.service)
        .await;
        assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM social_oauth_flows WHERE organization=$1")
                .bind(&f.owner)
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(
            count, 0,
            "unadvertised client method/algorithm must not create browser state"
        );
    }
    f.wire.mode.store(0, Ordering::SeqCst);
    let (state, browser) = f.begin().await;
    let before = f.wire.hits.load(Ordering::SeqCst);
    f.ok(
        "PUT",
        &path,
        Some(json!({"client_secret":private_credential("ES384")})),
    )
    .await;
    assert_eq!(
        f.callback(&state, &browser).await.status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(f.wire.hits.load(Ordering::SeqCst), before);
    let approval = f
        .ok(
            "GET",
            &format!("/api/providers/{}/network-approval", f.provider),
            None,
        )
        .await;
    assert_eq!(approval["stale"], true);
    assert_eq!(approval["allow_private"], false);
    f.cleanup().await;
}
#[tokio::test]
#[ignore = "requires disposable migrated PostgreSQL"]
async fn private_key_exchange_and_es384_id_token_sign_in_across_instances_preserve_tenant_and_no_email_merge()
 {
    let f = Fixture::new().await;
    f.approve().await;
    let before = f.wire.hits.load(Ordering::SeqCst);
    let foreign = TestClient::get(format!(
        "http://localhost/api/auth/{}?application={}",
        f.name, f.other_app
    ))
    .send(&f.service)
    .await;
    assert_eq!(foreign.status_code, Some(StatusCode::FORBIDDEN));
    assert_eq!(f.wire.hits.load(Ordering::SeqCst), before);
    let (state, browser) = f.begin().await;
    let response = f.callback(&state, &browser).await;
    assert_eq!(response.status_code, Some(StatusCode::SEE_OTHER));
    let proof = cookie(&response, "casdog_oauth_completion=");
    let mut response = f.complete(&proof, json!({})).await;
    let status = response.status_code;
    let body: Value = response.take_json().await.unwrap();
    assert_eq!(status, Some(StatusCode::OK), "{body}");
    assert_ne!(body["user"]["id"], f.user);
    assert_eq!(body["user"]["owner"], f.owner);
    assert_eq!(body["user"]["email_verified"], true);
    assert!(!body["token"].as_str().unwrap().is_empty());
    assert!(!body.to_string().contains("PRIVATE"));
    assert_eq!(f.wire.assertions.lock().unwrap().len(), 1);
    assert_eq!(
        f.callback(&state, &browser).await.status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    f.cleanup().await;
}
#[tokio::test]
#[ignore = "requires disposable migrated PostgreSQL"]
async fn private_key_es384_linked_account_mfa_and_revocation_never_degrade_authentication() {
    let f = Fixture::new().await;
    f.approve().await;
    let mut response = TestClient::post(format!("http://localhost/api/auth/{}/link", f.name))
        .bearer_auth(jwt(&f.user, &f.owner, "existing", false))
        .add_header("origin", server_origin(), true)
        .json(&json!({"application":f.app}))
        .send(&f.service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    let browser = cookie(&response, "casdog_oauth_browser=");
    let body: Value = response.take_json().await.unwrap();
    let state = f.wire.expect_url(body["url"].as_str().unwrap());
    assert_eq!(
        f.callback(&state, &browser).await.status_code,
        Some(StatusCode::SEE_OTHER)
    );
    sqlx::query("UPDATE users SET mfa_enabled=true,totp_secret='JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP' WHERE id=$1").bind(&f.user).execute(&f.pool).await.unwrap();
    sqlx::query("INSERT INTO user_mfa(id,user_id,mfa_type,secret,is_enabled,recovery_codes) VALUES($1,$2,'totp','JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',true,'[\"private-recovery\"]')").bind(uuid::Uuid::new_v4().to_string()).bind(&f.user).execute(&f.pool).await.unwrap();
    let (state, browser) = f.begin().await;
    let response = f.callback(&state, &browser).await;
    let proof = cookie(&response, "casdog_oauth_completion=");
    let mut response = f.complete(&proof, json!({})).await;
    let body: Value = response.take_json().await.unwrap();
    assert_eq!(body["mfa_required"], true);
    assert!(body["token"].as_str().unwrap_or_default().is_empty());
    f.ok(
        "DELETE",
        &format!("/api/providers/{}/network-approval", f.provider),
        None,
    )
    .await;
    assert_eq!(
        f.complete(
            &proof,
            json!({"mfaType":"recovery","passcode":"private-recovery"})
        )
        .await
        .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    f.approve().await;
    assert_eq!(
        f.complete(
            &proof,
            json!({"mfaType":"recovery","passcode":"private-recovery"})
        )
        .await
        .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    let (state, browser) = f.begin().await;
    let response = f.callback(&state, &browser).await;
    let proof = cookie(&response, "casdog_oauth_completion=");
    let mut response = f
        .complete(
            &proof,
            json!({"mfaType":"recovery","passcode":"private-recovery"}),
        )
        .await;
    let status = response.status_code;
    let body: Value = response.take_json().await.unwrap();
    assert_eq!(status, Some(StatusCode::OK), "{body}");
    assert_eq!(body["user"]["id"], f.user);
    assert_eq!(body["user"]["email_verified"], false);
    assert!(!body["token"].as_str().unwrap().is_empty());
    f.cleanup().await;
}

#[path = "support/oauth_adapter.rs"]
mod oauth_adapter;
use oauth_adapter::user_info;
