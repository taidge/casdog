//! Real cloud-directory wire protocols and normal authorized Syncer APIs.
use casdog::{
    config::AppConfig,
    models::{User, UserResponse},
    services::{AuthService, UserService},
};
use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
};
use salvo::{
    prelude::*,
    test::{ResponseExt, TestClient},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Notify,
};

pub struct State {
    pub azure_pages: AtomicUsize,
    pub delay_ms: AtomicU64,
    pub block_page: AtomicUsize,
    pub nested_mode: AtomicU8,
    pub page_requests: Mutex<Vec<usize>>,
    pub mode: AtomicU8,
    pub generation: AtomicU8,
    pub hits: AtomicUsize,
    pub token_hits: AtomicUsize,
    pub assertions: Mutex<Vec<Value>>,
    pub public_key: String,
    pub entered: Notify,
    pub release: Notify,
}
pub struct Wire {
    pub origin: String,
    pub secret: String,
    pub state: Arc<State>,
    pub task: tokio::task::JoinHandle<()>,
}
impl Drop for Wire {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Wire {
    pub async fn new() -> Self {
        let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let secret=json!({"type":"service_account","client_email":"directory@fixture.test","private_key_id":"fixture-key","private_key":pem,"token_uri":format!("{origin}/google/token")}).to_string();
        let state = Arc::new(State {
            azure_pages: AtomicUsize::new(2),
            delay_ms: AtomicU64::new(0),
            block_page: AtomicUsize::new(usize::MAX),
            nested_mode: AtomicU8::new(0),
            page_requests: Mutex::new(Vec::new()),
            mode: AtomicU8::new(0),
            generation: AtomicU8::new(0),
            hits: AtomicUsize::new(0),
            token_hits: AtomicUsize::new(0),
            assertions: Mutex::new(vec![]),
            public_key: RsaPublicKey::from(&key)
                .to_public_key_pem(LineEnding::LF)
                .unwrap(),
            entered: Notify::new(),
            release: Notify::new(),
        });
        let shared = state.clone();
        let base = origin.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let s = shared.clone();
                let origin = base.clone();
                tokio::spawn(async move {
                    let mut raw = vec![];
                    let mut buf = [0; 4096];
                    let end = loop {
                        let n = stream.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(i) = raw.windows(4).position(|x| x == b"\r\n\r\n") {
                            break i + 4;
                        }
                        assert!(raw.len() < 131072);
                    };
                    let head = String::from_utf8(raw[..end].to_vec()).unwrap();
                    let length = head
                        .lines()
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .map(|(_, v)| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    while raw.len() < end + length {
                        let n = stream.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    let first = head.lines().next().unwrap();
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap();
                    let target = parts.next().unwrap();
                    let url = reqwest::Url::parse(&format!("{origin}{target}")).unwrap();
                    let query: std::collections::HashMap<String, String> =
                        url.query_pairs().into_owned().collect();
                    let path = url.path();
                    let page_index = query
                        .get("cursor")
                        .map(|v| v.parse::<usize>().unwrap_or(1))
                        .unwrap_or(0);
                    let second = query.contains_key("pageToken") || page_index > 0;
                    let mode = s.mode.load(Ordering::SeqCst);
                    let nested = s.nested_mode.load(Ordering::SeqCst);
                    let generation = s.generation.load(Ordering::SeqCst);
                    s.hits.fetch_add(1, Ordering::SeqCst);
                    let mut status = 200;
                    let body = if path.ends_with("/token") {
                        assert_eq!(method, "POST");
                        s.token_hits.fetch_add(1, Ordering::SeqCst);
                        let form: std::collections::HashMap<String, String> =
                            reqwest::Url::parse(&format!(
                                "http://fixture/?{}",
                                std::str::from_utf8(&raw[end..end + length]).unwrap()
                            ))
                            .unwrap()
                            .query_pairs()
                            .into_owned()
                            .collect();
                        if path == "/azure/token" {
                            assert_eq!(form["client_id"], "azure-client");
                            assert_eq!(form["client_secret"], "azure-fixture-secret");
                            assert_eq!(form["scope"], "https://graph.microsoft.com/.default");
                            assert_eq!(form["grant_type"], "client_credentials");
                        } else {
                            assert_eq!(
                                form["grant_type"],
                                "urn:ietf:params:oauth:grant-type:jwt-bearer"
                            );
                            let mut validation =
                                jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
                            validation.set_audience(&[format!("{origin}/google/token")]);
                            validation.set_issuer(&["directory@fixture.test"]);
                            let claims = jsonwebtoken::decode::<Value>(
                                &form["assertion"],
                                &jsonwebtoken::DecodingKey::from_rsa_pem(s.public_key.as_bytes())
                                    .unwrap(),
                                &validation,
                            )
                            .unwrap()
                            .claims;
                            assert_eq!(claims["sub"], "administrator@fixture.test");
                            assert_eq!(
                                claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
                                3600
                            );
                            assert_eq!(
                                claims["scope"],
                                "https://www.googleapis.com/auth/admin.directory.user.readonly https://www.googleapis.com/auth/admin.directory.group.readonly"
                            );
                            s.assertions.lock().unwrap().push(claims);
                        }
                        if mode == 5 {
                            status = 401;
                            json!({"error":"invalid_client"})
                        } else {
                            json!({"access_token":"fixture-access","token_type":"Bearer","expires_in":3600})
                        }
                    } else {
                        assert!(head.lines().any(|h| {
                            h.eq_ignore_ascii_case("authorization: Bearer fixture-access")
                        }));
                        if mode == 8 && !second && path.ends_with("/users") {
                            s.entered.notify_one();
                            s.release.notified().await;
                        }
                        if mode == 1 && second {
                            status = 503;
                            json!({"error":"page unavailable"})
                        } else if path == "/graph/v1.0/users" {
                            s.page_requests.lock().unwrap().push(page_index);
                            if s.block_page.load(Ordering::SeqCst) == page_index {
                                s.entered.notify_one();
                                s.release.notified().await;
                            }
                            tokio::time::sleep(Duration::from_millis(
                                s.delay_ms.load(Ordering::SeqCst),
                            ))
                            .await;
                            assert_eq!(
                                query.get("$top").map(String::as_str).unwrap_or("999"),
                                "999"
                            );
                            let id = if mode == 3 {
                                "u1".to_string()
                            } else {
                                format!("u{}", page_index + 1)
                            };
                            let name = if generation > 0 && id == "u1" {
                                "renamed@fixture.test"
                            } else if id == "u1" {
                                "alice@fixture.test"
                            } else {
                                "bob@fixture.test"
                            };
                            let name = if page_index > 1 {
                                format!("person{}@fixture.test", page_index + 1)
                            } else {
                                name.to_string()
                            };
                            let mut user = json!({"id":id,"userPrincipalName":name,"displayName":if generation>0{"Changed"}else{"Directory Alice"},"givenName":"Directory","surname":"Alice","mail":null,"mobilePhone":"123456","jobTitle":"Engineer","officeLocation":"Remote","preferredLanguage":"en","accountEnabled":generation==0});
                            if mode == 2 && second {
                                user.as_object_mut().unwrap().remove("accountEnabled");
                            }
                            if page_index + 1 >= s.azure_pages.load(Ordering::SeqCst) {
                                json!({"value":[user]})
                            } else {
                                json!({"value":[user],"@odata.nextLink":if mode==4 {"http://127.0.0.1:1/steal".to_string()}else{format!("{origin}/graph/v1.0/users?cursor={}",page_index+1)}})
                            }
                        } else if path.ends_with("/users") {
                            assert_eq!(query["maxResults"], "500");
                            assert_eq!(query["customer"], "my_customer");
                            let id = if second { "u2" } else { "u1" };
                            let name = if generation > 0 && !second {
                                "renamed@fixture.test"
                            } else if second {
                                "bob@fixture.test"
                            } else {
                                "alice@fixture.test"
                            };
                            let user = json!({"id":id,"primaryEmail":name,"name":{"fullName":if generation>0{"Changed"}else{"Directory Alice"},"givenName":"Directory","familyName":"Alice"},"suspended":generation>0,"isAdmin":true,"creationTime":"2021-01-02T03:04:05Z","thumbnailPhotoUrl":"https://images.example.test/avatar"});
                            if second {
                                json!({"kind":"admin#directory#users","users":[user]})
                            } else {
                                json!({"kind":"admin#directory#users","users":[user],"nextPageToken":"users-two"})
                            }
                        } else if nested > 0 && path.ends_with("/groups") {
                            if second {
                                json!({"kind":"admin#directory#groups","groups":[{"id":"g2","email":"second@fixture.test","name":"Second"},{"id":"g3","email":"third@fixture.test","name":"Third"}]})
                            } else {
                                json!({"kind":"admin#directory#groups","groups":[{"id":"g1","email":"team@fixture.test","name":"Team"}],"nextPageToken":"groups-two"})
                            }
                        } else if nested > 0 && path.ends_with("/members") {
                            let members = if path.contains("/g1/") {
                                if second {
                                    json!([{ "id":if nested==2 {"missing"}else{"g2"},"type":"GROUP"},{"id":"outside","type":"USER"}])
                                } else {
                                    json!([{ "id":"u1","type":"USER"}])
                                }
                            } else if path.contains("/g2/") {
                                json!([{ "id":"g3","type":"GROUP"}])
                            } else if nested == 3 {
                                json!([{ "id":"g1","type":"GROUP"}])
                            } else {
                                json!([{ "id":"u2","type":"USER"},{"id":"g1","type":"GROUP"}])
                            };
                            json!({"kind":"admin#directory#members","members":members,"nextPageToken":if path.contains("/g1/")&&!second {"members-two"}else{""}})
                        } else if path.ends_with("/groups") {
                            assert_eq!(query["maxResults"], "200");
                            if second {
                                json!({"kind":"admin#directory#groups","groups":[{"id":"g2","email":"other@fixture.test","name":"Other"}]})
                            } else {
                                json!({"kind":"admin#directory#groups","groups":[{"id":"g1","email":if generation>0{"renamed-group@fixture.test"}else{"team@fixture.test"},"name":if generation>0{"Renamed Team"}else{"Team"}}],"nextPageToken":"groups-two"})
                            }
                        } else if path.ends_with("/members") {
                            assert_eq!(query["maxResults"], "200");
                            if mode == 6 {
                                status = 503;
                                json!({"error":"members unavailable"})
                            } else if path.contains("/g2/") || generation == 2 {
                                json!({"kind":"admin#directory#members","members":[]})
                            } else if second {
                                json!({"kind":"admin#directory#members","members":[{"id":"u2","type":"USER"},{"id":"g2","type":"GROUP"},{"id":"outside","type":"USER"}]})
                            } else {
                                json!({"kind":"admin#directory#members","members":[{"id":"u1","type":"USER"}],"nextPageToken":"members-two"})
                            }
                        } else {
                            status = 404;
                            json!({"error":"unknown route"})
                        }
                    };
                    let data = body.to_string();
                    let response = format!(
                        "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
                        data.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        Self {
            origin,
            secret,
            state,
            task,
        }
    }
}

pub struct Fixture {
    pub pool: PgPool,
    pub service: Service,
    pub owner: String,
    pub foreign: String,
    pub auth: String,
    pub global: String,
    pub admin_id: String,
    pub global_id: String,
}
impl Fixture {
    pub async fn new() -> Self {
        AppConfig::load().unwrap();
        let url = std::env::var("CASDOG_TEST_DATABASE_URL").unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .unwrap();
        let owner = format!("cloud-{}", uuid::Uuid::new_v4().simple());
        let foreign = format!("other-{}", uuid::Uuid::new_v4().simple());
        for org in [&owner, &foreign] {
            sqlx::query(
                "INSERT INTO organizations(id,owner,name,display_name) VALUES($1,'admin',$2,$2)",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(org)
            .execute(&pool)
            .await
            .unwrap();
        }
        let admin_id = uuid::Uuid::new_v4().to_string();
        let global_id = uuid::Uuid::new_v4().to_string();
        let mut tokens = vec![];
        for (id, org) in [(&admin_id, owner.as_str()), (&global_id, "built-in")] {
            sqlx::query("INSERT INTO users(id,owner,name,display_name,password_hash,is_admin) VALUES($1,$2,$3,'Cloud test administrator','fixture',true)").bind(id).bind(org).bind(format!("cloud-admin-{}",uuid::Uuid::new_v4().simple())).execute(&pool).await.unwrap();
            let user: User = sqlx::query_as("SELECT * FROM users WHERE id=$1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
            tokens.push(format!(
                "Bearer {}",
                AuthService::new(UserService::new(pool.clone()))
                    .generate_token(&UserResponse::from(user))
                    .unwrap()
            ));
        }
        let service = Service::new(casdog::routes::create_router())
            .hoop(salvo::affix_state::AffixList::new().inject(pool.clone()));
        Self {
            pool,
            service,
            owner,
            foreign,
            auth: tokens.remove(0),
            global: tokens.remove(0),
            admin_id,
            global_id,
        }
    }
    pub async fn request(
        &self,
        global: bool,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Response {
        let url = format!("http://localhost{path}");
        let request = match method {
            "GET" => TestClient::get(url),
            "POST" => TestClient::post(url),
            "PUT" => TestClient::put(url),
            "DELETE" => TestClient::delete(url),
            _ => unreachable!(),
        }
        .add_header(
            "Authorization",
            if global { &self.global } else { &self.auth },
            true,
        );
        if let Some(body) = body {
            request.json(&body).send(&self.service).await
        } else {
            request.send(&self.service).await
        }
    }
    pub async fn json(&self, global: bool, method: &str, path: &str, body: Option<Value>) -> Value {
        let mut res = self.request(global, method, path, body).await;
        let code = res.status_code;
        let body = res.take_string().await.unwrap();
        assert_eq!(code, Some(StatusCode::OK), "{body}");
        serde_json::from_str(&body).unwrap()
    }
    pub fn body(&self, wire: &Wire, kind: &str, name: &str) -> Value {
        let google = kind == "Google Workspace";
        json!({"owner":self.owner,"name":name,"organization":self.owner,"type":kind,"port":443,"host":if google{"administrator@fixture.test"}else{"fixture-tenant"},"user":if google{"directory@fixture.test"}else{"azure-client"},"password":if google{wire.secret.clone()}else{"azure-fixture-secret".into()},"database":if google{json!({"api_base":format!("{}/admin/directory/v1",wire.origin)}).to_string()}else{json!({"token_endpoint":format!("{}/azure/token",wire.origin),"api_base":format!("{}/graph/v1.0",wire.origin)}).to_string()},"isReadOnly":true,"isEnabled":true,"syncInterval":60})
    }
    pub async fn create(&self, wire: &Wire, kind: &str, name: &str) -> String {
        self.json(
            false,
            "POST",
            "/api/syncers",
            Some(self.body(wire, kind, name)),
        )
        .await["id"]
            .as_str()
            .unwrap()
            .into()
    }
    pub async fn approve(&self, id: &str) {
        assert_eq!(
            self.json(
                true,
                "POST",
                &format!("/api/syncers/{id}/network-approval"),
                Some(json!({"allow_private":true}))
            )
            .await["allow_private"],
            true
        );
    }
    pub async fn run(&self, id: &str) -> Value {
        self.json(false, "POST", &format!("/api/syncers/{id}/run"), None)
            .await
    }
    pub async fn user(&self, id: &str) -> User {
        sqlx::query_as("SELECT * FROM users WHERE owner=$1 AND external_id=$2")
            .bind(&self.owner)
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
    pub async fn cleanup(self) {
        sqlx::query("DELETE FROM syncers WHERE owner=$1")
            .bind(&self.owner)
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM groups WHERE owner=$1")
            .bind(&self.owner)
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE owner=$1 OR owner=$2 OR id=$3 OR id=$4")
            .bind(&self.owner)
            .bind(&self.foreign)
            .bind(&self.admin_id)
            .bind(&self.global_id)
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE name=$1 OR name=$2")
            .bind(&self.owner)
            .bind(&self.foreign)
            .execute(&self.pool)
            .await
            .unwrap();
        self.pool.close().await;
    }
}
