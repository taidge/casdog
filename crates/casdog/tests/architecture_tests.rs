//! Run against an empty disposable database after all migrations.
use casdog::{
    config::AppConfig,
    models::UpdateUserRequest,
    services::{AuthService, InitService, UserService, auth_service::SignupRequest},
};
use salvo::{
    prelude::*,
    test::{ResponseExt, TestClient},
};
use serde_json::{Value, json};
use sqlx::PgPool;

async fn database() -> PgPool {
    assert_eq!(
        std::env::var("CASDOG_TEST_ISOLATED").as_deref(),
        Ok("1"),
        "requires a fresh disposable database"
    );
    AppConfig::load().unwrap();
    PgPool::connect(&std::env::var("CASDOG_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap()
}
async fn scalar(pool: &PgPool, q: &str) -> i64 {
    sqlx::query_scalar(q).fetch_one(pool).await.unwrap()
}
async fn exec(pool: &PgPool, q: &str) {
    sqlx::raw_sql(q).execute(pool).await.unwrap();
}
fn signup(name: &str, code: &str) -> SignupRequest {
    serde_json::from_value(json!({"owner":"inv-tests","name":name,"display_name":"Example","password":"StrongTest33!","invitation_code":code})).unwrap()
}

#[tokio::test]
#[ignore = "isolated database"]
async fn invitation_redemption_and_profile_patches() {
    let pool = database().await;
    exec(&pool,"INSERT INTO organizations(id,name,owner,display_name) VALUES ('inv-org','inv-tests','admin','Example');
 INSERT INTO invitations(id,owner,name,display_name,code,quota,state) VALUES
 ('i1','inv-tests','one','One','last',1,'Active'),('i2','other','one','One','last',1,'Active'),
 ('i3','inv-tests','many','Many','many',-1,'Active'),('i4','inv-tests','off','Disabled','off',1,'Disabled');
 INSERT INTO invitations(id,owner,name,display_name,code,application) VALUES ('i5','inv-tests','app','App','app','only-this-app');").await;
    let users = UserService::new(pool.clone());
    let auth = AuthService::new(users.clone());
    let (a, b) = tokio::join!(
        auth.signup(signup("alice", "last")),
        auth.signup(signup("bobby", "last"))
    );
    assert_ne!(a.is_ok(), b.is_ok(), "{a:?} {b:?}");
    let first = a.or(b).unwrap().user;
    assert_eq!(first.invitation.as_deref(), Some("i1"));
    assert_eq!(
        scalar(
            &pool,
            "SELECT sum(used_count) FROM invitations WHERE code='last'"
        )
        .await,
        1
    );
    for code in ["off", "app"] {
        assert!(auth.signup(signup("noaccess", code)).await.is_err());
    }
    exec(
        &pool,
        "ALTER TABLE users ADD CONSTRAINT reject_example CHECK(name<>'rejectexample')",
    )
    .await;
    assert!(auth.signup(signup("rejectexample", "many")).await.is_err());
    assert_eq!(
        scalar(
            &pool,
            "SELECT sum(used_count) FROM invitations WHERE id='i3'"
        )
        .await,
        0
    );
    for name in ["oneuser", "twouser"] {
        auth.signup(signup(name, "many")).await.unwrap();
    }
    assert_eq!(
        scalar(
            &pool,
            "SELECT sum(used_count) FROM invitations WHERE id='i3'"
        )
        .await,
        2
    );
    let patch = |v: Value| serde_json::from_value::<UpdateUserRequest>(v).unwrap();
    let before = users.get_by_id_internal(&first.id).await.unwrap();
    let (a, b) = tokio::join!(
        users.update(&first.id, patch(json!({"display_name":"Edited"}))),
        users.update(&first.id, patch(json!({"email":"fresh@example.com"})))
    );
    a.unwrap();
    b.unwrap();
    let after = users.get_by_id_internal(&first.id).await.unwrap();
    assert_eq!(after.display_name, "Edited");
    assert_eq!(after.email.as_deref(), Some("fresh@example.com"));
    assert_eq!(after.password_hash, before.password_hash);
    let v = after.profile_version;
    let (a, b) = tokio::join!(
        users.update(&first.id, patch(json!({"profile_version":v,"email":null}))),
        users.update(
            &first.id,
            patch(json!({"profile_version":v,"email":"second@example.com"}))
        )
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert!(
        users
            .update(&first.id, patch(json!({"email":null})))
            .await
            .unwrap()
            .email
            .is_none()
    );
}
#[tokio::test]
#[ignore = "isolated database"]
async fn seed_restart_and_transactional_impersonation() {
    let pool = database().await;
    exec(&pool,"INSERT INTO certificates(id,owner,name,created_at,display_name,scope,type,crypto_algorithm,bit_size,expire_in_years,certificate,private_key)
 VALUES('preconfigured','admin','cert-built-in',NOW(),'Test','JWT','x509','RS256',4096,20,'test-public','test-private');
 ALTER TABLE applications ADD CONSTRAINT fail_seed CHECK (false) NOT VALID").await;
    assert!(InitService::init_db(&pool).await.is_err());
    assert_eq!(scalar(&pool, "SELECT count(*) FROM seed_versions").await, 0);
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM applications WHERE name='app-built-in'"
        )
        .await,
        0
    );
    exec(&pool, "ALTER TABLE applications DROP CONSTRAINT fail_seed").await;
    let (a, b) = tokio::join!(InitService::init_db(&pool), InitService::init_db(&pool));
    a.unwrap();
    b.unwrap();
    exec(&pool,"UPDATE organizations SET init_score=0 WHERE name='built-in'; INSERT INTO users(id,owner,name,password_hash,display_name) VALUES('audit-subject','built-in','audit-subject','test','Subject')").await;
    InitService::init_db(&pool).await.unwrap();
    assert_eq!(
        scalar(
            &pool,
            "SELECT init_score::bigint FROM organizations WHERE name='built-in'"
        )
        .await,
        0
    );
    assert_eq!(scalar(&pool, "SELECT count(*) FROM seed_versions").await, 1);
    let users = UserService::new(pool.clone());
    let admin = users.get_by_name("built-in", "admin").await.unwrap();
    let jwt = AuthService::new(users)
        .generate_token(&admin.into())
        .unwrap();
    let app = Service::new(casdog::routes::create_router())
        .hoop(salvo::affix_state::AffixList::new().inject(pool.clone()));
    verify_resource_deletes(&app, &jwt).await;
    let post = |path: &str, token: &str| {
        TestClient::post(format!("http://localhost/api/{path}"))
            .add_header("Authorization", format!("Bearer {token}"), true)
            .json(&json!({"user_id":"audit-subject","reason":"test"}))
    };
    exec(
        &pool,
        "ALTER TABLE records ADD CONSTRAINT fail_event CHECK(action<>'impersonate-user') NOT VALID",
    )
    .await;
    let mut failed = post("impersonate-user", &jwt).send(&app).await;
    let body = failed.take_string().await;
    assert_eq!(
        failed.status_code,
        Some(StatusCode::INTERNAL_SERVER_ERROR),
        "{:?}",
        body
    );
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM sessions WHERE user_id='audit-subject'"
        )
        .await,
        0
    );
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM tokens WHERE user_id='audit-subject'"
        )
        .await,
        0
    );
    exec(&pool, "ALTER TABLE records DROP CONSTRAINT fail_event").await;
    let mut start = post("impersonate-user", &jwt).send(&app).await;
    let data: Value = start.take_json().await.unwrap();
    let token = data["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("{data}"));
    let mut end = post("exit-impersonate-user", token).send(&app).await;
    let body = end.take_string().await;
    assert_eq!(end.status_code, Some(StatusCode::OK), "{:?}", body);
    assert_eq!(scalar(&pool,"SELECT count(DISTINCT action) FROM records WHERE action IN ('impersonate-user','exit-impersonate-user') AND object::jsonb->>'subject'='audit-subject'").await,2);
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM sessions WHERE user_id='audit-subject'"
        )
        .await,
        0
    );
    exec(&pool,"INSERT INTO sessions(id,owner,name,application,user_id,session_id,expires_at) VALUES ('old','built-in','old','app-built-in','audit-subject','old',now()-interval '1 day')").await;
    let get = |path: &str| {
        TestClient::get(format!("http://localhost/api/{path}")).add_header(
            "Authorization",
            format!("Bearer {jwt}"),
            true,
        )
    };
    let stats: Value = get("get-dashboard")
        .send(&app)
        .await
        .take_json()
        .await
        .unwrap();
    let active = scalar(
        &pool,
        "SELECT count(*) FROM sessions WHERE expires_at IS NULL OR expires_at>now()",
    )
    .await;
    assert_eq!(stats["data"]["active_sessions"], active, "{stats}");
    assert!(
        get("metrics")
            .send(&app)
            .await
            .take_string()
            .await
            .unwrap()
            .contains(&format!("casdog_sessions_active {active}\n"))
    );
}

#[tokio::test]
#[ignore = "isolated database"]
async fn bulk_changes_wake_each_tenant_once() {
    let pool = database().await;
    exec(&pool,r#"INSERT INTO organizations(id,owner,name,display_name) VALUES ('wa','admin','wake-a','A'),('wb','admin','wake-b','B');
 INSERT INTO syncers(id,owner,name,organization,type,host,port,"user",password,is_enabled,is_read_only)
 SELECT id,'admin',id,name,'Database','localhost',5432,'reader','',true,false FROM organizations WHERE id IN ('wa','wb');
 INSERT INTO syncer_runtime_state(syncer_id) VALUES('wa'),('wb') ON CONFLICT DO NOTHING;
 INSERT INTO users(id,owner,name,password_hash,display_name) SELECT 'wake'||n,'wake-a','wake'||n,'','User' FROM generate_series(1,100) n;
 UPDATE users SET name=name WHERE owner='wake-a';"#).await;
    let generation = "SELECT change_generation FROM syncer_runtime_state WHERE syncer_id='wa'";
    assert_eq!(scalar(&pool, generation).await, 1);
    exec(
        &pool,
        "UPDATE users SET owner='wake-b' WHERE owner='wake-a'",
    )
    .await;
    assert_eq!(scalar(&pool, generation).await, 2);
    assert_eq!(
        scalar(
            &pool,
            "SELECT change_generation FROM syncer_runtime_state WHERE syncer_id='wb'"
        )
        .await,
        1
    );
}

#[tokio::test]
#[ignore = "isolated database"]
async fn transactional_webhook_outbox() {
    let pool = database().await;
    exec(&pool,"INSERT INTO webhooks(id,owner,name,organization,url) VALUES ('test-hook','outbox','example','outbox','https://example.invalid/');").await;
    exec(&pool,"BEGIN; INSERT INTO users(id,owner,name,password_hash,display_name) VALUES ('new-id','outbox','new','never-deliver','User'); ROLLBACK;").await;
    let count = "SELECT count(*) FROM webhook_events WHERE webhook_id='test-hook'";
    assert_eq!(scalar(&pool, count).await, 0);
    exec(&pool,"INSERT INTO users(id,owner,name,password_hash,display_name) VALUES ('new-id','outbox','new','never-deliver','User')").await;
    assert_eq!(scalar(&pool, count).await, 1);
    let payload:Value=sqlx::query_scalar("SELECT payload FROM webhook_events WHERE webhook_id='test-hook' AND event_key='user.created/new-id' AND next_attempt_at<=now()").fetch_one(&pool).await.unwrap();
    assert!(!payload.to_string().contains("never-deliver"));
    assert_eq!(payload["entity_id"], "new-id");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    sqlx::query("UPDATE webhooks SET url=$1,approved_private_url=$1 WHERE id='test-hook'")
        .bind(url)
        .execute(&pool)
        .await
        .unwrap();
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut ids = Vec::new();
        for status in ["503 Unavailable", "200 OK"] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            loop {
                let mut buf = [0; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0 && bytes.len() < 16384);
                bytes.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&bytes);
                if text.contains("new-id") {
                    ids.push(
                        text.lines()
                            .find_map(|line| {
                                line.split_once(':')
                                    .filter(|(key, _)| key.eq_ignore_ascii_case("x-webhook-id"))
                                    .map(|(_, value)| value.trim().to_string())
                            })
                            .unwrap(),
                    );
                    break;
                }
            }
            stream
                .write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
        }
        assert_eq!(ids[0], ids[1]);
    });
    pool.close().await;
    let pool = database().await;
    casdog::services::WebhookExecutor::run_once(&pool)
        .await
        .unwrap();
    assert_eq!(scalar(&pool,"SELECT count(*) FROM webhook_events WHERE webhook_id='test-hook' AND state='Failed' AND status_code=503 AND attempts=1").await,1);
    exec(
        &pool,
        "UPDATE webhook_events SET next_attempt_at=now() WHERE webhook_id='test-hook'",
    )
    .await;
    casdog::services::WebhookExecutor::run_once(&pool)
        .await
        .unwrap();
    assert_eq!(scalar(&pool,"SELECT count(*) FROM webhook_events WHERE webhook_id='test-hook' AND state='Success' AND attempts=2 AND next_attempt_at IS NULL").await,1);
    server.await.unwrap();
}

#[tokio::test]
#[ignore = "isolated database"]
async fn deleting_an_external_reference_never_queues_an_object() {
    let pool = database().await;
    let actor = casdog::hoops::authz::Principal {
        id: "object-owner".into(),
        owner: "object-tenant".into(),
        name: "alice".into(),
        admin: false,
        application_identity: false,
    };
    use casdog::services::{ResourceService, storage_service::*};
    let id = reserve_upload(&pool, &actor, &actor.owner, None, "unique-key")
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO resources(id,owner,name,user_id,file_name,file_type,file_size,url) VALUES($1,'object-tenant','unique-key','object-owner','x','text/plain',0,'local'),('link','object-tenant','external','object-owner','x','text/plain',0,'external')")
        .bind(&id).execute(&mut *tx).await.unwrap();
    publish_upload(&mut tx, &id).await.unwrap();
    tx.commit().await.unwrap();
    ResourceService::delete(&pool, "link", &actor)
        .await
        .unwrap();
    assert_eq!(
        scalar(
            &pool,
            "SELECT COUNT(*) FROM managed_objects WHERE state='deleting'"
        )
        .await,
        0
    );
    ResourceService::delete(&pool, &id, &actor).await.unwrap();
    assert_eq!(
        scalar(
            &pool,
            "SELECT COUNT(*) FROM managed_objects WHERE state='deleting'"
        )
        .await,
        1
    );
    cleanup(&pool).await.unwrap();
    assert_eq!(
        scalar(
            &pool,
            "SELECT COUNT(*) FROM managed_objects WHERE state='deleting'"
        )
        .await,
        0
    );
}

#[tokio::test]
#[ignore = "isolated database"]
async fn cursor_pages_include_the_last_record_and_search_all_rows() {
    use casdog::{models::PageQuery, services::SyncerService};
    let pool = database().await;
    exec(&pool,"INSERT INTO users (id,name,owner,display_name,password_hash) SELECT 'pg'||n,'entry'||n,'pages','Entry','' FROM generate_series(1,21) n;
    INSERT INTO syncers(id,name,owner,organization,type,host,port,\"user\",password) SELECT 'pg'||n,'entry'||n,'pages','pages','Database','localhost',5432,'reader',''  FROM generate_series(1,11) n;").await;
    let users = UserService::new(pool.clone());
    let query = |cursor, limit| PageQuery::new(None, cursor, Some(limit)).unwrap();
    let first = users
        .list(Some("pages"), None, query(None, 20))
        .await
        .unwrap();
    assert_eq!(first.items.len(), 20);
    let last = users
        .list(Some("pages"), None, query(first.next_cursor, 20))
        .await
        .unwrap();
    assert_eq!(last.items.len(), 1);
    assert!(last.next_cursor.is_none());
    assert!(!first.items.iter().any(|u| u.id == last.items[0].id));
    let search = |name: &str| PageQuery::new(Some(name.to_uppercase()), None, None).unwrap();
    assert!(
        users
            .list(Some("pages"), None, search(&last.items[0].name))
            .await
            .unwrap()
            .items
            .iter()
            .any(|u| u.id == last.items[0].id)
    );
    let first = SyncerService::list_scoped(&pool, Some("pages"), None, query(None, 10))
        .await
        .unwrap();
    assert_eq!(first.items.len(), 10);
    let last = SyncerService::list_scoped(&pool, Some("pages"), None, query(first.next_cursor, 10))
        .await
        .unwrap();
    assert_eq!(last.items.len(), 1);
    assert!(last.next_cursor.is_none());
    assert!(
        SyncerService::list_scoped(&pool, Some("pages"), None, search(&last.items[0].name))
            .await
            .unwrap()
            .items
            .iter()
            .any(|u| u.id == last.items[0].id)
    );
    assert!(PageQuery::new(None, Some("bad".into()), None).is_err());
}

async fn verify_resource_deletes(app: &Service, jwt: &str) {
    for kind in [
        "users",
        "applications",
        "permissions",
        "roles",
        "organizations",
    ] {
        let mut body = json!({"name":format!("delete-{kind}"),"owner":"built-in","display_name":"Delete fixture"});
        match kind {
            "applications" => body["organization"] = json!("built-in"),
            "permissions" => {
                body["resource_type"] = json!("API");
                body["resources"] = json!("/api/health");
                body["actions"] = json!("GET");
            }
            "organizations" => body["owner"] = json!("admin"),
            _ => {}
        }
        let url = format!("http://localhost/api/{kind}");
        let mut result = TestClient::post(&url)
            .bearer_auth(jwt)
            .json(&body)
            .send(app)
            .await;
        let status = result.status_code;
        let text = result.take_string().await.unwrap();
        assert_eq!(status, Some(StatusCode::OK), "{kind}: {text}");
        let saved: Value = serde_json::from_str(&text).unwrap();
        let id = saved["id"].as_str().unwrap();
        let item = format!("{url}/{id}");
        let mut deleted = TestClient::delete(&item).bearer_auth(jwt).send(app).await;
        assert_eq!(deleted.status_code, Some(StatusCode::NO_CONTENT), "{kind}");
        assert!(deleted.take_string().await.unwrap_or_default().is_empty());
        assert_eq!(
            TestClient::get(&item)
                .bearer_auth(jwt)
                .send(app)
                .await
                .status_code,
            Some(StatusCode::NOT_FOUND),
            "{kind}"
        );
        let mut list = TestClient::get(&url).bearer_auth(jwt).send(app).await;
        assert_eq!(list.status_code, Some(StatusCode::OK), "{kind}");
        assert!(!list.take_string().await.unwrap().contains(id));
    }
}
