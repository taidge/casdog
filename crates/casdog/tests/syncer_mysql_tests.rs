//! Real MariaDB/MySQL plus PostgreSQL: no fake MySQL protocol transport.
use casdog::{
    config::AppConfig,
    models::User,
    services::{PasswordService, SyncerService},
};
use mysql_async::{Conn, Opts, OptsBuilder, prelude::Queryable};
use salvo::{
    prelude::*,
    test::{ResponseExt, TestClient},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::time::Duration;

fn mappings(credentials: bool) -> Value {
    let mut columns = json!([{"name":"source_id","type":"String","casdoorName":"Id","isKey":true},{"name":"login","type":"String","casdoorName":"Name"},{"name":"fullname","type":"String","casdoorName":"DisplayName"},{"name":"mail","type":"String","casdoorName":"Email"},{"name":"banned","type":"Boolean","casdoorName":"IsForbidden"},{"name":"department","type":"Number","casdoorName":"Score"}]);
    if credentials {
        columns.as_array_mut().unwrap().extend([
            json!({"name":"secret","type":"String","casdoorName":"Password","isHashed":true}),
            json!({"name":"kind","type":"String","casdoorName":"PasswordType"}),
            json!({"name":"salt","type":"String","casdoorName":"PasswordSalt"}),
        ]);
    }
    columns
}
fn jwt(id: &str, owner: &str, name: &str, admin: bool) -> String {
    let c = AppConfig::get();
    let now = chrono::Utc::now();
    jsonwebtoken::encode(&jsonwebtoken::Header::default(),&json!({"sub":id,"owner":owner,"name":name,"is_admin":admin,"iat":now.timestamp(),"issued_at_ms":now.timestamp_millis(),"exp":now.timestamp()+3600,"iss":c.jwt.issuer}),&jsonwebtoken::EncodingKey::from_secret(c.jwt.secret.as_bytes())).unwrap()
}
struct Fixture {
    pool: PgPool,
    peer: PgPool,
    service: Service,
    source: Conn,
    source_options: Opts,
    database: String,
    owner: String,
    admin: String,
    reviewer: String,
    token: String,
    global: String,
    source_hash: String,
}
impl Fixture {
    async fn new(legacy: bool) -> Self {
        AppConfig::load().unwrap();
        let dburl = std::env::var("CASDOG_TEST_DATABASE_URL").unwrap();
        let mysql = std::env::var("CASDOG_TEST_MYSQL_URL")
            .expect("CASDOG_TEST_MYSQL_URL must identify a real disposable MySQL/MariaDB server");
        let root = Opts::from_url(&mysql).unwrap();
        let mut bootstrap = Conn::new(root.clone()).await.unwrap();
        let database = format!("casdog_sync17_{}", uuid::Uuid::new_v4().simple());
        bootstrap
            .query_drop(format!(
                "CREATE DATABASE `{database}` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
            ))
            .await
            .unwrap();
        bootstrap.disconnect().await.unwrap();
        let source_options: Opts = OptsBuilder::from_opts(root)
            .db_name(Some(database.clone()))
            .prefer_socket(false)
            .into();
        let mut source = Conn::new(source_options.clone()).await.unwrap();
        source.query_drop("CREATE TABLE departments(id INT PRIMARY KEY,name VARCHAR(255) NOT NULL) ENGINE=InnoDB").await.unwrap();
        source
            .query_drop("INSERT INTO departments VALUES(1,'Engineering')")
            .await
            .unwrap();
        source.query_drop("CREATE TABLE people(source_id VARCHAR(64) NOT NULL PRIMARY KEY,login VARCHAR(100) NOT NULL UNIQUE,fullname VARCHAR(1000) NOT NULL,mail VARCHAR(255),banned TINYINT NOT NULL DEFAULT 0,department INT NOT NULL DEFAULT 1,secret TEXT,kind VARCHAR(64),salt VARCHAR(100)) ENGINE=InnoDB").await.unwrap();
        let (kind, salt) = if legacy {
            ("salt", Some("fixture-salt"))
        } else {
            ("argon2", None)
        };
        let hash = PasswordService::hash_password("SourcePassword42!", kind, salt).unwrap();
        for (id, name, display) in [("s1", "alice", "Alice 数据库"), ("s2", "bob", "Bob")] {
            source.exec_drop("INSERT INTO people(source_id,login,fullname,mail,secret,kind,salt) VALUES(?,?,?,?,?,?,?)",(id,name,display,format!("{name}@example.test"),hash.as_str(),kind,salt)).await.unwrap();
        }
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&dburl)
            .await
            .unwrap();
        let peer = sqlx::postgres::PgPoolOptions::new()
            .max_connections(3)
            .connect(&dburl)
            .await
            .unwrap();
        let service = Service::new(casdog::routes::create_router())
            .hoop(salvo::affix_state::AffixList::new().inject(pool.clone()));
        let owner = format!("mysql-{}", uuid::Uuid::new_v4().simple());
        let admin = uuid::Uuid::new_v4().to_string();
        let reviewer = uuid::Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO organizations(id,owner,name,display_name) VALUES($1,'admin',$2,'MySQL tenant')").bind(uuid::Uuid::new_v4().to_string()).bind(&owner).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO organizations(id,owner,name,display_name) VALUES($1,'admin','built-in','Built in') ON CONFLICT(name) DO NOTHING").bind(uuid::Uuid::new_v4().to_string()).execute(&pool).await.unwrap();
        for (id, org, name) in [
            (&admin, owner.as_str(), "admin"),
            (&reviewer, "built-in", owner.as_str()),
        ] {
            sqlx::query("INSERT INTO users(id,owner,name,display_name,password_hash,is_admin) VALUES($1,$2,$3,'MySQL fixture admin','unused',true)").bind(id).bind(org).bind(name).execute(&pool).await.unwrap();
        }
        let token = jwt(&admin, &owner, "admin", true);
        let global = jwt(&reviewer, "built-in", &owner, true);
        Self {
            pool,
            peer,
            service,
            source,
            source_options,
            database,
            owner,
            admin,
            reviewer,
            token,
            global,
            source_hash: hash,
        }
    }
    fn body(&self, name: &str, writable: bool) -> Value {
        json!({"owner":self.owner,"name":name,"organization":self.owner,"type":"Database","database_type":"mysql","ssl_mode":"disable","host":self.source_options.ip_or_hostname(),"port":self.source_options.tcp_port(),"user":self.source_options.user().unwrap_or_default(),"password":self.source_options.pass().unwrap_or_default(),"database":self.database,"table":"people","table_columns":mappings(true),"affiliation_table":"departments","is_read_only":!writable,"is_enabled":true,"sync_interval":60})
    }
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        global: bool,
    ) -> Response {
        let request = match method {
            "GET" => TestClient::get(format!("http://localhost{path}")),
            "PUT" => TestClient::put(format!("http://localhost{path}")),
            "DELETE" => TestClient::delete(format!("http://localhost{path}")),
            _ => TestClient::post(format!("http://localhost{path}")),
        }
        .bearer_auth(if global { &self.global } else { &self.token });
        if let Some(body) = body {
            request.json(&body).send(&self.service).await
        } else {
            request.send(&self.service).await
        }
    }
    async fn ok(&self, method: &str, path: &str, body: Option<Value>, global: bool) -> Value {
        let mut response = self.request(method, path, body, global).await;
        let status = response.status_code;
        let text = response.take_string().await.unwrap();
        assert_eq!(status, Some(StatusCode::OK), "{text}");
        serde_json::from_str(&text).unwrap()
    }
    async fn create(&self, name: &str, writable: bool) -> String {
        let value = self
            .ok(
                "POST",
                "/api/syncers",
                Some(self.body(name, writable)),
                false,
            )
            .await;
        assert_eq!(value["password"], "***");
        value["id"].as_str().unwrap().into()
    }
    async fn approve(&self, id: &str) {
        let response = self
            .ok(
                "POST",
                &format!("/api/syncers/{id}/network-approval"),
                Some(json!({"allow_private":true})),
                true,
            )
            .await;
        assert_eq!(response["allow_private"], true);
        assert!(
            response["target_origins"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str().unwrap().starts_with("mysql://"))
        );
    }
    async fn run(&self, id: &str) -> Value {
        self.ok("POST", &format!("/api/syncers/{id}/run"), None, false)
            .await
    }
    async fn user(&self, name: &str) -> User {
        sqlx::query_as("SELECT * FROM users WHERE owner=$1 AND name=$2")
            .bind(&self.owner)
            .bind(name)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
    async fn edit(&self, id: &str, body: Value) {
        self.ok("PUT", &format!("/api/users/{id}"), Some(body), false)
            .await;
    }
    async fn cleanup(mut self) {
        sqlx::query("DELETE FROM syncers WHERE organization=$1")
            .bind(&self.owner)
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE owner=$1 OR id=$2")
            .bind(&self.owner)
            .bind(&self.reviewer)
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE name=$1")
            .bind(&self.owner)
            .execute(&self.pool)
            .await
            .unwrap();
        self.source
            .query_drop(format!("DROP DATABASE `{}`", self.database))
            .await
            .unwrap();
        self.source.disconnect().await.unwrap();
        self.pool.close().await;
        self.peer.close().await;
    }
}

#[tokio::test]
#[ignore = "requires real CASDOG_TEST_MYSQL_URL and migrated CASDOG_TEST_DATABASE_URL"]
async fn native_mysql_import_requires_approval_preserves_identity_affiliation_and_password_upgrade()
{
    let mut f = Fixture::new(true).await;
    let id = f.create("read", false).await;
    let mut refused = f
        .request("POST", &format!("/api/syncers/{id}/run"), None, false)
        .await;
    assert_eq!(refused.status_code, Some(StatusCode::INTERNAL_SERVER_ERROR));
    let text = refused.take_string().await.unwrap();
    assert!(!text.contains(f.source_options.pass().unwrap_or("not-present")));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM syncer_user_links WHERE syncer_id=$1")
            .bind(&id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    assert_eq!(
        f.request(
            "POST",
            &format!("/api/syncers/{id}/network-approval"),
            Some(json!({"allow_private":true})),
            false
        )
        .await
        .status_code,
        Some(StatusCode::FORBIDDEN)
    );
    f.approve(&id).await;
    assert_eq!(f.run(&id).await["recordsSynced"], 2);
    let alice = f.user("alice").await;
    assert_eq!(alice.display_name, "Alice 数据库");
    assert_eq!(alice.affiliation.as_deref(), Some("Engineering"));
    assert_eq!(alice.external_id.as_deref(), Some("s1"));
    assert_ne!(alice.id, f.admin);
    assert_eq!(alice.password_type.as_deref(), Some("salt"));
    let login = f
        .ok(
            "POST",
            "/api/login",
            Some(json!({"owner":f.owner,"name":"alice","password":"SourcePassword42!"})),
            false,
        )
        .await;
    assert!(!login["token"].as_str().unwrap().is_empty());
    let upgraded = f.user("alice").await;
    assert_eq!(upgraded.password_type.as_deref(), Some("argon2"));
    let hash = upgraded.password_hash.clone();
    f.run(&id).await;
    assert_eq!(f.user("alice").await.password_hash, hash);
    f.source.exec_drop("INSERT INTO people(source_id,login,fullname,secret,kind,salt) VALUES(?,'foreign-id','Foreign UUID is only an external key',?,'salt','fixture-salt')",(&f.reviewer,&f.source_hash)).await.unwrap();
    assert_eq!(f.run(&id).await["status"], "ok");
    let isolated = f.user("foreign-id").await;
    assert_ne!(isolated.id, f.reviewer);
    assert_eq!(isolated.external_id.as_deref(), Some(f.reviewer.as_str()));
    let actual_owner: String = sqlx::query_scalar("SELECT owner FROM users WHERE id=$1")
        .bind(&f.reviewer)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert_eq!(actual_owner, "built-in");
    assert_eq!(
        f.source
            .exec_first::<String, _, _>("SELECT secret FROM people WHERE source_id='s1'", ())
            .await
            .unwrap()
            .unwrap(),
        f.source_hash
    );
    f.source.query_drop("UPDATE people SET login='alice-renamed',fullname='Renamed source' WHERE source_id='s1'").await.unwrap();
    f.run(&id).await;
    assert_eq!(f.user("alice-renamed").await.id, alice.id);
    f.source
        .query_drop("DELETE FROM people WHERE source_id='s2'")
        .await
        .unwrap();
    assert_eq!(f.run(&id).await["recordsForbidden"], 1);
    assert!(f.user("bob").await.is_forbidden);
    assert!(!f.user("admin").await.is_forbidden);
    f.source.query_drop("INSERT INTO people(source_id,login,fullname) VALUES('admin-shadow','admin','Untrusted source administrator')").await.unwrap();
    assert_eq!(
        f.request("POST", &format!("/api/syncers/{id}/run"), None, false)
            .await
            .status_code,
        Some(StatusCode::INTERNAL_SERVER_ERROR)
    );
    assert!(f.user("admin").await.is_admin);
    assert_eq!(f.user("admin").await.id, f.admin);
    f.source
        .query_drop("DELETE FROM people WHERE source_id='admin-shadow'")
        .await
        .unwrap();
    f.ok(
        "PUT",
        &format!("/api/syncers/{id}"),
        Some(json!({"password":"***","database_type":"mariadb"})),
        false,
    )
    .await;
    let record = SyncerService::get_by_id_internal(&f.pool, &id)
        .await
        .unwrap();
    assert_eq!(record.password, f.source_options.pass().unwrap_or_default());
    let stale = f
        .ok(
            "GET",
            &format!("/api/syncers/{id}/network-approval"),
            None,
            true,
        )
        .await;
    assert_eq!(stale["stale"], true);
    f.approve(&id).await;
    assert_eq!(f.run(&id).await["status"], "ok");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires real CASDOG_TEST_MYSQL_URL and migrated CASDOG_TEST_DATABASE_URL"]
async fn writable_mysql_merges_profile_edits_reports_two_sided_conflicts_and_exports_new_accounts_once()
 {
    let mut f = Fixture::new(false).await;
    let id = f.create("write", true).await;
    f.approve(&id).await;
    assert_eq!(f.run(&id).await["status"], "ok");
    let alice = f.user("alice").await;
    f.edit(&alice.id, json!({"display_name":"Local Alice"}))
        .await;
    f.source
        .query_drop("UPDATE people SET fullname='Remote Bob' WHERE source_id='s2'")
        .await
        .unwrap();
    let result = f.run(&id).await;
    assert_eq!(result["recordsExported"], 1);
    assert_eq!(f.user("bob").await.display_name, "Remote Bob");
    assert_eq!(
        f.source
            .exec_first::<String, _, _>("SELECT fullname FROM people WHERE source_id='s1'", ())
            .await
            .unwrap()
            .unwrap(),
        "Local Alice"
    );
    f.edit(&alice.id, json!({"display_name":"Conflicting local"}))
        .await;
    f.source
        .query_drop("UPDATE people SET fullname='Conflicting remote' WHERE source_id='s1'")
        .await
        .unwrap();
    let conflict = f.run(&id).await;
    assert_eq!(conflict["conflicts"], 1);
    assert_eq!(f.user("alice").await.display_name, "Conflicting local");
    f.edit(&alice.id, json!({"display_name":"Conflicting remote"}))
        .await;
    assert_eq!(f.run(&id).await["conflicts"], 0);
    f.edit(&alice.id, json!({"password":"ChangedArgonPassword42!"}))
        .await;
    assert_eq!(f.run(&id).await["recordsExported"], 1);
    let (hash, kind): (String, String) = f
        .source
        .exec_first("SELECT secret,kind FROM people WHERE source_id='s1'", ())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kind, "argon2");
    assert!(
        PasswordService::verify_password("ChangedArgonPassword42!", &hash, "argon2", None).unwrap()
    );
    let bcrypt = PasswordService::hash_password("SourceBcrypt42!", "bcrypt", None).unwrap();
    f.source
        .exec_drop(
            "UPDATE people SET secret=?,kind='bcrypt',salt=NULL WHERE source_id='s2'",
            (&bcrypt,),
        )
        .await
        .unwrap();
    assert_eq!(f.run(&id).await["status"], "ok");
    let bob = f.user("bob").await;
    f.edit(
        &bob.id,
        json!({"password":"CannotSilentlyChangeSourceAlgorithm42!"}),
    )
    .await;
    assert_eq!(f.run(&id).await["conflicts"], 1);
    assert_eq!(
        f.source
            .exec_first::<String, _, _>("SELECT secret FROM people WHERE source_id='s2'", ())
            .await
            .unwrap()
            .unwrap(),
        bcrypt
    );
    f.source.query_drop("CREATE TABLE outbound(login VARCHAR(100) NOT NULL PRIMARY KEY,fullname VARCHAR(255),mail VARCHAR(255),secret TEXT,kind VARCHAR(64)) ENGINE=InnoDB").await.unwrap();
    let local=f.ok("POST","/api/users",Some(json!({"owner":f.owner,"name":"charlie","display_name":"Local new account","email":"charlie@example.test","password":"LocalCharlie42!"})),false).await;
    let mut body = f.body("outbound", true);
    body["table"] = json!("outbound");
    body["affiliation_table"] = Value::Null;
    body["table_columns"] = json!([{"name":"login","type":"String","casdoorName":"Name","isKey":true},{"name":"fullname","type":"String","casdoorName":"DisplayName"},{"name":"mail","type":"String","casdoorName":"Email"},{"name":"secret","type":"String","casdoorName":"Password","isHashed":true},{"name":"kind","type":"String","casdoorName":"PasswordType"}]);
    let out = f.ok("POST", "/api/syncers", Some(body), false).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    f.approve(&out).await;
    assert_eq!(f.run(&out).await["recordsExported"], 1);
    assert_eq!(f.run(&out).await["recordsExported"], 0);
    let row: (String, String, String) = f
        .source
        .exec_first(
            "SELECT fullname,secret,kind FROM outbound WHERE login='charlie'",
            (),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.0, "Local new account");
    assert!(PasswordService::verify_password("LocalCharlie42!", &row.1, &row.2, None).unwrap());
    let linked: String = sqlx::query_scalar(
        "SELECT user_id FROM syncer_user_links WHERE syncer_id=$1 AND source_key='charlie'",
    )
    .bind(&out)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(linked, local["id"].as_str().unwrap());
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires real CASDOG_TEST_MYSQL_URL and migrated CASDOG_TEST_DATABASE_URL"]
async fn mysql_durable_cas_rejects_source_race_and_recovers_unknown_commit_without_duplicate_trigger()
 {
    let mut f = Fixture::new(false).await;
    let id = f.create("cas", true).await;
    f.approve(&id).await;
    f.run(&id).await;
    let alice = f.user("alice").await;
    f.edit(&alice.id, json!({"display_name":"Queued local"}))
        .await;
    let mut blocker = Conn::new(f.source_options.clone()).await.unwrap();
    let mut held = blocker
        .start_transaction(mysql_async::TxOpts::default())
        .await
        .unwrap();
    let _: Option<String> = held
        .exec_first(
            "SELECT source_id FROM people WHERE source_id='s1' FOR UPDATE",
            (),
        )
        .await
        .unwrap();
    let pool = f.peer.clone();
    let key = id.clone();
    let running = tokio::spawn(async move { SyncerService::run_sync(&pool, &key).await });
    tokio::time::timeout(Duration::from_secs(3),async{loop{let queued:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM syncer_operations WHERE syncer_id=$1 AND status='pending')").bind(&id).fetch_one(&f.pool).await.unwrap();if queued{break;}tokio::time::sleep(Duration::from_millis(10)).await;}}).await.expect("durable export intent must commit before waiting for source lock");
    held.query_drop(
        "UPDATE people SET fullname='Source changed after planning' WHERE source_id='s1'",
    )
    .await
    .unwrap();
    held.commit().await.unwrap();
    blocker.disconnect().await.unwrap();
    let raced = running.await.unwrap().unwrap();
    assert_eq!(raced.conflicts, 1);
    assert_eq!(
        f.source
            .exec_first::<String, _, _>("SELECT fullname FROM people WHERE source_id='s1'", ())
            .await
            .unwrap()
            .unwrap(),
        "Source changed after planning"
    );
    f.edit(
        &alice.id,
        json!({"display_name":"Source changed after planning"}),
    )
    .await;
    assert_eq!(f.run(&id).await["status"], "ok");
    f.source
        .query_drop("CREATE TABLE writes(n INT NOT NULL) ENGINE=InnoDB")
        .await
        .unwrap();
    f.source
        .query_drop("INSERT INTO writes VALUES(0)")
        .await
        .unwrap();
    f.source.query_drop("CREATE TRIGGER count_writes AFTER UPDATE ON people FOR EACH ROW UPDATE writes SET n=n+1").await.unwrap();
    let trap = format!("mysql_ack_{}", uuid::Uuid::new_v4().simple());
    sqlx::raw_sql(&format!("CREATE FUNCTION {trap}() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.syncer_id='{id}' AND NEW.status='applied' THEN RAISE EXCEPTION 'fixture ack failure'; END IF; RETURN NEW; END$$; CREATE TRIGGER {trap} BEFORE UPDATE ON syncer_operations FOR EACH ROW EXECUTE FUNCTION {trap}()" )).execute(&f.pool).await.unwrap();
    f.edit(
        &alice.id,
        json!({"display_name":"Committed remote before local ack"}),
    )
    .await;
    assert_eq!(
        f.request("POST", &format!("/api/syncers/{id}/run"), None, false)
            .await
            .status_code,
        Some(StatusCode::INTERNAL_SERVER_ERROR)
    );
    let writes: u64 = f
        .source
        .exec_first("SELECT n FROM writes", ())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(writes, 1);
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM syncer_operations WHERE syncer_id=$1 AND status='pending'",
    )
    .bind(&id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(pending, 1);
    sqlx::raw_sql(&format!(
        "DROP TRIGGER {trap} ON syncer_operations; DROP FUNCTION {trap}()"
    ))
    .execute(&f.pool)
    .await
    .unwrap();
    let recovered = SyncerService::run_sync(&f.peer, &id).await.unwrap();
    assert!(recovered.success);
    assert_eq!(recovered.operations_pending, 0);
    assert_eq!(
        f.source
            .exec_first::<u64, _, _>("SELECT n FROM writes", ())
            .await
            .unwrap()
            .unwrap(),
        1
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires real CASDOG_TEST_MYSQL_URL and migrated CASDOG_TEST_DATABASE_URL"]
async fn mysql_snapshot_uses_one_source_transaction_and_failed_batch_does_not_partially_import_or_forbid()
 {
    let mut f = Fixture::new(false).await;
    let id = f.create("snapshot", false).await;
    f.approve(&id).await;
    f.run(&id).await;
    f.source
        .query_drop("UPDATE people SET fullname='0-user'")
        .await
        .unwrap();
    f.source
        .query_drop("UPDATE departments SET name='0-dept'")
        .await
        .unwrap();
    let options = f.source_options.clone();
    let writer = tokio::spawn(async move {
        let mut c = Conn::new(options).await.unwrap();
        for revision in 1..=150 {
            let mut tx = c
                .start_transaction(mysql_async::TxOpts::default())
                .await
                .unwrap();
            tx.exec_drop(
                "UPDATE people SET fullname=?",
                (format!("{revision}-user"),),
            )
            .await
            .unwrap();
            tx.exec_drop(
                "UPDATE departments SET name=?",
                (format!("{revision}-dept"),),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        c.disconnect().await.unwrap();
    });
    for _ in 0..3 {
        assert!(SyncerService::run_sync(&f.peer, &id).await.unwrap().success);
        let alice = f.user("alice").await;
        assert_eq!(
            alice.display_name.split('-').next(),
            alice.affiliation.as_deref().unwrap().split('-').next()
        );
        let bob = f.user("bob").await;
        assert_eq!(alice.display_name, bob.display_name);
    }
    writer.await.unwrap();
    let before = f.user("alice").await;
    f.source.query_drop("UPDATE people SET fullname=CASE WHEN source_id='s1' THEN 'Must roll back' ELSE REPEAT('X',600) END").await.unwrap();
    assert_eq!(
        f.request("POST", &format!("/api/syncers/{id}/run"), None, false)
            .await
            .status_code,
        Some(StatusCode::INTERNAL_SERVER_ERROR)
    );
    let after = f.user("alice").await;
    assert_eq!(after.display_name, before.display_name);
    assert_eq!(after.affiliation, before.affiliation);
    assert!(!f.user("bob").await.is_forbidden);
    f.source
        .query_drop("ALTER TABLE people ENGINE=MyISAM")
        .await
        .unwrap();
    assert_eq!(
        f.request("POST", &format!("/api/syncers/{id}/run"), None, false)
            .await
            .status_code,
        Some(StatusCode::INTERNAL_SERVER_ERROR)
    );
    assert_eq!(f.user("alice").await.display_name, before.display_name);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires real CASDOG_TEST_MYSQL_URL and migrated CASDOG_TEST_DATABASE_URL"]
async fn mysql_validates_tls_targets_unique_keys_and_stale_network_approval_without_silent_downgrade()
 {
    let mut f = Fixture::new(false).await;
    for patch in [
        json!({"ssl_mode":"prefer"}),
        json!({"table":"other_database.people"}),
        json!({"table":"people;DROP TABLE users"}),
    ] {
        let mut body = f.body("invalid", false);
        for (k, v) in patch.as_object().unwrap() {
            body[k] = v.clone();
        }
        assert_eq!(
            f.request("POST", "/api/syncers", Some(body), false)
                .await
                .status_code,
            Some(StatusCode::BAD_REQUEST)
        );
    }
    let id = f.create("tls", false).await;
    f.approve(&id).await;
    assert_eq!(f.run(&id).await["status"], "ok");
    f.ok(
        "PUT",
        &format!("/api/syncers/{id}"),
        Some(json!({"ssl_mode":"verify-full"})),
        false,
    )
    .await;
    let status = f
        .ok(
            "GET",
            &format!("/api/syncers/{id}/network-approval"),
            None,
            true,
        )
        .await;
    assert_eq!(status["stale"], true);
    f.approve(&id).await;
    // The disposable server has no system-trusted identity certificate. A
    // verification failure must stay a failure, never retry plaintext.
    let mut response = f
        .request("POST", &format!("/api/syncers/{id}/run"), None, false)
        .await;
    assert_eq!(
        response.status_code,
        Some(StatusCode::INTERNAL_SERVER_ERROR)
    );
    assert!(
        !response
            .take_string()
            .await
            .unwrap()
            .contains(f.source_options.pass().unwrap_or("not-present"))
    );
    f.ok(
        "PUT",
        &format!("/api/syncers/{id}"),
        Some(json!({"ssl_mode":"disable","is_read_only":false})),
        false,
    )
    .await;
    f.approve(&id).await;
    f.source
        .query_drop("ALTER TABLE people DROP PRIMARY KEY")
        .await
        .unwrap();
    assert_eq!(
        f.request("POST", &format!("/api/syncers/{id}/run"), None, false)
            .await
            .status_code,
        Some(StatusCode::INTERNAL_SERVER_ERROR)
    );
    assert!(!f.user("alice").await.is_forbidden);
    f.source
        .query_drop("ALTER TABLE people ADD PRIMARY KEY(source_id)")
        .await
        .unwrap();
    let current = SyncerService::get_by_id_internal(&f.pool, &id)
        .await
        .unwrap();
    let before = casdog::services::syncer_network_service::network_binding_conn(
        &mut *f.pool.acquire().await.unwrap(),
        &current,
    )
    .await
    .unwrap();
    f.ok(
        "DELETE",
        &format!("/api/syncers/{id}/network-approval"),
        None,
        true,
    )
    .await;
    f.approve(&id).await;
    let after = casdog::services::syncer_network_service::network_binding_conn(
        &mut *f.peer.acquire().await.unwrap(),
        &current,
    )
    .await
    .unwrap();
    assert_ne!(before, after);
    f.cleanup().await;
}
