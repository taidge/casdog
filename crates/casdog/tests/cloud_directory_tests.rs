//! Real cloud-directory wire protocols and normal authorized Syncer APIs.
use casdog::services::{PasswordService, syncer_executor::SyncerExecutor};
use salvo::http::StatusCode;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use std::{sync::atomic::Ordering, time::Duration};

#[path = "support/cloud_directory.rs"]
mod support;
use support::*;

#[tokio::test]
#[ignore = "requires migrated CASDOG_TEST_DATABASE_URL"]
async fn azure_native_and_legacy_crud_real_token_pagination_rename_preserves_credentials_and_tenant()
 {
    let f = Fixture::new().await;
    let w = Wire::new().await;
    let hash = PasswordService::hash_password("CloudPassword42!", "argon2", None).unwrap();
    let local = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users(id,owner,name,display_name,password_hash,password_type,external_id,mfa_enabled,totp_secret,provider_ids,properties) VALUES($1,$2,'old-local','Old',$3,'argon2','u1',true,'unchanged-secret','{\"google\":\"binding\"}','{\"manual\":\"preserve\"}')").bind(&local).bind(&f.owner).bind(&hash).execute(&f.pool).await.unwrap();
    sqlx::query("INSERT INTO users(id,owner,name,display_name,password_hash,external_id) VALUES($1,$2,'foreign','Foreign','foreign','u1')").bind(uuid::Uuid::new_v4().to_string()).bind(&f.foreign).execute(&f.pool).await.unwrap();
    let id = f.create(&w, "Azure AD", "azure").await;
    let masked = f
        .json(false, "GET", &format!("/api/syncers/{id}"), None)
        .await;
    assert_eq!(masked["password"], "***");
    assert!(!masked.to_string().contains("azure-fixture-secret"));
    f.json(
        false,
        "PUT",
        &format!("/api/syncers/{id}"),
        Some(json!({"owner":f.owner,"name":"azure","password":"***","syncInterval":61})),
    )
    .await;
    f.approve(&id).await;
    assert_eq!(f.run(&id).await["recordsSynced"], 2);
    let before = f.user("u1").await;
    assert_eq!(before.id, local);
    assert_eq!(before.password_hash, hash);
    assert_eq!(before.title.as_deref(), Some("Engineer"));
    assert_eq!(before.email.as_deref(), Some("alice@fixture.test"));
    w.state.generation.store(1, Ordering::SeqCst);
    assert_eq!(f.run(&id).await["recordsSynced"], 2);
    let after = f.user("u1").await;
    assert_eq!(after.id, before.id);
    assert_ne!(after.name, before.name);
    assert!(after.is_forbidden && after.mfa_enabled);
    assert_eq!(after.password_hash, hash);
    assert_eq!(after.totp_secret, before.totp_secret);
    assert_eq!(after.provider_ids, before.provider_ids);
    assert_eq!(after.properties.unwrap()["manual"], "preserve");
    let foreign: (String, bool) = sqlx::query_as(
        "SELECT display_name,is_forbidden FROM users WHERE owner=$1 AND external_id='u1'",
    )
    .bind(&f.foreign)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(foreign, ("Foreign".into(), false));
    assert_eq!(w.state.token_hits.load(Ordering::SeqCst), 2);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires migrated CASDOG_TEST_DATABASE_URL"]
async fn google_service_account_signature_groups_stable_rename_manual_membership_and_delete_lifecycle()
 {
    let f = Fixture::new().await;
    let w = Wire::new().await;
    let created = f
        .json(
            false,
            "POST",
            "/api/syncers",
            Some(f.body(&w, "Google Workspace", "google")),
        )
        .await;
    assert_eq!(created["password"], "***");
    assert!(!created.to_string().contains("BEGIN PRIVATE KEY"));
    let id = created["id"].as_str().unwrap().to_owned();
    let masked = f
        .json(false, "GET", &format!("/api/syncers/{id}"), None)
        .await;
    assert_eq!(masked["password"], "***");
    f.json(
        false,
        "PUT",
        &format!("/api/syncers/{id}"),
        Some(json!({"password":"***"})),
    )
    .await;
    f.approve(&id).await;
    assert_eq!(f.run(&id).await["recordsSynced"], 2);
    let alice = f.user("u1").await;
    let bob = f.user("u2").await;
    assert!(!alice.is_admin);
    assert_eq!(
        alice.properties.as_ref().unwrap()["cloud_directory"]["remote_is_admin"],
        true
    );
    let group: (String, String) = sqlx::query_as(
        "SELECT group_id,group_name FROM syncer_group_links WHERE syncer_id=$1 AND source_key='g1'",
    )
    .bind(&id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(
        alice
            .groups
            .as_ref()
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&json!(format!("{}/{}", f.owner, group.1)))
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM user_groups WHERE group_id=$1")
            .bind(&group.0)
            .fetch_one(&f.pool)
            .await
            .unwrap(),
        2
    );
    let response = f
        .request(
            false,
            "POST",
            "/api/groups/add-user",
            Some(json!({"user_id":alice.id,"group_id":group.0})),
        )
        .await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    w.state.generation.store(1, Ordering::SeqCst);
    f.run(&id).await;
    let renamed: (String, String) =
        sqlx::query_as("SELECT id,contact_email FROM groups WHERE id=$1")
            .bind(&group.0)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(
        renamed,
        (group.0.clone(), "renamed-group@fixture.test".into())
    );
    assert_eq!(f.user("u1").await.id, alice.id);
    assert_eq!(f.user("u1").await.password_hash, alice.password_hash);
    w.state.generation.store(2, Ordering::SeqCst);
    f.run(&id).await;
    let pairs: Vec<String> =
        sqlx::query_scalar("SELECT user_id FROM user_groups WHERE group_id=$1")
            .bind(&group.0)
            .fetch_all(&f.pool)
            .await
            .unwrap();
    assert_eq!(pairs, vec![alice.id.clone()]);
    assert!(
        !f.user("u2")
            .await
            .groups
            .unwrap_or(json!([]))
            .as_array()
            .unwrap()
            .contains(&json!(format!("{}/{}", f.owner, group.1)))
    );
    assert!(
        f.user("u1")
            .await
            .groups
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&json!(format!("{}/{}", f.owner, group.1)))
    );
    w.state.generation.store(0, Ordering::SeqCst);
    f.run(&id).await;
    assert_eq!(f.user("u2").await.id, bob.id);
    let deleted = f
        .request(false, "DELETE", &format!("/api/syncers/{id}"), None)
        .await;
    assert_eq!(deleted.status_code, Some(StatusCode::NO_CONTENT));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM user_groups WHERE group_id=$1")
            .bind(&group.0)
            .fetch_one(&f.pool)
            .await
            .unwrap(),
        1
    );
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM groups WHERE id=$1)")
            .bind(&group.0)
            .fetch_one(&f.pool)
            .await
            .unwrap()
    );
    assert_eq!(w.state.assertions.lock().unwrap().len(), 4);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires migrated CASDOG_TEST_DATABASE_URL"]
async fn cloud_failed_second_page_bad_identity_or_group_query_never_imports_partial_or_forbids() {
    for kind in ["Azure AD", "Google Workspace"] {
        let f = Fixture::new().await;
        let w = Wire::new().await;
        let id = f.create(&w, kind, "atomic").await;
        f.approve(&id).await;
        f.run(&id).await;
        let before = f.user("u1").await;
        w.state.generation.store(1, Ordering::SeqCst);
        let modes = if kind == "Azure AD" {
            vec![1, 2, 3, 4, 5]
        } else {
            vec![1, 5, 6]
        };
        for mode in modes {
            w.state.mode.store(mode, Ordering::SeqCst);
            let response = f
                .request(false, "POST", &format!("/api/syncers/{id}/run"), None)
                .await;
            assert_ne!(response.status_code, Some(StatusCode::OK), "mode {mode}");
            let after = f.user("u1").await;
            assert_eq!(after.id, before.id);
            assert_eq!(after.name, before.name);
            assert_eq!(after.display_name, before.display_name);
            assert!(!after.is_forbidden);
            assert_eq!(after.password_hash, before.password_hash);
            assert_eq!(after.groups, before.groups);
            assert_eq!(
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM syncer_user_links WHERE syncer_id=$1"
                )
                .bind(&id)
                .fetch_one(&f.pool)
                .await
                .unwrap(),
                2
            );
        }
        f.cleanup().await;
    }
}

#[tokio::test]
#[ignore = "requires migrated CASDOG_TEST_DATABASE_URL"]
async fn cloud_private_approval_is_explicit_config_bound_tenant_safe_and_pool_one_does_not_deadlock()
 {
    let f = Fixture::new().await;
    let w = Wire::new().await;
    let id = f.create(&w, "Azure AD", "approval").await;
    let denied = f
        .request(
            false,
            "POST",
            &format!("/api/syncers/{id}/network-approval"),
            Some(json!({"allow_private":true})),
        )
        .await;
    assert_eq!(denied.status_code, Some(StatusCode::FORBIDDEN));
    assert_ne!(
        f.request(false, "POST", &format!("/api/syncers/{id}/run"), None)
            .await
            .status_code,
        Some(StatusCode::OK)
    );
    assert_eq!(w.state.hits.load(Ordering::SeqCst), 0);
    let mut foreign = f.body(&w, "Azure AD", "foreign");
    foreign["organization"] = json!(f.foreign);
    assert_ne!(
        f.request(false, "POST", "/api/syncers", Some(foreign))
            .await
            .status_code,
        Some(StatusCode::OK)
    );
    let mut writable = f.body(&w, "Azure AD", "writable");
    writable["isReadOnly"] = json!(false);
    assert_eq!(
        f.request(false, "POST", "/api/syncers", Some(writable))
            .await
            .status_code,
        Some(StatusCode::BAD_REQUEST)
    );
    for (field, value) in [
        ("password", json!("{\"type\":\"service_account\"}")),
        ("user", json!("another-service-account@fixture.test")),
        (
            "tableColumns",
            json!([
                {"name":"id","type":"String","casdoorName":"Id","isKey":true},
                {"name":"userName","type":"String","casdoorName":"Name"},
                {"name":"properties","type":"String","casdoorName":"IsAdmin"}
            ]),
        ),
    ] {
        let mut invalid = f.body(&w, "Google Workspace", "invalid-google");
        invalid[field] = value;
        assert_eq!(
            f.request(false, "POST", "/api/syncers", Some(invalid))
                .await
                .status_code,
            Some(StatusCode::BAD_REQUEST),
            "invalid field {field}"
        );
    }
    assert_eq!(w.state.hits.load(Ordering::SeqCst), 0);
    f.approve(&id).await;
    f.json(
        false,
        "PUT",
        &format!("/api/syncers/{id}"),
        Some(json!({"user":"changed-client"})),
    )
    .await;
    let status = f
        .json(
            true,
            "GET",
            &format!("/api/syncers/{id}/network-approval"),
            None,
        )
        .await;
    assert_eq!(status["stale"], true);
    assert_eq!(status["allow_private"], false);
    assert_ne!(
        f.request(false, "POST", &format!("/api/syncers/{id}/run"), None)
            .await
            .status_code,
        Some(StatusCode::OK)
    );
    f.json(
        false,
        "PUT",
        &format!("/api/syncers/{id}"),
        Some(json!({"user":"azure-client"})),
    )
    .await;
    f.approve(&id).await;
    let one = PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("CASDOG_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(15),
        SyncerExecutor::execute_syncer(&one, &id),
    )
    .await
    .expect("pool max1 must not deadlock")
    .unwrap();
    assert_eq!(result.records_synced, 2);
    one.close().await;
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires migrated CASDOG_TEST_DATABASE_URL"]
async fn cloud_network_revocation_and_cross_pool_lease_abort_before_any_local_commit() {
    let f = Fixture::new().await;
    let w = Wire::new().await;
    let id = f.create(&w, "Azure AD", "revocation").await;
    f.approve(&id).await;
    w.state.mode.store(8, Ordering::SeqCst);
    let pool = f.pool.clone();
    let run_id = id.clone();
    let run = tokio::spawn(async move { SyncerExecutor::execute_syncer(&pool, &run_id).await });
    tokio::time::timeout(Duration::from_secs(10), w.state.entered.notified())
        .await
        .unwrap();
    let other = PgPoolOptions::new()
        .max_connections(2)
        .connect(&std::env::var("CASDOG_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    assert!(SyncerExecutor::execute_syncer(&other, &id).await.is_err());
    let response = tokio::time::timeout(
        Duration::from_secs(3),
        f.request(
            true,
            "DELETE",
            &format!("/api/syncers/{id}/network-approval"),
            None,
        ),
    )
    .await
    .expect("revocation must not block behind running Syncer row lock");
    assert_eq!(response.status_code, Some(StatusCode::OK));
    tokio::time::timeout(Duration::from_secs(3), f.approve(&id))
        .await
        .expect("same-config reapproval must not block on the running source transaction");
    w.state.release.notify_one();
    assert!(run.await.unwrap().is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM syncer_user_links WHERE syncer_id=$1")
            .bind(&id)
            .fetch_one(&f.pool)
            .await
            .unwrap(),
        0
    );
    assert_eq!(w.state.hits.load(Ordering::SeqCst), 2);
    w.state.mode.store(0, Ordering::SeqCst);
    f.run(&id).await;
    assert_eq!(f.user("u1").await.external_id.as_deref(), Some("u1"));
    other.close().await;
    f.cleanup().await;
}
