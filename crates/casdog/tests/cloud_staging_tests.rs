//! Actual directory HTTP, durable page recovery and renewed cross-instance leases.
#[path = "support/cloud_directory.rs"]
mod support;
use casdog::services::syncer_executor::SyncerExecutor;
use salvo::http::StatusCode;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use support::*;

#[tokio::test]
#[ignore = "requires migrated CASDOG_TEST_DATABASE_URL; actual delayed HTTP lasts over 90 seconds"]
async fn cloud_collection_exceeds_old_timeouts_renews_lease_and_releases_a_single_pool_slot() {
    let f = Fixture::new().await;
    let w = Wire::new().await;
    w.state.azure_pages.store(24, Ordering::SeqCst);
    w.state.delay_ms.store(4100, Ordering::SeqCst);
    let id = f.create(&w, "Azure AD", "long-running").await;
    f.approve(&id).await;
    let one = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .connect(&std::env::var("CASDOG_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    let worker = one.clone();
    let run_id = id.clone();
    let started = Instant::now();
    let run = tokio::spawn(async move { SyncerExecutor::execute_syncer(&worker, &run_id).await });
    while w.state.page_requests.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // The HTTP server is currently delaying the page. That worker's only pool
    // connection must be available to unrelated work, not held by a transaction.
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(2),
            sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&one)
        )
        .await
        .unwrap()
        .unwrap(),
        1
    );
    while started.elapsed() < Duration::from_secs(92) {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        !run.is_finished(),
        "Fixture must still be collecting after the old 90-second lease"
    );
    assert!(
        SyncerExecutor::execute_syncer(&f.pool, &id).await.is_err(),
        "A second instance must not steal the renewed lease"
    );
    let status = f
        .json(false, "GET", &format!("/api/syncers/{id}/progress"), None)
        .await;
    assert_eq!(status["status"], "collecting");
    assert!(status["pages"].as_i64().unwrap() >= 20);
    assert!(!status.to_string().contains("azure-fixture-secret"));
    assert!(!status.to_string().contains("fixture-access"));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM syncer_user_links WHERE syncer_id=$1")
            .bind(&id)
            .fetch_one(&f.pool)
            .await
            .unwrap(),
        0,
        "No partial directory is applied"
    );
    let result = tokio::time::timeout(Duration::from_secs(35), run)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(started.elapsed() > Duration::from_secs(95));
    assert_eq!(result.records_synced, 24);
    assert!(result.success);
    let state:(String,i32,Option<String>,bool)=sqlx::query_as("SELECT c.status,c.pages,r.lease_token,r.last_success_at IS NOT NULL FROM syncer_cloud_runs c JOIN syncer_runtime_state r USING(syncer_id) WHERE c.syncer_id=$1").bind(&id).fetch_one(&f.pool).await.unwrap();
    assert_eq!(state, ("applied".into(), 24, None, true));
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM syncer_cloud_pages p JOIN syncer_cloud_runs c USING(run_id) WHERE c.syncer_id=$1").bind(&id).fetch_one(&f.pool).await.unwrap(),0);
    one.close().await;
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires migrated CASDOG_TEST_DATABASE_URL"]
async fn cloud_transient_retry_reuses_normalized_pages_reauthenticates_and_bounds_persistent_budgets()
 {
    let f = Fixture::new().await;
    let w = Wire::new().await;
    let id = f.create(&w, "Azure AD", "resume-http").await;
    f.approve(&id).await;
    w.state.mode.store(1, Ordering::SeqCst);
    assert!(SyncerExecutor::execute_syncer(&f.pool, &id).await.is_err());
    let state: (String, String, i32, i32, i64) = sqlx::query_as(
        "SELECT run_id,status,pages,requests,bytes FROM syncer_cloud_runs WHERE syncer_id=$1",
    )
    .bind(&id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(state.1, "collecting");
    assert_eq!(state.2, 1);
    let payload: String = sqlx::query_scalar(
        "SELECT string_agg(payload::text,'') FROM syncer_cloud_pages WHERE run_id=$1",
    )
    .bind(&state.0)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(!payload.contains("fixture-access"));
    assert!(!payload.contains("azure-fixture-secret"));
    assert!(!payload.contains("client_secret"));
    w.state.mode.store(0, Ordering::SeqCst);
    assert_eq!(f.run(&id).await["recordsSynced"], 2);
    let resumed: (String, i32, i32, i64) = sqlx::query_as(
        "SELECT run_id,resumes,requests,bytes FROM syncer_cloud_runs WHERE syncer_id=$1",
    )
    .bind(&id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(resumed.0, state.0);
    assert_eq!(resumed.1, 1);
    assert!(resumed.2 > state.3 && resumed.3 > state.4);
    assert_eq!(w.state.token_hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        w.state
            .page_requests
            .lock()
            .unwrap()
            .iter()
            .filter(|page| **page == 0)
            .count(),
        1
    );
    let foreign = f
        .json(
            true,
            "POST",
            "/api/syncers",
            Some({
                let mut body = f.body(&w, "Azure AD", "foreign-progress");
                body["owner"] = json!(f.foreign);
                body["organization"] = json!(f.foreign);
                body
            }),
        )
        .await;
    assert_eq!(
        f.request(
            false,
            "GET",
            &format!("/api/syncers/{}/progress", foreign["id"].as_str().unwrap()),
            None
        )
        .await
        .status_code,
        Some(StatusCode::FORBIDDEN)
    );
    // Budget fault injection exercises persisted, cross-resume accounting. It
    // changes no source rows, user authentication or API authorization fixtures.
    w.state.mode.store(1, Ordering::SeqCst);
    assert!(SyncerExecutor::execute_syncer(&f.pool, &id).await.is_err());
    sqlx::query("UPDATE syncer_cloud_runs SET requests=4096 WHERE syncer_id=$1")
        .bind(&id)
        .execute(&f.pool)
        .await
        .unwrap();
    let before = w.state.hits.load(Ordering::SeqCst);
    w.state.mode.store(0, Ordering::SeqCst);
    assert!(SyncerExecutor::execute_syncer(&f.pool, &id).await.is_err());
    assert_eq!(w.state.hits.load(Ordering::SeqCst), before);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires migrated CASDOG_TEST_DATABASE_URL"]
async fn cloud_aborted_worker_resumes_after_expired_lease_and_changed_configuration_cannot_apply() {
    let f = Fixture::new().await;
    let w = Wire::new().await;
    let id = f.create(&w, "Azure AD", "crash-resume").await;
    f.approve(&id).await;
    w.state.block_page.store(1, Ordering::SeqCst);
    let pool = f.pool.clone();
    let run_id = id.clone();
    let run = tokio::spawn(async move { SyncerExecutor::execute_syncer(&pool, &run_id).await });
    tokio::time::timeout(Duration::from_secs(6), w.state.entered.notified())
        .await
        .unwrap();
    run.abort();
    assert!(run.await.unwrap_err().is_cancelled());
    let old: (String, i32) =
        sqlx::query_as("SELECT run_id,pages FROM syncer_cloud_runs WHERE syncer_id=$1")
            .bind(&id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(old.1, 1);
    assert!(
        SyncerExecutor::execute_syncer(&f.pool, &id).await.is_err(),
        "A crash does not prematurely release a live lease"
    );
    // Simulate the dead worker's lease reaching its expiry without adding a
    // second 90-second sleep. The separate delayed test crosses real 90s.
    sqlx::query("UPDATE syncer_runtime_state SET lease_until=clock_timestamp()-INTERVAL '1 second' WHERE syncer_id=$1").bind(&id).execute(&f.pool).await.unwrap();
    w.state.block_page.store(usize::MAX, Ordering::SeqCst);
    w.state.release.notify_one();
    f.run(&id).await;
    let resumed: (String, i32) =
        sqlx::query_as("SELECT run_id,resumes FROM syncer_cloud_runs WHERE syncer_id=$1")
            .bind(&id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(resumed, (old.0, 1));
    assert_eq!(
        w.state
            .page_requests
            .lock()
            .unwrap()
            .iter()
            .filter(|page| **page == 0)
            .count(),
        1
    );
    let before = f.user("u1").await;
    w.state.block_page.store(1, Ordering::SeqCst);
    w.state.generation.store(1, Ordering::SeqCst);
    let pool = f.pool.clone();
    let run_id = id.clone();
    let running = tokio::spawn(async move { SyncerExecutor::execute_syncer(&pool, &run_id).await });
    tokio::time::timeout(Duration::from_secs(6), w.state.entered.notified())
        .await
        .unwrap();
    f.json(
        false,
        "PUT",
        &format!("/api/syncers/{id}"),
        Some(json!({"isEnabled":false})),
    )
    .await;
    w.state.release.notify_one();
    assert!(running.await.unwrap().is_err());
    assert_eq!(f.user("u1").await.name, before.name);
    assert!(!f.user("u1").await.is_forbidden);
    let status = f
        .json(false, "GET", &format!("/api/syncers/{id}/progress"), None)
        .await;
    assert_eq!(status["status"], "failed");
    assert!(!status.to_string().contains("cursor"));
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires migrated CASDOG_TEST_DATABASE_URL"]
async fn google_recursive_groups_follow_immutable_ids_handle_cycles_and_preserve_explicit_manual_edges()
 {
    let f = Fixture::new().await;
    let w = Wire::new().await;
    w.state.nested_mode.store(1, Ordering::SeqCst);
    let id = f.create(&w, "Google Workspace", "nested-groups").await;
    f.approve(&id).await;
    f.run(&id).await;
    let alice = f.user("u1").await;
    let bob = f.user("u2").await;
    let groups: Vec<(String, String)> = sqlx::query_as(
        "SELECT source_key,group_id FROM syncer_group_links WHERE syncer_id=$1 ORDER BY source_key",
    )
    .bind(&id)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(groups.len(), 3);
    for (_, group) in &groups {
        let users: Vec<String> = f
            .json(false, "GET", &format!("/api/groups/{group}/users"), None)
            .await
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(users.len(), 2);
        assert!(users.contains(&alice.id) && users.contains(&bob.id));
    }
    assert!(!alice.is_admin && !bob.is_admin);
    let manual = &groups[0].1;
    assert_eq!(
        f.request(
            false,
            "POST",
            "/api/groups/add-user",
            Some(json!({"user_id":bob.id,"group_id":manual}))
        )
        .await
        .status_code,
        Some(StatusCode::OK)
    );
    w.state.nested_mode.store(2, Ordering::SeqCst);
    w.state.generation.store(1, Ordering::SeqCst);
    assert!(SyncerExecutor::execute_syncer(&f.pool, &id).await.is_err());
    assert!(
        !f.user("u1").await.is_forbidden,
        "Missing nested catalog entries must roll back all profile/authorization changes"
    );
    for (_, group) in &groups {
        assert_eq!(
            f.json(false, "GET", &format!("/api/groups/{group}/users"), None)
                .await
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    w.state.nested_mode.store(3, Ordering::SeqCst);
    f.run(&id).await;
    for (_, group) in &groups {
        let members = f
            .json(false, "GET", &format!("/api/groups/{group}/users"), None)
            .await;
        assert!(members.as_array().unwrap().contains(&json!(alice.id)));
        assert_eq!(
            members.as_array().unwrap().contains(&json!(bob.id)),
            group == manual
        );
    }
    assert_eq!(f.user("u1").await.id, alice.id);
    assert!(f.user("u1").await.is_forbidden);
    f.cleanup().await;
}
