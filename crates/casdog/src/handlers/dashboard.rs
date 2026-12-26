use salvo::prelude::*;
use sqlx::{Pool, Postgres};

use crate::error::{AppError, AppResult};

#[derive(sqlx::FromRow, serde::Serialize)]
struct Counts {
    users: i64,
    organizations: i64,
    applications: i64,
    providers: i64,
    active_sessions: i64,
}

async fn counts(depot: &Depot) -> AppResult<Counts> {
    let pool = depot
        .get_typed::<Pool<Postgres>>()
        .map_err(|_| AppError::Internal("Database unavailable".into()))?;
    Ok(sqlx::query_as(
        "SELECT
 (SELECT count(*) FROM users WHERE NOT is_deleted) AS users,
 (SELECT count(*) FROM organizations WHERE NOT is_deleted) AS organizations,
 (SELECT count(*) FROM applications WHERE NOT is_deleted) AS applications,
 (SELECT count(*) FROM providers) AS providers,
 (SELECT count(*) FROM sessions WHERE expires_at IS NULL OR expires_at>now()) AS active_sessions",
    )
    .fetch_one(pool)
    .await?)
}

#[endpoint(tags("Dashboard"), summary = "Get dashboard statistics")]
pub async fn get_dashboard(depot: &mut Depot) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(
        serde_json::json!({"status":"ok","data":counts(depot).await?}),
    ))
}

#[endpoint(tags("Dashboard"), summary = "Get Prometheus-style metrics")]
pub async fn get_metrics(depot: &mut Depot) -> AppResult<String> {
    let stats = counts(depot).await?;
    let metrics = format!(
        "# HELP casdog_users_total Total number of users\n\
         # TYPE casdog_users_total gauge\n\
         casdog_users_total {}\n\
         # HELP casdog_organizations_total Total number of organizations\n\
         # TYPE casdog_organizations_total gauge\n\
         casdog_organizations_total {}\n\
         # HELP casdog_sessions_active Active sessions\n\
         # TYPE casdog_sessions_active gauge\n\
         casdog_sessions_active {}\n",
        stats.users, stats.organizations, stats.active_sessions,
    );

    Ok(format!(
        "{metrics}casdog_access_log_failures_total {}\n",
        crate::hoops::record_filter::LOG_FAILURES.load(std::sync::atomic::Ordering::Relaxed)
    ))
}
