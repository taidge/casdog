use crate::{
    error::{AppError, AppResult},
    hoops::authz::Principal,
    models::{CreateSyncerRequest, SyncerResponse, UpdateSyncerRequest},
    services::SyncerService,
};
use salvo::{
    oapi::extract::{JsonBody, PathParam, QueryParam},
    prelude::*,
};
use serde_json::{Value, json};
use sqlx::PgPool;

fn context(depot: &Depot) -> AppResult<(PgPool, Principal)> {
    let principal = Principal::from_depot(depot)?;
    if !principal.admin {
        return Err(AppError::Authorization(
            "Syncer administrator required".into(),
        ));
    }
    Ok((
        depot
            .get_typed::<PgPool>()
            .cloned()
            .map_err(|_| AppError::Internal("Database unavailable".into()))?,
        principal,
    ))
}
fn scope(p: &Principal, owner: &str, organization: &str) -> AppResult<()> {
    if p.global_admin() || p.owner == owner && p.owner == organization {
        Ok(())
    } else {
        Err(AppError::Authorization(
            "Syncer belongs to another organization".into(),
        ))
    }
}
async fn checked(pool: &PgPool, p: &Principal, id: &str) -> AppResult<SyncerResponse> {
    let row = SyncerService::get_by_id(pool, id).await?;
    scope(p, &row.owner, &row.organization)?;
    Ok(row)
}
#[salvo::oapi::endpoint(tags("syncers"))]
pub async fn list_syncers(
    depot: &mut Depot,
    owner: QueryParam<String, false>,
    organization: QueryParam<String, false>,
    cursor: QueryParam<String, false>,
    q: QueryParam<String, false>,
    page_size: QueryParam<i64, false>,
) -> AppResult<Json<Value>> {
    let (pool, p) = context(depot)?;
    let owner = owner
        .into_inner()
        .filter(|v| !v.is_empty())
        .or_else(|| (!p.global_admin()).then(|| p.owner.clone()));
    if !p.global_admin() && owner.as_deref() != Some(p.owner.as_str()) {
        return Err(AppError::Authorization("Syncer owner mismatch".into()));
    }
    let organization = organization
        .into_inner()
        .filter(|v| !v.is_empty())
        .or_else(|| (!p.global_admin()).then(|| p.owner.clone()));
    if !p.global_admin() && organization.as_deref() != Some(p.owner.as_str()) {
        return Err(AppError::Authorization("Syncer target mismatch".into()));
    }
    let page = SyncerService::list_scoped(
        &pool,
        owner.as_deref(),
        organization.as_deref(),
        crate::models::PageQuery::new(
            q.into_inner(),
            cursor.into_inner(),
            page_size.into_inner().or(Some(10)),
        )?,
    )
    .await?;
    Ok(Json(json!(page)))
}
#[salvo::oapi::endpoint(tags("syncers"))]
pub async fn get_syncer(
    depot: &mut Depot,
    id: PathParam<String>,
) -> AppResult<Json<SyncerResponse>> {
    let (pool, p) = context(depot)?;
    Ok(Json(checked(&pool, &p, &id).await?))
}
#[salvo::oapi::endpoint(tags("syncers"))]
pub async fn get_syncer_progress(
    depot: &mut Depot,
    id: PathParam<String>,
) -> AppResult<Json<Option<crate::services::syncer_cloud_stage::CloudRunStatus>>> {
    let (pool, principal) = context(depot)?;
    checked(&pool, &principal, &id).await?;
    Ok(Json(
        crate::services::syncer_cloud_stage::run_status(&pool, &id).await?,
    ))
}
#[salvo::oapi::endpoint(tags("syncers"))]
pub async fn create_syncer(
    depot: &mut Depot,
    body: JsonBody<CreateSyncerRequest>,
) -> AppResult<Json<SyncerResponse>> {
    let (pool, p) = context(depot)?;
    scope(&p, &body.owner, &body.organization)?;
    Ok(Json(SyncerService::create(&pool, body.into_inner()).await?))
}
#[salvo::oapi::endpoint(tags("syncers"))]
pub async fn update_syncer(
    depot: &mut Depot,
    id: PathParam<String>,
    body: JsonBody<UpdateSyncerRequest>,
) -> AppResult<Json<SyncerResponse>> {
    let (pool, p) = context(depot)?;
    let old = checked(&pool, &p, &id).await?;
    if let Some(org) = body.organization.as_deref() {
        scope(&p, &old.owner, org)?;
    }
    Ok(Json(
        SyncerService::update(&pool, &id, body.into_inner()).await?,
    ))
}
#[salvo::oapi::endpoint(tags("syncers"))]
pub async fn delete_syncer(depot: &mut Depot, id: PathParam<String>) -> AppResult<StatusCode> {
    let (pool, p) = context(depot)?;
    checked(&pool, &p, &id).await?;
    SyncerService::delete(&pool, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[salvo::oapi::endpoint(tags("syncers"))]
pub async fn run_syncer(depot: &mut Depot, id: PathParam<String>) -> AppResult<Json<Value>> {
    let (pool, p) = context(depot)?;
    checked(&pool, &p, &id).await?;
    let run = SyncerService::run_sync(&pool, &id).await?;
    Ok(Json(
        json!({"status":if run.success {"ok"}else{"error"},"msg":run.message,"syncerId":run.syncer_id,"recordsSynced":run.records_synced,"recordsExported":run.records_exported,"recordsForbidden":run.records_forbidden,"conflicts":run.conflicts,"operationsPending":run.operations_pending}),
    ))
}
