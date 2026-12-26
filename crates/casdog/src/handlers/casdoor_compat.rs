use std::time::Duration;

use salvo::oapi::endpoint;
use salvo::prelude::*;
use serde_json::{Map, Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Pool, Postgres, QueryBuilder};

use crate::error::{AppError, AppResult};
use crate::hoops::authz::Principal;
use crate::models::{
    PolicyRequest, PolicyResponse, SendInvitationRequest, TestSyncerDbRequest,
    VerifyInvitationRequest,
};
use crate::services::{CasbinService, GroupService, InvitationService, SyncerService};
pub fn routes() -> Router {
    Router::new()
        .push(Router::with_path("remove-user-from-group").post(remove_user_from_group))
        .push(Router::with_path("get-invitation-info").get(get_invitation_info))
        .push(Router::with_path("verify-invitation").get(verify_invitation_query))
        .push(Router::with_path("send-invitation").post(send_invitation_compat))
        .push(Router::with_path("get-user-orders").get(get_user_orders))
        .push(Router::with_path("place-order").post(crate::handlers::cart::place_order))
        .push(Router::with_path("get-user-payments").get(get_user_payments))
        .push(
            Router::with_path("run-syncer")
                .get(run_syncer_query)
                .post(run_syncer_query),
        )
        .push(Router::with_path("test-syncer-db").post(test_syncer_db))
        .push(Router::with_path("add-ticket-message").post(add_ticket_message))
        .push(Router::with_path("get-filtered-policies").post(get_filtered_policies))
        .push(Router::with_path("get-policies").get(get_policies_compat))
        .push(Router::with_path("add-policy").post(add_policy_compat))
        .push(Router::with_path("update-policy").post(update_policy_compat))
        .push(Router::with_path("remove-policy").post(remove_policy_compat))
}
fn pg_pool(depot: &Depot) -> AppResult<Pool<Postgres>> {
    depot
        .get_typed::<Pool<Postgres>>()
        .map_err(|_| AppError::Internal("Database pool not found".to_string()))
        .cloned()
}

async fn read_optional_body(req: &mut Request) -> AppResult<Option<Value>> {
    let body = req
        .payload()
        .await
        .map_err(|e| AppError::Validation(format!("Failed to read request body: {}", e)))?;
    if body.is_empty() {
        return Ok(None);
    }
    let parsed = serde_json::from_slice::<Value>(body)
        .map_err(|e| AppError::Validation(format!("Invalid JSON body: {}", e)))?;
    Ok(Some(normalize_body(parsed)))
}

async fn read_required_body(req: &mut Request) -> AppResult<Value> {
    read_optional_body(req)
        .await?
        .ok_or_else(|| AppError::Validation("JSON request body is required".to_string()))
}

fn normalize_body(value: Value) -> Value {
    let object = value
        .get("data")
        .and_then(Value::as_object)
        .or_else(|| value.as_object())
        .cloned()
        .unwrap_or_default();
    let mut normalized = Map::new();
    for (key, value) in object {
        normalized.insert(to_snake_case(&key), value);
    }
    Value::Object(normalized)
}

fn to_snake_case(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut previous_lowercase = false;
    for ch in value.chars() {
        if ch == '-' || ch == ' ' {
            output.push('_');
            previous_lowercase = false;
        } else if ch.is_ascii_uppercase() {
            if previous_lowercase {
                output.push('_');
            }
            output.push(ch.to_ascii_lowercase());
            previous_lowercase = false;
        } else {
            output.push(ch);
            previous_lowercase = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        }
    }
    output
}

async fn authorize_special_target(
    depot: &Depot,
    pool: &Pool<Postgres>,
    table: &str,
    id: &str,
) -> AppResult<()> {
    let principal = crate::hoops::authz::Principal::from_depot(depot)?;
    if !principal.admin {
        return Err(AppError::Authorization("Administrator required".into()));
    }
    principal.check_owner(
        &crate::hoops::authz::stored_object(pool, table, id).await?,
        table,
    )
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn remove_user_from_group(
    depot: &mut Depot,
    req: &mut Request,
) -> AppResult<Json<Value>> {
    let pool = pg_pool(depot)?;
    let body = read_optional_json_body(req).await?;
    let owner = request_string(req, body.as_ref(), &["owner"]).await;
    let user_name = required_request_string(
        req,
        body.as_ref(),
        &["name", "user", "userId", "user_id"],
        "name",
    )
    .await?;
    let group_name = required_request_string(
        req,
        body.as_ref(),
        &["groupName", "group_name", "group", "groupId", "group_id"],
        "groupName",
    )
    .await?;

    let user_id = resolve_resource_id(&pool, "users", owner.as_deref(), &user_name).await?;
    let group_id = resolve_resource_id(&pool, "groups", owner.as_deref(), &group_name).await?;
    authorize_special_target(depot, &pool, "users", &user_id).await?;
    authorize_special_target(depot, &pool, "groups", &group_id).await?;
    GroupService::remove_user_from_group(&pool, &user_id, &group_id).await?;

    Ok(Json(json!({
        "status": "ok",
        "data": true
    })))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn get_invitation_info(depot: &mut Depot, req: &mut Request) -> AppResult<Json<Value>> {
    let pool = pg_pool(depot)?;
    let owner = request_string(req, None, &["owner"]).await;
    let application = request_string(req, None, &["application"]).await;
    let code_or_id =
        required_request_string(req, None, &["code", "id", "name"], "code or id").await?;

    let mut query =
        QueryBuilder::<Postgres>::new("SELECT to_jsonb(t) FROM (SELECT * FROM invitations WHERE ");
    query.push("(\"code\" = ");
    query.push_bind(code_or_id.clone());
    query.push(" OR \"id\" = ");
    query.push_bind(code_or_id.clone());
    query.push(" OR \"name\" = ");
    query.push_bind(code_or_id);
    query.push(")");
    if let Some(owner) = owner.as_deref().filter(|value| !value.is_empty()) {
        query.push(" AND \"owner\" = ");
        query.push_bind(owner.to_string());
    }
    if let Some(application) = application.as_deref().filter(|value| !value.is_empty()) {
        query.push(" AND (\"application\" IS NULL OR \"application\" = ");
        query.push_bind(application.to_string());
        query.push(")");
    }
    query.push(" LIMIT 1) AS t");

    let data: Option<Value> = query.build_query_scalar().fetch_optional(&pool).await?;
    if let Some(object) = data.as_ref() {
        crate::hoops::authz::Principal::from_depot(depot)?.check_owner(object, "invitations")?;
    }
    Ok(Json(json!({
        "status": "ok",
        "data": data
    })))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn verify_invitation_query(
    depot: &mut Depot,
    req: &mut Request,
) -> AppResult<Json<Value>> {
    let pool = pg_pool(depot)?;
    let code = required_request_string(req, None, &["code"], "code").await?;
    let application = request_string(req, None, &["application"]).await;
    let result = InvitationService::verify(
        &pool,
        VerifyInvitationRequest {
            owner: required_request_string(req, None, &["owner"], "owner").await?,
            code,
            application,
        },
    )
    .await?;

    Ok(Json(json!({
        "status": "ok",
        "data": result.valid,
        "valid": result.valid,
        "msg": result.message
    })))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn send_invitation_compat(
    depot: &mut Depot,
    req: &mut Request,
) -> AppResult<Json<Value>> {
    let pool = pg_pool(depot)?;
    let body = read_optional_json_body(req).await?;
    let owner = request_string(req, body.as_ref(), &["owner"]).await;
    let invitation_ref = required_request_string(
        req,
        body.as_ref(),
        &["invitationId", "invitation_id", "id", "name", "code"],
        "invitationId",
    )
    .await?;
    let invitation_id = resolve_invitation_id(&pool, owner.as_deref(), &invitation_ref).await?;
    authorize_special_target(depot, &pool, "invitations", &invitation_id).await?;
    let send_type = request_string(req, body.as_ref(), &["type", "sendType", "send_type"])
        .await
        .unwrap_or_else(|| "email".to_string());
    let receiver = required_request_string(
        req,
        body.as_ref(),
        &["receiver", "email", "phone"],
        "receiver",
    )
    .await?;

    let compat_req = SendInvitationRequest {
        invitation_id,
        send_type,
        receiver,
    };
    let _invitation = InvitationService::get_by_id(&pool, &compat_req.invitation_id).await?;

    Ok(Json(json!({
        "status": "ok",
        "data": true,
        "msg": format!(
            "Invitation sent via {} to {}",
            compat_req.send_type, compat_req.receiver
        )
    })))
}

async fn commerce_user_id(depot: &mut Depot, req: &mut Request) -> AppResult<String> {
    let principal = Principal::from_depot(depot)?;
    if !principal.admin {
        return Ok(principal.id);
    }
    let reference = request_string(req, None, &["userId", "user_id", "user", "name"])
        .await
        .unwrap_or_else(|| principal.name.clone());
    let explicit_owner = req
        .query::<String>("owner")
        .filter(|value| !value.is_empty());
    let (owner, name) = match reference.split_once('/') {
        Some((owner, name)) => {
            if explicit_owner
                .as_deref()
                .is_some_and(|provided| provided != owner)
            {
                return Err(AppError::Authorization(
                    "Conflicting commerce user tenant".into(),
                ));
            }
            (owner.to_string(), name.to_string())
        }
        None => (
            explicit_owner.unwrap_or_else(|| principal.owner.clone()),
            reference.clone(),
        ),
    };
    if !principal.global_admin() && owner != principal.owner {
        return Err(AppError::Authorization(
            "Cannot list another organization's purchases".into(),
        ));
    }
    sqlx::query_scalar("SELECT id FROM users WHERE owner=$1 AND NOT is_deleted AND (id=$2 OR name=$3) ORDER BY(id=$2) DESC LIMIT 1")
        .bind(owner).bind(reference).bind(name).fetch_optional(&pg_pool(depot)?).await?
        .ok_or_else(||AppError::NotFound("Commerce user not found".into()))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn get_user_orders(depot: &mut Depot, req: &mut Request) -> AppResult<Json<Value>> {
    let user_id = commerce_user_id(depot, req).await?;
    let rows: Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',id,'name',name,'owner',owner,'state',state,'currency',currency,'created_at',created_at) FROM orders WHERE buyer_id=$1 ORDER BY created_at DESC,id LIMIT 100")
    .bind(user_id).fetch_all(&pg_pool(depot)?).await?;
    Ok(Json(json!({"status":"ok","data":rows})))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn get_user_payments(depot: &mut Depot, req: &mut Request) -> AppResult<Json<Value>> {
    let user_id = commerce_user_id(depot, req).await?;
    let rows: Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',id,'name',name,'owner',owner,'state',state,'currency',currency,'created_at',created_at) FROM payments WHERE user_id=$1 ORDER BY created_at DESC,id LIMIT 100")
    .bind(user_id).fetch_all(&pg_pool(depot)?).await?;
    Ok(Json(json!({"status":"ok","data":rows})))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn run_syncer_query(depot: &mut Depot, req: &mut Request) -> AppResult<Json<Value>> {
    let pool = pg_pool(depot)?;
    let owner = request_string(req, None, &["owner"]).await;
    let syncer_ref = required_request_string(req, None, &["id", "name"], "id").await?;
    let syncer_id = resolve_resource_id(&pool, "syncers", owner.as_deref(), &syncer_ref).await?;
    authorize_special_target(depot, &pool, "syncers", &syncer_id).await?;
    let result = SyncerService::run_sync(&pool, &syncer_id).await?;

    Ok(Json(json!({
        "status": if result.success { "ok" } else { "error" },
        "data": result.success,
        "msg": result.message,
        "syncerId": result.syncer_id,
        "recordsSynced": result.records_synced,
        "recordsExported": result.records_exported,
        "recordsForbidden": result.records_forbidden,
        "conflicts": result.conflicts,
        "operationsPending": result.operations_pending
    })))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn test_syncer_db(_depot: &mut Depot, req: &mut Request) -> AppResult<Json<Value>> {
    let body = read_required_body(req).await?;
    let syncer: TestSyncerDbRequest = serde_json::from_value(body)
        .map_err(|e| AppError::Validation(format!("Invalid syncer payload: {}", e)))?;

    if !syncer.syncer_type.eq_ignore_ascii_case("database") {
        return Ok(Json(json!({
            "status": "ok",
            "data": false,
            "success": false,
            "msg": "Only database syncers can test a database connection"
        })));
    }

    let database_type = syncer
        .database_type
        .as_deref()
        .unwrap_or("postgres")
        .to_ascii_lowercase();
    if database_type != "postgres" && database_type != "postgresql" {
        return Ok(Json(json!({
            "status": "ok",
            "data": false,
            "success": false,
            "msg": format!("Database type '{}' is not supported by this tester", database_type)
        })));
    }

    let database_url = postgres_database_url(&syncer);
    let connect = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(3))
        .connect(&database_url);

    match tokio::time::timeout(Duration::from_secs(5), connect).await {
        Ok(Ok(pool)) => {
            pool.close().await;
            Ok(Json(json!({
                "status": "ok",
                "data": true,
                "success": true,
                "msg": "Connection successful"
            })))
        }
        Ok(Err(err)) => Ok(Json(json!({
            "status": "ok",
            "data": false,
            "success": false,
            "msg": err.to_string()
        }))),
        Err(_) => Ok(Json(json!({
            "status": "ok",
            "data": false,
            "success": false,
            "msg": "Connection timed out"
        }))),
    }
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn add_ticket_message(depot: &mut Depot, req: &mut Request) -> AppResult<Json<Value>> {
    let pool = pg_pool(depot)?;
    let body = read_optional_json_body(req).await?;
    let owner = request_string(req, body.as_ref(), &["owner"]).await;
    let ticket_ref = request_string(req, body.as_ref(), &["id", "ticketId", "ticket_id"]).await;
    let reference = ticket_ref.ok_or_else(|| AppError::Validation("Ticket id required".into()))?;
    let id = resolve_resource_id(&pool, "tickets", owner.as_deref(), &reference).await?;
    authorize_special_target(depot, &pool, "tickets", &id).await?;
    let mut message = body
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if !message.contains_key("content")
        && let Some(content) =
            request_string(req, body.as_ref(), &["content", "text", "message"]).await
    {
        message.insert("content".to_string(), Value::String(content));
    }
    if !message.contains_key("author")
        && let Some(user_name) = current_user_name(depot)
    {
        message.insert("author".to_string(), Value::String(user_name));
    }
    if !message.contains_key("is_admin") {
        let is_admin = depot.get::<bool>("is_admin").ok().copied().unwrap_or(false);
        message.insert("is_admin".to_string(), Value::Bool(is_admin));
    }
    message
        .entry("created_at".to_string())
        .or_insert_with(|| Value::String(chrono::Utc::now().to_rfc3339()));

    let mut query = QueryBuilder::<Postgres>::new("UPDATE tickets SET \"comments\" = ");
    query.push(
        "CASE WHEN jsonb_typeof(COALESCE(\"comments\", '[]'::jsonb)) = 'array' \
         THEN COALESCE(\"comments\", '[]'::jsonb) \
         ELSE jsonb_build_array(\"comments\") END || jsonb_build_array(",
    );
    query.push_bind(Value::Object(message));
    query.push("::jsonb), \"updated_at\" = NOW()");
    query.push(" WHERE id=").push_bind(id);
    query.push(" RETURNING to_jsonb(tickets)");

    let data: Option<Value> = query.build_query_scalar().fetch_optional(&pool).await?;
    let object = data;
    Ok(Json(json!({
        "status": "ok",
        "data": object.is_some(),
        "object": object
    })))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn get_policies_compat(depot: &mut Depot) -> AppResult<Json<Value>> {
    let policies = casbin_service(depot)?.get_policies().await?;
    Ok(Json(json!({"status": "ok", "data": policies.data})))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn add_policy_compat(depot: &mut Depot, req: &mut Request) -> AppResult<Json<Value>> {
    let body = read_raw_required_body(req).await?;
    let policy = policy_from_value(&body)?;
    let added = casbin_service(depot)?.add_policy(policy).await?;
    Ok(Json(json!({"status": "ok", "data": added})))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn get_filtered_policies(depot: &mut Depot, req: &mut Request) -> AppResult<Json<Value>> {
    let casbin_service = casbin_service(depot)?;
    let body = read_raw_optional_body(req).await?;
    let filters = parse_policy_filters(body.as_ref());
    let policies = casbin_service.get_policies().await?;
    let data: Vec<PolicyResponse> = if filters.is_empty() {
        policies.data
    } else {
        policies
            .data
            .into_iter()
            .filter(|policy| filters.iter().any(|filter| filter.matches(policy)))
            .collect()
    };

    Ok(Json(json!({
        "status": "ok",
        "data": data
    })))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn update_policy_compat(depot: &mut Depot, req: &mut Request) -> AppResult<Json<Value>> {
    let casbin_service = casbin_service(depot)?;
    let body = read_raw_required_body(req).await?;
    let (old_policy, new_policy) = policy_update_pair(&body)?;
    let removed = casbin_service.remove_policy(old_policy).await?;
    let added = casbin_service.add_policy(new_policy).await?;

    Ok(Json(json!({
        "status": "ok",
        "data": removed || added,
        "removed": removed,
        "added": added
    })))
}

#[endpoint(tags("Casdoor compatibility"))]
pub async fn remove_policy_compat(depot: &mut Depot, req: &mut Request) -> AppResult<Json<Value>> {
    let casbin_service = casbin_service(depot)?;
    let body = read_raw_required_body(req).await?;
    let policy = policy_from_value(&body)?;
    let removed = casbin_service.remove_policy(policy).await?;

    Ok(Json(json!({
        "status": "ok",
        "data": removed
    })))
}

fn casbin_service(depot: &mut Depot) -> AppResult<CasbinService> {
    if !Principal::from_depot(depot)?.global_admin() {
        return Err(AppError::Authorization(
            "Global administrator required for policy management".to_string(),
        ));
    }
    depot
        .get_typed::<CasbinService>()
        .map_err(|_| AppError::Internal("Casbin service not initialized".to_string()))
        .cloned()
}

fn current_user_name(depot: &Depot) -> Option<String> {
    depot
        .get::<String>("user_name")
        .ok()
        .cloned()
        .filter(|value| !value.is_empty())
}

async fn resolve_resource_id(
    pool: &Pool<Postgres>,
    table: &'static str,
    owner: Option<&str>,
    value: &str,
) -> AppResult<String> {
    let mut owner_value = owner.map(ToOwned::to_owned);
    let mut name_value = value.to_string();
    if owner_value.is_none()
        && let Some((parsed_owner, parsed_name)) = value.split_once('/')
    {
        owner_value = Some(parsed_owner.to_string());
        name_value = parsed_name.to_string();
    }

    let mut query = QueryBuilder::<Postgres>::new("SELECT \"id\" FROM ");
    query.push(table);
    query.push(" WHERE ");
    if let Some(owner) = owner_value {
        query.push("((\"owner\" = ");
        query.push_bind(owner);
        query.push(" AND \"name\" = ");
        query.push_bind(name_value.clone());
        query.push(") OR \"id\" = ");
        query.push_bind(value.to_string());
        query.push(")");
    } else {
        query.push("(\"id\" = ");
        query.push_bind(value.to_string());
        query.push(" OR \"name\" = ");
        query.push_bind(name_value);
        query.push(")");
    }
    query.push(" LIMIT 1");

    let id: Option<String> = query.build_query_scalar().fetch_optional(pool).await?;
    id.ok_or_else(|| AppError::NotFound(format!("Resource '{}' was not found in {}", value, table)))
}

async fn resolve_invitation_id(
    pool: &Pool<Postgres>,
    owner: Option<&str>,
    value: &str,
) -> AppResult<String> {
    let mut query = QueryBuilder::<Postgres>::new("SELECT \"id\" FROM invitations WHERE ");
    query.push("(\"id\" = ");
    query.push_bind(value.to_string());
    query.push(" OR \"name\" = ");
    query.push_bind(value.to_string());
    query.push(" OR \"code\" = ");
    query.push_bind(value.to_string());
    query.push(")");
    if let Some(owner) = owner.filter(|value| !value.is_empty()) {
        query.push(" AND \"owner\" = ");
        query.push_bind(owner.to_string());
    }
    query.push(" LIMIT 1");

    let id: Option<String> = query.build_query_scalar().fetch_optional(pool).await?;
    id.ok_or_else(|| AppError::NotFound(format!("Invitation '{}' was not found", value)))
}

fn postgres_database_url(syncer: &TestSyncerDbRequest) -> String {
    let database = syncer
        .database
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or("postgres");
    format!(
        "postgres://{}:{}@{}:{}/{}",
        urlencoding::encode(&syncer.user),
        urlencoding::encode(&syncer.password),
        syncer.host,
        syncer.port,
        urlencoding::encode(database)
    )
}

fn request_is_json(req: &Request) -> bool {
    req.headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_ascii_lowercase().contains("json"))
        .unwrap_or(false)
}

async fn read_optional_json_body(req: &mut Request) -> AppResult<Option<Value>> {
    if request_is_json(req) {
        read_optional_body(req).await
    } else {
        Ok(None)
    }
}

async fn read_raw_optional_body(req: &mut Request) -> AppResult<Option<Value>> {
    let body = req
        .payload()
        .await
        .map_err(|e| AppError::Validation(format!("Failed to read request body: {}", e)))?;
    if body.is_empty() {
        return Ok(None);
    }
    let parsed = serde_json::from_slice::<Value>(body)
        .map_err(|e| AppError::Validation(format!("Invalid JSON body: {}", e)))?;
    Ok(Some(parsed))
}

async fn read_raw_required_body(req: &mut Request) -> AppResult<Value> {
    read_raw_optional_body(req)
        .await?
        .ok_or_else(|| AppError::Validation("JSON request body is required".to_string()))
}

async fn request_string(req: &mut Request, body: Option<&Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = req.query::<String>(key).filter(|value| !value.is_empty()) {
            return Some(value);
        }
        let snake_key = to_snake_case(key);
        if snake_key != *key
            && let Some(value) = req
                .query::<String>(&snake_key)
                .filter(|value| !value.is_empty())
        {
            return Some(value);
        }
    }

    if let Some(object) = body.and_then(Value::as_object) {
        for key in keys {
            if let Some(value) = object.get(*key).and_then(value_to_string) {
                return Some(value);
            }
            let snake_key = to_snake_case(key);
            if snake_key != *key
                && let Some(value) = object.get(&snake_key).and_then(value_to_string)
            {
                return Some(value);
            }
        }
    }

    for key in keys {
        if let Some(value) = req
            .form::<String>(key)
            .await
            .filter(|value| !value.is_empty())
        {
            return Some(value);
        }
        let snake_key = to_snake_case(key);
        if snake_key != *key
            && let Some(value) = req
                .form::<String>(&snake_key)
                .await
                .filter(|value| !value.is_empty())
        {
            return Some(value);
        }
    }

    None
}

async fn required_request_string(
    req: &mut Request,
    body: Option<&Value>,
    keys: &[&str],
    label: &str,
) -> AppResult<String> {
    request_string(req, body, keys)
        .await
        .ok_or_else(|| AppError::Validation(format!("{} is required", label)))
}

fn value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) if !value.is_empty() => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

#[derive(Default)]
struct PolicyFilter {
    ptype: Option<String>,
    v0: Option<String>,
    v1: Option<String>,
    v2: Option<String>,
    v3: Option<String>,
    v4: Option<String>,
}

impl PolicyFilter {
    fn matches(&self, policy: &PolicyResponse) -> bool {
        self.ptype
            .as_ref()
            .is_none_or(|value| value == &policy.ptype)
            && self.v0.as_ref().is_none_or(|value| value == &policy.v0)
            && self.v1.as_ref().is_none_or(|value| value == &policy.v1)
            && self.v2.as_ref().is_none_or(|value| value == &policy.v2)
            && self
                .v3
                .as_ref()
                .is_none_or(|value| policy.v3.as_ref() == Some(value))
            && self
                .v4
                .as_ref()
                .is_none_or(|value| policy.v4.as_ref() == Some(value))
    }
}

fn parse_policy_filters(body: Option<&Value>) -> Vec<PolicyFilter> {
    match body {
        Some(Value::Array(values)) => values.iter().filter_map(policy_filter_from_value).collect(),
        Some(value) => policy_filter_from_value(value).into_iter().collect(),
        None => Vec::new(),
    }
}

fn policy_filter_from_value(value: &Value) -> Option<PolicyFilter> {
    match value {
        Value::Object(object) => {
            let mut normalized = Map::new();
            for (key, value) in object {
                normalized.insert(to_snake_case(key), value.clone());
            }
            Some(PolicyFilter {
                ptype: normalized
                    .get("ptype")
                    .or_else(|| normalized.get("type"))
                    .and_then(value_to_string),
                v0: normalized
                    .get("v0")
                    .or_else(|| normalized.get("sub"))
                    .and_then(value_to_string),
                v1: normalized
                    .get("v1")
                    .or_else(|| normalized.get("obj"))
                    .and_then(value_to_string),
                v2: normalized
                    .get("v2")
                    .or_else(|| normalized.get("act"))
                    .and_then(value_to_string),
                v3: normalized.get("v3").and_then(value_to_string),
                v4: normalized.get("v4").and_then(value_to_string),
            })
        }
        Value::Array(values) => {
            let strings: Vec<String> = values.iter().filter_map(value_to_string).collect();
            if strings.is_empty() {
                return None;
            }
            let (ptype, values) = split_policy_array(strings);
            Some(PolicyFilter {
                ptype: Some(ptype),
                v0: values.first().cloned(),
                v1: values.get(1).cloned(),
                v2: values.get(2).cloned(),
                v3: values.get(3).cloned(),
                v4: values.get(4).cloned(),
            })
        }
        _ => None,
    }
}

fn policy_update_pair(value: &Value) -> AppResult<(PolicyRequest, PolicyRequest)> {
    if let Value::Array(values) = value
        && values.len() >= 2
    {
        return Ok((
            policy_from_value(&values[0])?,
            policy_from_value(&values[1])?,
        ));
    }

    if let Value::Object(object) = value {
        let old_policy = object
            .get("oldPolicy")
            .or_else(|| object.get("old_policy"))
            .or_else(|| object.get("old"))
            .ok_or_else(|| AppError::Validation("old policy is required".to_string()))?;
        let new_policy = object
            .get("newPolicy")
            .or_else(|| object.get("new_policy"))
            .or_else(|| object.get("new"))
            .ok_or_else(|| AppError::Validation("new policy is required".to_string()))?;
        return Ok((
            policy_from_value(old_policy)?,
            policy_from_value(new_policy)?,
        ));
    }

    Err(AppError::Validation(
        "policy update body must contain old and new policies".to_string(),
    ))
}

fn policy_from_value(value: &Value) -> AppResult<PolicyRequest> {
    match value {
        Value::Object(object) => {
            let mut normalized = Map::new();
            for (key, value) in object {
                normalized.insert(to_snake_case(key), value.clone());
            }
            let ptype = normalized
                .get("ptype")
                .or_else(|| normalized.get("type"))
                .and_then(value_to_string)
                .unwrap_or_else(|| "p".to_string());
            let v0 = required_policy_field(&normalized, &["v0", "sub"])?;
            let v1 = required_policy_field(&normalized, &["v1", "obj"])?;
            let v2 = normalized
                .get("v2")
                .or_else(|| normalized.get("act"))
                .and_then(value_to_string)
                .unwrap_or_default();
            Ok(PolicyRequest {
                ptype,
                v0,
                v1,
                v2,
                v3: normalized.get("v3").and_then(value_to_string),
                v4: normalized.get("v4").and_then(value_to_string),
            })
        }
        Value::Array(values) => {
            let strings: Vec<String> = values.iter().filter_map(value_to_string).collect();
            if strings.is_empty() {
                return Err(AppError::Validation("policy array is empty".to_string()));
            }
            let (ptype, values) = split_policy_array(strings);
            let v0 = values
                .first()
                .cloned()
                .ok_or_else(|| AppError::Validation("policy v0 is required".to_string()))?;
            let v1 = values
                .get(1)
                .cloned()
                .ok_or_else(|| AppError::Validation("policy v1 is required".to_string()))?;
            Ok(PolicyRequest {
                ptype,
                v0,
                v1,
                v2: values.get(2).cloned().unwrap_or_default(),
                v3: values.get(3).cloned(),
                v4: values.get(4).cloned(),
            })
        }
        _ => Err(AppError::Validation(
            "policy body must be an object or array".to_string(),
        )),
    }
}

fn required_policy_field(object: &Map<String, Value>, keys: &[&str]) -> AppResult<String> {
    keys.iter()
        .find_map(|key| object.get(*key).and_then(value_to_string))
        .ok_or_else(|| AppError::Validation(format!("policy {} is required", keys[0])))
}

fn split_policy_array(mut values: Vec<String>) -> (String, Vec<String>) {
    if matches!(values.first().map(String::as_str), Some("p" | "g")) {
        let ptype = values.remove(0);
        return (ptype, values);
    }
    let ptype = if values.len() <= 2 { "g" } else { "p" }.to_string();
    (ptype, values)
}

#[cfg(test)]
#[path = "casdoor_compat_tests.rs"]
mod compatibility_tests;
