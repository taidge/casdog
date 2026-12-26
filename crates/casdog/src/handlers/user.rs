use salvo::oapi::endpoint;
use salvo::oapi::extract::*;
use salvo::prelude::*;

use crate::error::AppError;
use crate::models::{
    CreateUserRequest, PageQuery, UpdateUserRequest, UserListResponse, UserResponse,
};
use crate::services::UserService;

/// List users
#[endpoint(
    tags("Users"),
    parameters(
        ("owner" = Option<String>, Query, description = "Filter by owner/organization"),
        ("cursor" = Option<String>, Query), ("q" = Option<String>, Query),
        ("page_size" = Option<i64>, Query, description = "Page size")
    ),
    responses(
        (status_code = 200, description = "List of users", body = UserListResponse),
        (status_code = 401, description = "Not authenticated")
    )
)]
pub async fn list_users(
    depot: &mut Depot,
    req: &mut Request,
) -> Result<Json<UserListResponse>, AppError> {
    let pool = depot
        .get_typed::<sqlx::PgPool>()
        .map_err(|_| AppError::Internal("Database pool not available".to_string()))?
        .clone();
    let user_service = UserService::new(pool);

    let principal = crate::hoops::authz::Principal::from_depot(depot)?;
    let query = PageQuery::new(req.query("q"), req.query("cursor"), req.query("page_size"))?;
    let owner = req.query::<String>("owner");
    let response = user_service
        .list(
            owner.as_deref(),
            (!principal.admin).then_some(principal.id.as_str()),
            query,
        )
        .await?;
    Ok(Json(response))
}

/// Create a user
#[endpoint(
    tags("Users"),
    request_body(content = CreateUserRequest, description = "User to create"),
    responses(
        (status_code = 200, description = "User created", body = UserResponse),
        (status_code = 400, description = "Invalid input"),
        (status_code = 409, description = "User already exists")
    )
)]
pub async fn create_user(
    depot: &mut Depot,
    req: JsonBody<CreateUserRequest>,
) -> Result<Json<UserResponse>, AppError> {
    let pool = depot
        .get_typed::<sqlx::PgPool>()
        .map_err(|_| AppError::Internal("Database pool not available".to_string()))?
        .clone();
    let user_service = UserService::new(pool);

    let response = user_service.create(req.into_inner()).await?;
    Ok(Json(response))
}

/// Get a user by ID
#[endpoint(
    tags("Users"),
    parameters(
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status_code = 200, description = "User details", body = UserResponse),
        (status_code = 404, description = "User not found")
    )
)]
pub async fn get_user(
    depot: &mut Depot,
    id: PathParam<String>,
) -> Result<Json<UserResponse>, AppError> {
    let pool = depot
        .get_typed::<sqlx::PgPool>()
        .map_err(|_| AppError::Internal("Database pool not available".to_string()))?
        .clone();
    let user_service = UserService::new(pool);

    let response = user_service.get_by_id(&id.into_inner()).await?;
    Ok(Json(response))
}

/// Update a user
#[endpoint(
    tags("Users"),
    parameters(
        ("id" = String, Path, description = "User ID")
    ),
    request_body(content = UpdateUserRequest, description = "User fields to update"),
    responses(
        (status_code = 200, description = "User updated", body = UserResponse),
        (status_code = 404, description = "User not found")
    )
)]
pub async fn update_user(
    depot: &mut Depot,
    id: PathParam<String>,
    req: JsonBody<UpdateUserRequest>,
) -> Result<Json<UserResponse>, AppError> {
    let pool = depot
        .get_typed::<sqlx::PgPool>()
        .map_err(|_| AppError::Internal("Database pool not available".to_string()))?
        .clone();
    let user_service = UserService::new(pool);

    let response = user_service
        .update(&id.into_inner(), req.into_inner())
        .await?;
    Ok(Json(response))
}

/// Delete a user
#[endpoint(
    tags("Users"),
    parameters(
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status_code = 204, description = "User deleted"),
        (status_code = 404, description = "User not found")
    )
)]
pub async fn delete_user(depot: &mut Depot, id: PathParam<String>) -> Result<StatusCode, AppError> {
    let pool = depot
        .get_typed::<sqlx::PgPool>()
        .map_err(|_| AppError::Internal("Database pool not available".to_string()))?
        .clone();
    let user_service = UserService::new(pool);

    user_service.delete(&id.into_inner()).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[endpoint(tags("Users"))]
pub async fn change_access(
    depot: &mut Depot,
    id: PathParam<String>,
    req: JsonBody<crate::models::user::ChangeUserAccess>,
) -> Result<Json<UserResponse>, AppError> {
    let principal = crate::hoops::authz::Principal::from_depot(depot)?;
    if !principal.admin {
        return Err(AppError::Authorization("Administrator required".into()));
    }
    let pool = depot
        .get_typed::<sqlx::PgPool>()
        .map_err(|_| AppError::Internal("Database unavailable".into()))?;
    let target = crate::hoops::authz::stored_object(pool, "users", &id).await?;
    principal.check_owner(&target, "users")?;
    Ok(Json(
        UserService::new(pool.clone())
            .change_access(&id, req.into_inner())
            .await?,
    ))
}
