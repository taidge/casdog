use crate::error::{AppError, AppResult};
use crate::hoops::authz::Principal;
use crate::models::Provider;
use crate::services::parity_resource_service as resources;
use crate::services::social_state_service::proof_hash;
use serde_json::Value;
use std::path::{Component, Path};
/// Tenant-controlled Local providers can choose only directories in the
/// operator-controlled owner namespace, including when reading existing rows.
pub async fn local_storage_root(
    principal: &Principal,
    owner: &str,
    bucket: Option<&str>,
    create: bool,
) -> AppResult<std::path::PathBuf> {
    use std::path::PathBuf;
    let bucket = bucket.filter(|value| !value.trim().is_empty());
    if !principal.global_admin() && principal.owner != owner {
        return Err(AppError::Authorization("Storage owner mismatch".into()));
    }
    resources::identity(owner, "storage")?;
    if owner.contains(['\\', ':']) || matches!(owner, "." | "..") {
        return Err(AppError::Validation("Invalid storage owner".into()));
    }
    let base = PathBuf::from(
        std::env::var_os("CASDOG_LOCAL_STORAGE_ROOT").unwrap_or_else(|| "./uploads".into()),
    );
    if principal.global_admin() && bucket.is_some() {
        let path = PathBuf::from(bucket.unwrap());
        if create {
            tokio::fs::create_dir_all(&path)
                .await
                .map_err(|_| AppError::Internal("Cannot create storage directory".into()))?;
        }
        return tokio::fs::canonicalize(path)
            .await
            .map_err(|_| AppError::NotFound("Storage directory unavailable".into()));
    }
    if create {
        tokio::fs::create_dir_all(&base)
            .await
            .map_err(|_| AppError::Internal("Cannot create local storage root".into()))?;
    }
    let base = tokio::fs::canonicalize(&base)
        .await
        .map_err(|_| AppError::NotFound("Local storage root unavailable".into()))?;
    let namespace = base.join(proof_hash(owner));
    if let Ok(metadata) = tokio::fs::symlink_metadata(&namespace).await {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                return Err(AppError::Authorization(
                    "Storage namespace cannot be a link".into(),
                ));
            }
        }
        if metadata.file_type().is_symlink() {
            return Err(AppError::Authorization(
                "Storage namespace cannot be a link".into(),
            ));
        }
    }
    if create {
        tokio::fs::create_dir_all(&namespace)
            .await
            .map_err(|_| AppError::Internal("Cannot create storage namespace".into()))?;
    }
    let namespace = tokio::fs::canonicalize(namespace)
        .await
        .map_err(|_| AppError::NotFound("Storage namespace unavailable".into()))?;
    if !namespace.starts_with(&base) {
        return Err(AppError::Authorization(
            "Storage namespace escapes root".into(),
        ));
    }
    let Some(bucket) = bucket.filter(|bucket| !bucket.is_empty()) else {
        return Ok(namespace);
    };
    // Reject outside paths before canonicalization, which could otherwise contact
    // an attacker-controlled UNC share on Windows.
    let requested = PathBuf::from(bucket);
    let requested = if requested.is_absolute() {
        requested
    } else {
        std::env::current_dir()
            .map_err(|_| AppError::Internal("Working directory unavailable".into()))?
            .join(requested)
    };
    let normalize = |path: &Path| {
        let value = path
            .components()
            .filter(|part| !matches!(part, Component::CurDir))
            .collect::<PathBuf>();
        #[cfg(windows)]
        {
            let value = value.to_string_lossy().replace('\\', "/");
            value
                .strip_prefix("//?/UNC/")
                .map(|tail| format!("//{tail}"))
                .unwrap_or_else(|| value.strip_prefix("//?/").unwrap_or(&value).to_string())
                .to_ascii_lowercase()
        }
        #[cfg(not(windows))]
        {
            value.to_string_lossy().to_string()
        }
    };
    let requested_text = normalize(&requested);
    let allowed_text = normalize(&namespace);
    if requested_text != allowed_text && !requested_text.starts_with(&format!("{allowed_text}/")) {
        return Err(AppError::Authorization(
            "Local bucket is outside this tenant's storage namespace".into(),
        ));
    }
    let mut existing = PathBuf::from(bucket);
    if existing
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(AppError::Authorization(
            "Storage bucket cannot contain parent traversal".into(),
        ));
    }
    let mut missing = Vec::new();
    let canonical = loop {
        match tokio::fs::canonicalize(&existing).await {
            Ok(path) => break path,
            Err(error) if create && error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(
                    existing
                        .file_name()
                        .ok_or_else(|| AppError::Authorization("Invalid storage bucket".into()))?
                        .to_os_string(),
                );
                if !existing.pop() {
                    return Err(AppError::Authorization(
                        "Storage bucket is outside namespace".into(),
                    ));
                }
            }
            Err(_) => return Err(AppError::NotFound("Storage bucket unavailable".into())),
        }
    };
    if !canonical.starts_with(&namespace) {
        return Err(AppError::Authorization(
            "Local bucket is outside this tenant's storage namespace".into(),
        ));
    }
    let path = missing
        .into_iter()
        .rev()
        .fold(canonical, |path, part| path.join(part));
    if create {
        tokio::fs::create_dir_all(&path)
            .await
            .map_err(|_| AppError::Internal("Cannot create storage bucket".into()))?;
    }
    Ok(path)
}

pub(crate) fn storage_api_endpoint(provider: &Provider) -> AppResult<Option<String>> {
    let Some(raw) = provider.metadata.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > 64 * 1024 {
        return Err(AppError::Validation(
            "Storage metadata exceeds 64 KiB".into(),
        ));
    }
    let metadata: Value = serde_json::from_str(raw)
        .map_err(|_| AppError::Validation("Storage metadata must be a JSON object".into()))?;
    if !metadata.is_object() {
        return Err(AppError::Validation(
            "Storage metadata must be a JSON object".into(),
        ));
    }
    match metadata.get("storageApiEndpoint") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if !value.is_empty() => Ok(Some(value.clone())),
        _ => Err(AppError::Validation(
            "storageApiEndpoint must be a nonempty URL string".into(),
        )),
    }
}

/// Validate saved cloud credentials and transport configuration atomically with
/// Provider CRUD, without opening connections to tenant-configured endpoints.
pub fn validate_storage_configuration(provider: &Provider) -> AppResult<()> {
    use crate::services::providers::{
        azure_storage::AzureBlobStorageProvider, cloud_public_configuration,
        gcs_storage::GoogleCloudStorageProvider,
    };
    if !provider.category.eq_ignore_ascii_case("Storage") {
        return Ok(());
    }
    let kind = provider.provider_type.to_ascii_lowercase();
    if !matches!(kind.as_str(), "azure blob" | "google cloud storage") {
        return Ok(());
    }
    let (public, _) = cloud_public_configuration(provider)?;
    let api = storage_api_endpoint(provider)?;
    let bucket = provider.bucket.clone().unwrap_or_default();
    if kind == "azure blob" {
        let storage = AzureBlobStorageProvider::new(
            provider.client_id.clone().unwrap_or_default(),
            provider.client_secret.clone().unwrap_or_default(),
            bucket,
            public,
        )?;
        if let Some(api) = api {
            storage.with_api_endpoint(api)?;
        }
    } else {
        let storage = GoogleCloudStorageProvider::new(
            provider.client_secret.clone().unwrap_or_default(),
            bucket,
            public,
        )?;
        if let Some(api) = api {
            storage.with_api_endpoint(api)?;
        }
    }
    Ok(())
}

/// Apply upstream's Domain.path and PathPrefix once, at creation. Reads always
/// use the saved key, so subsequent provider configuration changes cannot move
/// an existing object or double-prefix a download/delete request.
pub fn storage_object_key(provider: Option<&Provider>, key: &str) -> AppResult<String> {
    use crate::services::providers::storage_provider::{
        cloud_public_configuration, validate_object_key,
    };
    validate_object_key(key)?;
    let Some(provider) = provider.filter(|p| {
        p.provider_type.eq_ignore_ascii_case("Azure Blob")
            || p.provider_type.eq_ignore_ascii_case("Google Cloud Storage")
    }) else {
        return Ok(key.into());
    };
    let (_, prefix) = cloud_public_configuration(provider)?;
    let key = if prefix.is_empty() {
        key.into()
    } else {
        format!("{prefix}/{key}")
    };
    validate_object_key(&key)?;
    Ok(key)
}

pub async fn storage_for_owner(
    principal: &Principal,
    owner: &str,
    provider: Option<&Provider>,
    create: bool,
) -> AppResult<(
    Box<dyn crate::services::providers::StorageProvider>,
    Option<std::path::PathBuf>,
)> {
    if provider.is_some_and(|provider| provider.owner != owner)
        || (!principal.global_admin() && principal.owner != owner)
    {
        return Err(AppError::Authorization(
            "Storage provider owner mismatch".into(),
        ));
    }
    let kind = provider
        .map(|provider| provider.provider_type.as_str())
        .unwrap_or("local");
    if kind.eq_ignore_ascii_case("local") || kind.eq_ignore_ascii_case("Local File System") {
        let root = local_storage_root(
            principal,
            owner,
            provider.and_then(|provider| provider.bucket.as_deref()),
            create,
        )
        .await?;
        let storage = crate::services::providers::get_storage_provider(
            "local",
            "",
            "",
            "",
            root.to_str()
                .ok_or_else(|| AppError::Config("Storage path must be UTF-8".into()))?,
            "",
        )?;
        return Ok((storage, Some(root)));
    }
    let provider = provider.ok_or_else(|| AppError::Config("Storage provider required".into()))?;
    if !provider.category.eq_ignore_ascii_case("Storage") {
        return Err(AppError::Validation(
            "Provider is not a storage provider".into(),
        ));
    }
    let bucket = provider.bucket.as_deref().unwrap_or("");
    let region = provider.region_id.as_deref().unwrap_or("");
    let endpoint = provider.endpoint.as_deref().unwrap_or("");
    let kind = kind.to_ascii_lowercase();
    if kind == "azure blob" || kind == "google cloud storage" {
        use crate::services::providers::{
            azure_storage::AzureBlobStorageProvider, cloud_public_configuration,
            gcs_storage::GoogleCloudStorageProvider,
        };
        let (public, _) = cloud_public_configuration(provider)?;
        let api = storage_api_endpoint(provider)?;
        if kind == "azure blob" {
            let mut storage = AzureBlobStorageProvider::new(
                provider.client_id.clone().unwrap_or_default(),
                provider.client_secret.clone().unwrap_or_default(),
                bucket.into(),
                public,
            )?;
            if let Some(api) = api {
                storage = storage.with_api_endpoint(api)?;
            }
            let client = crate::services::system_gap_service::client(
                &storage.base_url()?,
                principal.global_admin(),
            )
            .await?;
            return Ok((Box::new(storage.with_client(client)), None));
        }
        let mut storage = GoogleCloudStorageProvider::new(
            provider.client_secret.clone().unwrap_or_default(),
            bucket.into(),
            public,
        )?;
        if let Some(api) = api {
            storage = storage.with_api_endpoint(api)?;
        }
        // Check both origins before either request can disclose a bearer token
        // or signed assertion. Redirects remain disabled in the pinned clients.
        let client = crate::services::system_gap_service::client(
            &storage.base_url()?,
            principal.global_admin(),
        )
        .await?;
        let token_client = crate::services::system_gap_service::client(
            &storage.token_url()?,
            principal.global_admin(),
        )
        .await?;
        return Ok((Box::new(storage.with_clients(client, token_client)), None));
    }
    if !matches!(kind.as_str(), "s3" | "aws s3" | "minio") {
        return Err(AppError::Config("Unsupported storage provider type".into()));
    }
    let storage = crate::services::providers::s3_storage::S3StorageProvider::new(
        provider.client_id.as_deref().unwrap_or("").into(),
        provider.client_secret.as_deref().unwrap_or("").into(),
        region.into(),
        bucket.into(),
        endpoint.into(),
    );
    // Validate and pin the exact origin used by the provider's object requests.
    let client =
        crate::services::system_gap_service::client(&storage.base_url()?, principal.global_admin())
            .await?;
    let storage = storage.with_client(client);
    Ok((Box::new(storage), None))
}

#[derive(sqlx::FromRow)]
struct ObjectJob {
    id: String,
    owner: String,
    provider_id: Option<String>,
    destination: String,
    object_key: String,
    operator_scope: bool,
    attempts: i32,
}

fn destination(provider: Option<&Provider>) -> String {
    let root = std::env::var("CASDOG_LOCAL_STORAGE_ROOT").unwrap_or_else(|_| "./uploads".into());
    let remote = provider.map(|p| {
        (
            &p.id,
            &p.provider_type,
            &p.endpoint,
            &p.region_id,
            &p.bucket,
            storage_api_endpoint(p).ok().flatten(),
            &p.client_id,
        )
    });
    proof_hash(&serde_json::json!([root, remote]).to_string())
}

/// Reserve a random key before contacting storage. Abandoned uploads are
/// reclaimed even if the process dies before publishing their metadata.
pub async fn reserve_upload(
    pool: &sqlx::PgPool,
    actor: &Principal,
    owner: &str,
    provider: Option<&Provider>,
    key: &str,
) -> AppResult<String> {
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO managed_objects(id,owner,provider_id,destination,object_key,operator_scope,state,next_attempt_at)
        VALUES($1,$2,$3,$4,$5,$6,'uploading',now()+interval '1 hour')")
        .bind(&id).bind(owner).bind(provider.map(|p|&p.id)).bind(destination(provider)).bind(key).bind(actor.global_admin()).execute(pool).await?;
    Ok(id)
}

pub async fn publish_upload(conn: &mut sqlx::PgConnection, id: &str) -> AppResult<()> {
    let updated=sqlx::query("UPDATE managed_objects m SET state='live',next_attempt_at=NULL FROM resources r
        WHERE m.id=$1 AND r.id=m.id AND r.name=m.object_key AND r.owner=m.owner AND m.state='uploading'")
        .bind(id).execute(conn).await?;
    if updated.rows_affected() != 1 {
        return Err(AppError::Conflict("Upload reservation expired".into()));
    }
    Ok(())
}

async fn remove_object(pool: &sqlx::PgPool, job: &ObjectJob) -> AppResult<()> {
    let provider = if let Some(id) = &job.provider_id {
        Some(
            sqlx::query_as::<_, Provider>(
                "SELECT * FROM providers WHERE id=$1 AND owner=$2 AND category='Storage'",
            )
            .bind(id)
            .bind(&job.owner)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::Conflict("Storage provider unavailable".into()))?,
        )
    } else {
        None
    };
    if destination(provider.as_ref()) != job.destination {
        return Err(AppError::Conflict("Storage location changed".into()));
    }
    let actor = Principal {
        id: String::new(),
        name: String::new(),
        application_identity: false,
        admin: job.operator_scope,
        owner: if job.operator_scope {
            "built-in".into()
        } else {
            job.owner.clone()
        },
    };
    let (storage, _) = storage_for_owner(&actor, &job.owner, provider.as_ref(), false).await?;
    storage.delete(&job.object_key).await
}

pub async fn cleanup(pool: &sqlx::PgPool) -> AppResult<()> {
    for _ in 0..16 {
        let Some(job)=sqlx::query_as::<_,ObjectJob>("UPDATE managed_objects SET state='deleting',
            attempts=attempts+1,next_attempt_at=now()+interval '2 minutes'
            WHERE id=(SELECT id FROM managed_objects WHERE next_attempt_at<=now() ORDER BY next_attempt_at,id LIMIT 1 FOR UPDATE SKIP LOCKED)
            RETURNING *").fetch_optional(pool).await? else{break};
        match tokio::time::timeout(
            std::time::Duration::from_secs(30),
            remove_object(pool, &job),
        )
        .await
        {
            Ok(Ok(())) | Ok(Err(AppError::NotFound(_))) => {
                sqlx::query("DELETE FROM managed_objects WHERE id=$1 AND attempts=$2")
                    .bind(&job.id)
                    .bind(job.attempts)
                    .execute(pool)
                    .await?;
            }
            outcome => {
                let reason = match outcome {
                    Err(_) => "Storage timeout",
                    Ok(Err(AppError::Conflict(_))) => "Storage location unavailable or changed",
                    _ => "Object deletion failed",
                };
                sqlx::query("UPDATE managed_objects SET last_error=$3,next_attempt_at=now()+make_interval(secs=>least(3600,5*(1<<least(attempts,10)))) WHERE id=$1 AND attempts=$2")
                    .bind(&job.id).bind(job.attempts).bind(reason).execute(pool).await?;
            }
        }
    }
    Ok(())
}
