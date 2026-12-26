use super::storage_service::*;
use crate::error::{AppError, AppResult};
use crate::hoops::authz::Principal;
use crate::models::{Provider, Resource};
use crate::services::parity_resource_service::{self as resources, Kind, text};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::path::Path;
const PREVIEW_LIMIT: usize = 2 * 1024 * 1024;
/// Upload the immutable raw object before publishing its session-scoped resource.
/// A database failure removes the unreferenced object, leaving the previous version readable.
pub async fn upload_transcript(
    pool: &PgPool,
    principal: &Principal,
    entry_id: &str,
    provider_name: &str,
    filename: &str,
    bytes: &[u8],
) -> AppResult<Value> {
    let (owner, name) = entry_id
        .split_once('/')
        .ok_or_else(|| AppError::Validation("entryId must be owner/name".into()))?;
    resources::authorize(principal, owner)?;
    resources::identity(owner, name)?;
    let entry = resources::get(pool, Kind::Entry, owner, name)
        .await?
        .ok_or_else(|| AppError::NotFound("Entry not found".into()))?;
    if text(&entry, "type") != "session" {
        return Err(AppError::Validation("Entry is not a session".into()));
    }
    let payload: Value = serde_json::from_str(text(&entry, "message"))
        .map_err(|_| AppError::Validation("Invalid OpenClaw payload".into()))?;
    let session = text(&payload, "sessionId");
    if session.is_empty() {
        return Err(AppError::Validation("Session ID missing".into()));
    }
    if bytes.len() > 32 * 1024 * 1024 {
        return Err(AppError::Validation(
            "Transcript upload exceeds 32 MiB".into(),
        ));
    }
    std::str::from_utf8(bytes)
        .map_err(|_| AppError::Validation("Transcript must contain UTF-8 JSONL text".into()))?;
    let (provider_owner, provider_name) = provider_name
        .split_once('/')
        .unwrap_or((owner, provider_name));
    if provider_owner != owner {
        return Err(AppError::Authorization(
            "Storage provider belongs to another organization".into(),
        ));
    }
    let provider: Provider =
        sqlx::query_as("SELECT * FROM providers WHERE owner=$1 AND name=$2 AND category='Storage'")
            .bind(owner)
            .bind(provider_name)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::NotFound("Storage provider not found".into()))?;
    let (storage, _) = storage_for_owner(principal, owner, Some(&provider), true).await?;
    use md5::{Digest, Md5};
    let group = hex::encode(Md5::digest(format!(
        "{owner}|{}|{session}",
        text(&entry, "provider")
    )));
    let parent = format!("openclaw/{group}");
    let object_key = storage_object_key(
        Some(&provider),
        &format!("openclaw/{group}/{}.jsonl", uuid::Uuid::new_v4()),
    )?;
    let id = reserve_upload(pool, principal, owner, Some(&provider), &object_key).await?;
    let url = storage
        .upload(&object_key, bytes, "application/jsonl")
        .await?;
    let filename = Path::new(filename)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("transcript.jsonl");
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO resources(id,owner,name,user_id,provider,application,tag,parent,file_name,file_type,file_format,file_size,url,description) VALUES($1,$2,$3,$4,$5,$6,'openclawTranscript',$7,$8,'application/jsonl','.jsonl',$9,$10,'OpenClaw raw session transcript')")
        .bind(&id).bind(owner).bind(&object_key).bind(&principal.id).bind(provider_name)
        .bind(text(&entry,"application")).bind(&parent).bind(filename).bind(bytes.len() as i64).bind(&url).execute(&mut *tx).await?;
    publish_upload(&mut tx, &id).await?;
    tx.commit().await?;
    Ok(
        json!({"id":id,"name":filename,"url":url,"size":bytes.len(),"file_type":"application/jsonl"}),
    )
}

pub async fn transcript(
    pool: &PgPool,
    principal: &Principal,
    owner: &str,
    name: &str,
) -> AppResult<Value> {
    resources::authorize(principal, owner)?;
    let entry = resources::get(pool, Kind::Entry, owner, name)
        .await?
        .ok_or_else(|| AppError::NotFound("Entry not found".into()))?;
    if text(&entry, "type") != "session" {
        return Err(AppError::Validation("Entry is not a session".into()));
    }
    let payload: Value = serde_json::from_str(text(&entry, "message"))
        .map_err(|_| AppError::Validation("Invalid OpenClaw payload".into()))?;
    let session = text(&payload, "sessionId");
    if session.is_empty() {
        return Err(AppError::Validation("Session ID missing".into()));
    }
    use md5::{Digest, Md5};
    let parent = format!(
        "openclaw/{}",
        hex::encode(Md5::digest(
            format!("{owner}|{}|{session}", text(&entry, "provider")).as_bytes()
        ))
    );
    let resource: Resource = sqlx::query_as("SELECT resources.*,user_id AS \"user\" FROM resources WHERE owner=$1 AND tag='openclawTranscript' AND parent=$2 ORDER BY created_at DESC LIMIT 1")
        .bind(owner).bind(parent).fetch_optional(pool).await?.ok_or_else(||AppError::NotFound("Raw transcript not found".into()))?;
    let provider: Provider =
        sqlx::query_as("SELECT * FROM providers WHERE owner=$1 AND name=$2 AND category='Storage'")
            .bind(owner)
            .bind(resource.provider.as_deref().unwrap_or_default())
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::NotFound("Transcript storage provider not found".into()))?;
    let (storage, _) = storage_for_owner(principal, owner, Some(&provider), false).await?;
    let preview = storage.preview(&resource.name, PREVIEW_LIMIT).await?;
    let bytes = preview.bytes;
    let loaded = bytes.len();
    let filename = Path::new(&resource.file_name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("transcript.jsonl");
    Ok(
        json!({"fileName":filename,"fileSize":preview.size,"loadedSize":loaded,"truncated":preview.truncated,"content":String::from_utf8_lossy(&bytes)}),
    )
}
