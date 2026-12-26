use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::error::{AppError, AppResult};

// ---------------------------------------------------------------------------
// Webhook payload
// ---------------------------------------------------------------------------

/// Payload sent to webhook endpoints when entity changes occur.
///
#[derive(Debug, Serialize, serde::Deserialize, Clone)]
pub struct WebhookPayload {
    /// Fully-qualified event name, e.g. "user.created", "update-user".
    pub event: String,
    /// Short verb: "create", "update", "delete".
    pub action: String,
    /// Kind of entity: "user", "organization", "application", etc.
    pub entity_type: String,
    /// Primary key of the affected entity.
    pub entity_id: String,
    /// Human-readable name of the affected entity.
    pub entity_name: String,
    /// Owner (typically the organization) of the affected entity.
    pub owner: String,
    /// ISO-8601 / RFC-3339 timestamp of when the event occurred.
    pub timestamp: String,
    /// The entity data itself (serialized to JSON value).
    pub data: serde_json::Value,
}

// ---------------------------------------------------------------------------
// Internal row type for the query result
// ---------------------------------------------------------------------------

/// Subset of columns fetched from the `webhooks` table that the executor
/// needs in order to deliver a notification.
#[derive(Debug, sqlx::FromRow)]
struct WebhookInfo {
    allow_private: bool,
    url: String,
    method: String,
    content_type: String,
    headers: Option<String>, // JSON — either `["H: V", ...]` or `[{"name":"H","value":"V"}, ...]`
}

// ---------------------------------------------------------------------------
// Header helper
// ---------------------------------------------------------------------------

/// Casdoor-style header object (name/value pair stored in webhook JSON).
#[derive(Debug, serde::Deserialize)]
struct HeaderEntry {
    name: String,
    value: String,
}

/// Parse the `headers` JSON column into a vec of (name, value) pairs.
///
/// Supports two formats that the CRUD layer may produce:
///   1. Array of `{"name": "...", "value": "..."}` objects (Casdoor-compatible).
///   2. Array of plain strings such as `"X-Custom: foobar"` (simple format).
fn parse_headers(raw: &str) -> Vec<(String, String)> {
    // Try structured format first.
    if let Ok(entries) = serde_json::from_str::<Vec<HeaderEntry>>(raw) {
        return entries.into_iter().map(|h| (h.name, h.value)).collect();
    }

    // Fall back to plain string array ("Name: Value").
    if let Ok(strings) = serde_json::from_str::<Vec<String>>(raw) {
        return strings
            .into_iter()
            .filter_map(|s| {
                let mut parts = s.splitn(2, ':');
                let key = parts.next()?.trim().to_string();
                let val = parts.next().unwrap_or("").trim().to_string();
                if key.is_empty() {
                    None
                } else {
                    Some((key, val))
                }
            })
            .collect();
    }

    Vec::new()
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 (no extra crate — mirrors password_service.rs approach)
// ---------------------------------------------------------------------------

/// Compute HMAC-SHA256 and return the hex-encoded digest.
///
/// Uses the standard two-pass Sha256 construction so we don't need the `hmac`
/// crate as a direct dependency (it is already pulled in transitively but not
/// re-exported).
fn compute_hmac_sha256(key: &[u8], data: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;

    // Normalise key to exactly BLOCK_SIZE bytes.
    let mut key_padded = vec![0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hash = Sha256::digest(key);
        key_padded[..hash.len()].copy_from_slice(&hash);
    } else {
        key_padded[..key.len()].copy_from_slice(key);
    }

    // Inner and outer pads.
    let mut ipad = vec![0x36u8; BLOCK_SIZE];
    let mut opad = vec![0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_padded[i];
        opad[i] ^= key_padded[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let outer_hash = outer.finalize();

    hex::encode(outer_hash)
}

// ---------------------------------------------------------------------------
// WebhookExecutor
// ---------------------------------------------------------------------------

/// Delivers committed outbox rows. Receivers deduplicate using X-Webhook-Id.
pub struct WebhookExecutor;

impl WebhookExecutor {
    // -------------------------------------------------------------------
    pub async fn run_once(pool: &PgPool) -> AppResult<usize> {
        let ids:Vec<String>=sqlx::query_scalar(
            "SELECT id FROM webhook_events WHERE next_attempt_at<=now() ORDER BY next_attempt_at,id LIMIT 32"
        ).fetch_all(pool).await?;
        let mut count = 0;
        for id in ids {
            match Self::deliver(pool, &id, false).await {
                Ok(_) => count += 1,
                Err(AppError::Conflict(_)) => {}
                Err(err) => tracing::warn!(%id,%err,"Webhook delivery failed"),
            }
        }
        Ok(count)
    }
    pub async fn replay_event(pool: &PgPool, event_id: &str) -> AppResult<serde_json::Value> {
        Self::deliver(pool, event_id, true).await
    }
    async fn deliver(pool: &PgPool, event_id: &str, manual: bool) -> AppResult<serde_json::Value> {
        let event: serde_json::Value =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM webhook_events t WHERE id=$1")
                .bind(event_id)
                .fetch_optional(pool)
                .await?
                .ok_or_else(|| AppError::NotFound("Webhook event not found".into()))?;
        let attempt:i32=sqlx::query_scalar("UPDATE webhook_events SET state='Retrying',attempts=attempts+1,updated_at=now(),next_attempt_at=now()+interval '2 minutes'
            WHERE id=$1 AND ($2 OR next_attempt_at<=now()) AND (state<>'Retrying' OR updated_at<=now()-interval '2 minutes') RETURNING attempts")
            .bind(event_id).bind(manual).fetch_optional(pool).await?.ok_or_else(||AppError::Conflict("Event is not due or already claimed".into()))?;
        let send = async {
            let webhook:WebhookInfo=sqlx::query_as("SELECT url,method,content_type,headers,coalesce(url=approved_private_url,false) AS allow_private FROM webhooks WHERE id=$1 AND owner=$2 AND organization=$3 AND is_enabled")
                .bind(event["webhook_id"].as_str()).bind(event["owner"].as_str()).bind(event["organization"].as_str())
                .fetch_optional(pool).await.map_err(|_|"Cannot read webhook")?.ok_or("Webhook disabled or no longer in scope")?;
            let payload: WebhookPayload = serde_json::from_value(event["payload"].clone())
                .map_err(|_| "Invalid persisted payload")?;
            if event["organization"] != payload.owner {
                return Err("Organization changed".to_string());
            }
            let url = reqwest::Url::parse(&webhook.url).map_err(|_| "Invalid webhook URL")?;
            let client = super::system_gap_service::client(&url, webhook.allow_private)
                .await
                .map_err(|_| "Webhook destination unavailable")?;
            Self::send_webhook(&client, &webhook, &payload, event_id).await
        };
        let (state, status, response, error) = match send.await {
            Ok((status, body)) if (200..300).contains(&status) => {
                ("Success", Some(i32::from(status)), Some(body), None)
            }
            Ok((status, body)) => (
                "Failed",
                Some(i32::from(status)),
                Some(body),
                Some(format!("Webhook returned HTTP {status}")),
            ),
            Err(error) => ("Failed", None, None, Some(error)),
        };
        sqlx::query_scalar("UPDATE webhook_events SET state=$2,status_code=$3,response_body=$4,error_text=$5,updated_at=NOW(),
            next_attempt_at=CASE WHEN $2='Failed' AND attempts<6 THEN NOW()+make_interval(secs=>5*(1<<attempts)) END
            WHERE id=$1 AND attempts=$6 AND state='Retrying' RETURNING to_jsonb(webhook_events)")
            .bind(event_id).bind(state).bind(status).bind(response).bind(error).bind(attempt).fetch_one(pool).await.map_err(AppError::from)
    }

    // -------------------------------------------------------------------
    // HTTP delivery
    // -------------------------------------------------------------------

    /// Deliver the payload to a single webhook endpoint.
    ///
    /// Returns the HTTP status code on success, or a human-readable error
    /// string on failure.
    async fn send_webhook(
        client: &reqwest::Client,
        webhook: &WebhookInfo,
        payload: &WebhookPayload,
        event_id: &str,
    ) -> Result<(u16, String), String> {
        let body =
            serde_json::to_string(payload).map_err(|e| format!("Serialization error: {}", e))?;

        // Use the method from the webhook config (default POST).
        let method = match webhook.method.to_uppercase().as_str() {
            "GET" => reqwest::Method::GET,
            "PUT" => reqwest::Method::PUT,
            "PATCH" => reqwest::Method::PATCH,
            _ => reqwest::Method::POST,
        };

        let mut request = client
            .request(method, &webhook.url)
            .header("Content-Type", &webhook.content_type)
            .header("X-Webhook-Id", event_id);

        // HMAC-SHA256 signature.
        //
        // Custom headers may include a "secret" that the receiver can use to
        // verify authenticity.  We also compute an X-Webhook-Signature header
        // when a header named "secret" is present.
        let custom_headers = webhook
            .headers
            .as_deref()
            .map(parse_headers)
            .unwrap_or_default();

        let mut secret_value: Option<String> = None;

        for (key, value) in &custom_headers {
            if key.eq_ignore_ascii_case("secret") {
                secret_value = Some(value.clone());
                // Don't forward the "secret" pseudo-header to the remote server.
                continue;
            }
            request = request.header(key.as_str(), value.as_str());
        }

        if let Some(ref secret) = secret_value {
            if !secret.is_empty() {
                let signature = compute_hmac_sha256(secret.as_bytes(), body.as_bytes());
                request = request.header("X-Webhook-Signature", format!("sha256={}", signature));
            }
        }

        let mut response = request
            .body(body)
            .send()
            .await
            .map_err(|e| format!("Request error: {}", e))?;

        let status = response.status().as_u16();

        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "Cannot read webhook response".to_string())?
        {
            let available = 65536usize.saturating_sub(bytes.len());
            bytes.extend_from_slice(&chunk[..chunk.len().min(available)]);
            if bytes.len() >= 65536 {
                break;
            }
        }
        Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_hmac_sha256() {
        // Known test vector: HMAC-SHA256("key", "The quick brown fox jumps over the lazy dog")
        let result = compute_hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(
            result,
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[test]
    fn test_compute_hmac_sha256_empty() {
        // HMAC-SHA256("", "")
        let result = compute_hmac_sha256(b"", b"");
        assert_eq!(
            result,
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
        );
    }

    #[test]
    fn test_parse_headers_structured() {
        let json =
            r#"[{"name":"Authorization","value":"Bearer abc"},{"name":"X-Custom","value":"val"}]"#;
        let headers = parse_headers(json);
        assert_eq!(headers.len(), 2);
        assert_eq!(
            headers[0],
            ("Authorization".to_string(), "Bearer abc".to_string())
        );
        assert_eq!(headers[1], ("X-Custom".to_string(), "val".to_string()));
    }

    #[test]
    fn test_parse_headers_plain_strings() {
        let json = r#"["Authorization: Bearer abc","X-Custom: val"]"#;
        let headers = parse_headers(json);
        assert_eq!(headers.len(), 2);
        assert_eq!(
            headers[0],
            ("Authorization".to_string(), "Bearer abc".to_string())
        );
        assert_eq!(headers[1], ("X-Custom".to_string(), "val".to_string()));
    }

    #[test]
    fn test_parse_headers_empty() {
        let headers = parse_headers("[]");
        assert!(headers.is_empty());
    }

    #[test]
    fn test_parse_headers_invalid() {
        let headers = parse_headers("not json at all");
        assert!(headers.is_empty());
    }
}
