use crate::error::{AppError, AppResult};
use crate::hoops::authz::Principal;
use crate::services::parity_resource_service::{self as resources, Kind, text};
use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::collections::HashSet;
const PREVIEW_LIMIT: usize = 2 * 1024 * 1024;
fn rpc_result(bytes: &[u8], id: i64, event_stream: bool) -> AppResult<Value> {
    let messages: Vec<Value> = if event_stream {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| AppError::Validation("Invalid MCP UTF-8".into()))?;
        text.replace("\r\n", "\n")
            .split("\n\n")
            .filter_map(|event| {
                let data = event
                    .lines()
                    .filter_map(|line| line.strip_prefix("data:").map(str::trim_start))
                    .collect::<Vec<_>>()
                    .join("\n");
                (!data.is_empty()).then(|| serde_json::from_str(&data))
            })
            .collect::<Result<_, _>>()
            .map_err(|_| AppError::Validation("Invalid MCP event stream".into()))?
    } else {
        vec![
            serde_json::from_slice(bytes)
                .map_err(|_| AppError::Validation("Invalid MCP JSON".into()))?,
        ]
    };
    let message = messages
        .into_iter()
        .find(|message| message["id"].as_i64() == Some(id))
        .ok_or_else(|| AppError::Validation("MCP response ID mismatch".into()))?;
    if message["jsonrpc"] != "2.0" || message.get("error").is_some() {
        return Err(AppError::Validation("MCP request failed".into()));
    }
    message
        .get("result")
        .cloned()
        .ok_or_else(|| AppError::Validation("MCP result missing".into()))
}
async fn mcp_request(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    session: Option<&str>,
    version: Option<&str>,
    body: Value,
    id: Option<i64>,
) -> AppResult<(Value, Option<String>)> {
    let mut request = client
        .post(url)
        .header("Accept", "application/json, text/event-stream")
        .json(&body);
    if !token.is_empty() {
        request = request.bearer_auth(token);
    }
    if let Some(session) = session {
        request = request.header("Mcp-Session-Id", session);
    }
    if let Some(version) = version {
        request = request.header("MCP-Protocol-Version", version);
    }
    let mut response = request
        .send()
        .await
        .map_err(|_| AppError::Validation("MCP server unavailable".into()))?;
    if !response.status().is_success() {
        return Err(AppError::Validation(format!(
            "MCP server returned HTTP {}",
            response.status().as_u16()
        )));
    }
    let session = response
        .headers()
        .get("mcp-session-id")
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned);
    if id.is_none() {
        return Ok((Value::Null, session));
    }
    let sse = response
        .headers()
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.starts_with("text/event-stream"));
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| AppError::Validation("MCP response interrupted".into()))?
    {
        if bytes.len() + chunk.len() > PREVIEW_LIMIT {
            return Err(AppError::Validation("MCP response exceeds 2 MiB".into()));
        }
        bytes.extend_from_slice(&chunk);
        if sse && rpc_result(&bytes, id.unwrap(), true).is_ok() {
            break;
        }
    }
    Ok((rpc_result(&bytes, id.unwrap(), sse)?, session))
}
pub async fn sync_mcp(
    pool: &PgPool,
    principal: &Principal,
    owner: &str,
    name: &str,
    clear: bool,
) -> AppResult<Value> {
    resources::authorize(principal, owner)?;
    let old = resources::get(pool, Kind::Server, owner, name)
        .await?
        .ok_or_else(|| AppError::NotFound("Server not found".into()))?;
    let mut document = old.clone();
    let mut tools = Vec::new();
    if !clear {
        let url = text(&old, "url");
        let parsed =
            reqwest::Url::parse(url).map_err(|_| AppError::Validation("Invalid MCP URL".into()))?;
        let client =
            crate::services::system_gap_service::client(&parsed, principal.global_admin()).await?;
        let token = text(&old, "token");
        let (init,session)=mcp_request(&client,url,token,None,None,json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"casdog","version":env!("CARGO_PKG_VERSION")}}}),Some(1)).await?;
        let version = text(&init, "protocolVersion");
        if !["2025-06-18", "2025-03-26"].contains(&version)
            || !init["capabilities"].get("tools").is_some()
        {
            return Err(AppError::Validation(
                "MCP server does not negotiate supported tools capability".into(),
            ));
        }
        mcp_request(
            &client,
            url,
            token,
            session.as_deref(),
            Some(version),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            None,
        )
        .await?;
        let mut cursor = None::<String>;
        let mut seen = HashSet::new();
        for page in 0..20 {
            let result=mcp_request(&client,url,token,session.as_deref(),Some(version),json!({"jsonrpc":"2.0","id":page+2,"method":"tools/list","params":cursor.as_ref().map(|cursor|json!({"cursor":cursor})).unwrap_or_else(||json!({}))}),Some(page+2)).await?.0;
            let entries = result["tools"]
                .as_array()
                .ok_or_else(|| AppError::Validation("MCP tools must be an array".into()))?;
            for tool in entries {
                let name = text(tool, "name");
                if name.is_empty()
                    || !seen.insert(name.to_string())
                    || !tool["inputSchema"].is_object()
                    || tools.len() >= 5000
                {
                    return Err(AppError::Validation(
                        "Invalid or excessive MCP tools".into(),
                    ));
                }
                let mut tool = tool.clone();
                tool["isAllowed"] = json!(
                    old["tools"]
                        .as_array()
                        .and_then(|list| list.iter().find(|old| text(old, "name") == name))
                        .and_then(|old| old["isAllowed"].as_bool())
                        .unwrap_or(true)
                );
                tools.push(tool);
            }
            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(str::to_string);
            if cursor.is_none() {
                break;
            }
            if page == 19 {
                return Err(AppError::Validation(
                    "MCP tool pagination exceeds limit".into(),
                ));
            }
        }
    }
    document["tools"] = json!(tools);
    document["updatedTime"] = json!(Utc::now().to_rfc3339());
    let changed=sqlx::query("UPDATE casdoor_objects SET document=$4,updated_at=clock_timestamp() WHERE kind='server' AND owner=$1 AND name=$2 AND document=$3")
        .bind(owner).bind(name).bind(&old).bind(document).execute(pool).await?.rows_affected();
    if changed != 1 {
        return Err(AppError::Conflict(
            "Server changed during synchronization; retry".into(),
        ));
    }
    Ok(json!({"status":"ok","data":true}))
}
