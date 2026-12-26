//! MySQL/MariaDB source transactions. IAM reconciliation remains in the shared
//! executor and its PostgreSQL durable operation log.
use crate::{
    error::{AppError, AppResult},
    models::{Syncer, TableColumn},
};
use mysql_async::{
    Conn, IsolationLevel, OptsBuilder, Params, Row, SslOpts, TxOpts, Value as MysqlValue,
    prelude::Queryable,
};
use serde_json::{Map, Value};
use sqlx::PgConnection;
use std::collections::{BTreeMap, HashMap, HashSet};

fn invalid(message: &str) -> AppError {
    AppError::Validation(message.into())
}
fn unavailable() -> AppError {
    AppError::Internal(
        "External MySQL operation failed; no credentials or server response are exposed".into(),
    )
}
pub fn is_mysql(s: &Syncer) -> bool {
    matches!(s.source(), Ok(crate::models::syncer::Source::MySql))
}
fn ident(value: &str) -> AppResult<String> {
    if value.is_empty()
        || value.len() > 64
        || !value.bytes().enumerate().all(|(i, c)| {
            if i == 0 {
                c.is_ascii_alphabetic() || c == b'_'
            } else {
                c.is_ascii_alphanumeric() || c == b'_'
            }
        })
    {
        return Err(invalid(
            "MySQL identifiers must be simple names of at most 64 bytes",
        ));
    }
    Ok(format!("`{value}`"))
}
fn table(s: &Syncer, raw: &str) -> AppResult<(String, String)> {
    let database = s
        .database
        .as_deref()
        .ok_or_else(|| invalid("MySQL database required"))?;
    ident(database)?;
    let parts = raw.split('.').collect::<Vec<_>>();
    let name = match parts.as_slice() {
        [name] => *name,
        [db, name] if *db == database => *name,
        _ => {
            return Err(invalid(
                "MySQL table must belong to the configured source database",
            ));
        }
    };
    Ok((
        name.into(),
        format!("{}.{}", ident(database)?, ident(name)?),
    ))
}
fn ssl(s: &Syncer) -> AppResult<Option<SslOpts>> {
    match s
        .ssl_mode
        .as_deref()
        .unwrap_or("verify-full")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "verify-full" | "verify-identity" => Ok(Some(SslOpts::default())),
        "verify-ca" => Ok(Some(
            SslOpts::default().with_danger_skip_domain_validation(true),
        )),
        "require" | "required" => Ok(Some(
            SslOpts::default()
                .with_danger_accept_invalid_certs(true)
                .with_danger_skip_domain_validation(true),
        )),
        "disable" | "disabled" => Ok(None),
        _ => Err(invalid(
            "MySQL SSL mode must be disable, require, verify-ca or verify-full; the default verifies the server identity",
        )),
    }
}
pub fn validate(s: &Syncer) -> AppResult<()> {
    if !is_mysql(s) {
        return Err(invalid("Unsupported MySQL source type"));
    }
    ssl(s)?;
    let columns: Vec<TableColumn> =
        serde_json::from_str(s.table_columns.as_deref().unwrap_or_default())
            .map_err(|_| invalid("MySQL field mappings required"))?;
    fields(&columns)?;
    table(s, s.table_name.as_deref().unwrap_or_default())?;
    if let Some(raw) = s.affiliation_table.as_deref().filter(|v| !v.is_empty()) {
        table(s, raw)?;
    }
    if !(1..=65535).contains(&s.port)
        || s.host.is_empty()
        || s.host.len() > 253
        || s.host.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '@' | '?' | '#')
        })
    {
        return Err(invalid("Invalid MySQL host or port"));
    }
    Ok(())
}

struct Access {
    generation: Option<String>,
}
impl Access {
    async fn new(local: &mut PgConnection, s: &Syncer) -> AppResult<Self> {
        Ok(Self {
            generation: super::syncer_network_service::network_binding_conn(local, s).await?,
        })
    }
    async fn check(&self, local: &mut PgConnection, s: &Syncer) -> AppResult<()> {
        if self.generation != super::syncer_network_service::network_binding_conn(local, s).await? {
            return Err(AppError::Authorization(
                "MySQL network approval changed; retry with current authorization".into(),
            ));
        }
        Ok(())
    }
    async fn guard(&self, local: &mut PgConnection, s: &Syncer) -> AppResult<()> {
        self.check(local, s).await?;
        if let Some(expected) = &self.generation {
            let generation: Option<String> = sqlx::query_scalar(
                "SELECT generation FROM syncer_network_approvals WHERE syncer_id=$1 FOR SHARE",
            )
            .bind(&s.id)
            .fetch_optional(local)
            .await?;
            if generation.as_ref() != Some(expected) {
                return Err(AppError::Authorization(
                    "MySQL network approval revoked before local commit".into(),
                ));
            }
        }
        Ok(())
    }
}
enum Checkpoint<'a> {
    Read(&'a sqlx::PgPool),
    Write(&'a mut PgConnection),
}
impl Checkpoint<'_> {
    async fn verify(&mut self, access: &Access, s: &Syncer) -> AppResult<()> {
        match self {
            Self::Read(pool) => access.check(&mut *pool.acquire().await?, s).await,
            Self::Write(conn) => access.check(conn, s).await,
        }
    }
}
async fn connect(mut local: Checkpoint<'_>, s: &Syncer, access: &Access) -> AppResult<Conn> {
    validate(s)?;
    local.verify(access, s).await?;
    let addresses = super::system_gap_service::checked_addresses(
        &s.host,
        s.port as u16,
        access.generation.is_some(),
    )
    .await?;
    local.verify(access, s).await?;
    let options = OptsBuilder::default()
        .ip_or_hostname(s.host.clone())
        .resolved_ips(Some(
            addresses.into_iter().map(|a| a.ip()).collect::<Vec<_>>(),
        ))
        .tcp_port(s.port as u16)
        .prefer_socket(false)
        .user(Some(s.user.clone()))
        .pass(Some(s.password.clone()))
        .db_name(s.database.clone())
        .ssl_opts(ssl(s)?)
        .max_allowed_packet(Some(1024 * 1024));
    let mut conn = tokio::time::timeout(std::time::Duration::from_secs(5), Conn::new(options))
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
    conn.query_drop(
        "SET SESSION sql_mode=CONCAT_WS(',',NULLIF(@@sql_mode,''),'STRICT_ALL_TABLES')",
    )
    .await
    .map_err(|_| unavailable())?;
    conn.query_drop("SET SESSION innodb_lock_wait_timeout=5")
        .await
        .map_err(|_| unavailable())?;
    Ok(conn)
}
#[derive(Clone)]
struct Column {
    kind: String,
    unsigned: bool,
    nullable: bool,
    generated: bool,
}
async fn metadata<Q: Queryable>(
    conn: &mut Q,
    s: &Syncer,
    raw: &str,
) -> AppResult<(String, BTreeMap<String, Column>)> {
    let (name, quoted) = table(s, raw)?;
    // Retain the real table's metadata lock until transaction end, so a DDL
    // engine/index change cannot slip between inspection and source access.
    conn.query_drop(format!("SELECT 1 FROM {quoted} LIMIT 0"))
        .await
        .map_err(|_| unavailable())?;
    let definition:Option<(String,Option<String>)>=conn.exec_first("SELECT TABLE_TYPE,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=? AND TABLE_NAME=?",(s.database.as_deref().unwrap_or_default(),name.as_str())).await.map_err(|_|unavailable())?;
    if !definition.is_some_and(|(kind, engine)| {
        kind == "BASE TABLE" && engine.is_some_and(|e| e.eq_ignore_ascii_case("InnoDB"))
    }) {
        return Err(invalid(
            "A transactional InnoDB base table is required for a consistent MySQL snapshot",
        ));
    }
    let columns:Vec<(String,String,String,String,String)>=conn.exec("SELECT COLUMN_NAME,DATA_TYPE,COLUMN_TYPE,IS_NULLABLE,EXTRA FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=? AND TABLE_NAME=?",(s.database.as_deref().unwrap_or_default(),name.as_str())).await.map_err(|_|unavailable())?;
    Ok((
        quoted,
        columns
            .into_iter()
            .map(|(name, kind, ty, nullable, extra)| {
                (
                    name,
                    Column {
                        kind: kind.to_ascii_lowercase(),
                        unsigned: ty.to_ascii_lowercase().contains("unsigned"),
                        nullable: nullable == "YES",
                        generated: extra.to_ascii_uppercase().contains("GENERATED"),
                    },
                )
            })
            .collect(),
    ))
}
fn fields(columns: &[TableColumn]) -> AppResult<Vec<String>> {
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    for c in columns {
        for name in c.name.split('+').map(str::trim) {
            ident(name)?;
            if seen.insert(name.to_owned()) {
                names.push(name.to_owned());
            }
        }
    }
    Ok(names)
}
fn supported(column: &Column) -> bool {
    matches!(
        column.kind.as_str(),
        "char"
            | "varchar"
            | "text"
            | "tinytext"
            | "mediumtext"
            | "longtext"
            | "tinyint"
            | "smallint"
            | "mediumint"
            | "int"
            | "integer"
            | "bigint"
    )
}
fn check_columns(
    meta: &BTreeMap<String, Column>,
    fields: &[String],
    writable: bool,
) -> AppResult<()> {
    for name in fields {
        let column = meta
            .get(name)
            .ok_or_else(|| invalid("A mapped MySQL column does not exist"))?;
        if !supported(column) || writable && column.generated {
            return Err(invalid(
                "MySQL mappings require text or integer columns; generated write targets are unsupported",
            ));
        }
    }
    Ok(())
}
fn value(value: &MysqlValue) -> AppResult<Value> {
    Ok(match value {
        MysqlValue::NULL => Value::Null,
        MysqlValue::Bytes(v) => Value::String(
            String::from_utf8(v.clone())
                .map_err(|_| invalid("MySQL mapped text must be valid UTF-8"))?,
        ),
        MysqlValue::Int(v) => Value::Number((*v).into()),
        MysqlValue::UInt(v) => Value::Number((*v).into()),
        _ => return Err(invalid("Unsupported MySQL mapped source value")),
    })
}
fn row(row: &Row) -> AppResult<Map<String, Value>> {
    let mut result = Map::new();
    for (index, column) in row.columns_ref().iter().enumerate() {
        let v = value(row.as_ref(index).ok_or_else(unavailable)?)?;
        if v.to_string().len() > 65536 {
            return Err(invalid("MySQL source field exceeds 64 KiB"));
        }
        result.insert(column.name_str().into_owned(), v);
    }
    Ok(result)
}
async fn read<Q: Queryable>(
    conn: &mut Q,
    table: &str,
    names: &[String],
) -> AppResult<Vec<Map<String, Value>>> {
    let query = format!(
        "SELECT {} FROM {table} LIMIT 10001",
        names
            .iter()
            .map(|n| ident(n))
            .collect::<AppResult<Vec<_>>>()?
            .join(",")
    );
    let mut rows = conn.query_iter(query).await.map_err(|_| unavailable())?;
    let mut result = Vec::new();
    let mut bytes = 0;
    while let Some(next) = rows.next().await.map_err(|_| unavailable())? {
        let mapped = row(&next)?;
        bytes += serde_json::to_vec(&mapped)
            .map_err(|_| unavailable())?
            .len();
        if result.len() >= 10000 || bytes > 32 * 1024 * 1024 {
            return Err(invalid("MySQL snapshot exceeds 10000 rows or 32 MiB"));
        }
        result.push(mapped);
    }
    rows.drop_result().await.map_err(|_| unavailable())?;
    Ok(result)
}
pub struct Snapshot {
    pub rows: Vec<Map<String, Value>>,
    pub affiliations: HashMap<i32, String>,
    access: Access,
}
impl Snapshot {
    pub async fn final_guard(&self, local: &mut PgConnection, s: &Syncer) -> AppResult<()> {
        self.access.guard(local, s).await
    }
}
pub async fn snapshot(
    pool: &sqlx::PgPool,
    s: &Syncer,
    columns: &[TableColumn],
) -> AppResult<Snapshot> {
    let access = Access::new(&mut *pool.acquire().await?, s).await?;
    let mut conn = connect(Checkpoint::Read(pool), s, &access).await?;
    let mut options = TxOpts::default();
    options
        .with_isolation_level(IsolationLevel::RepeatableRead)
        .with_consistent_snapshot(true)
        .with_readonly(true);
    let mut tx = conn
        .start_transaction(options)
        .await
        .map_err(|_| unavailable())?;
    access.check(&mut *pool.acquire().await?, s).await?;
    let (table, meta) = metadata(&mut tx, s, s.table_name.as_deref().unwrap_or_default()).await?;
    let names = fields(columns)?;
    check_columns(&meta, &names, !s.is_read_only)?;
    if !s.is_read_only {
        unique_key(&mut tx, s, columns, &meta).await?;
    }
    access.check(&mut *pool.acquire().await?, s).await?;
    let rows = read(&mut tx, &table, &names).await?;
    let mut affiliations = HashMap::new();
    if let Some(raw) = s.affiliation_table.as_deref().filter(|v| !v.is_empty()) {
        access.check(&mut *pool.acquire().await?, s).await?;
        let (table, meta) = metadata(&mut tx, s, raw).await?;
        check_columns(&meta, &["id".into(), "name".into()], false)?;
        for row in read(&mut tx, &table, &["id".into(), "name".into()]).await? {
            let id = row["id"]
                .as_i64()
                .and_then(|i| i32::try_from(i).ok())
                .or_else(|| row["id"].as_str().and_then(|s| s.parse().ok()))
                .ok_or_else(|| invalid("Affiliation IDs must be 32-bit integers"))?;
            let name = row["name"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 255)
                .ok_or_else(|| invalid("Affiliation names must be nonempty text"))?;
            if affiliations.insert(id, name.to_owned()).is_some() {
                return Err(invalid("Duplicate MySQL affiliation ID"));
            }
        }
    }
    access.check(&mut *pool.acquire().await?, s).await?;
    tx.commit().await.map_err(|_| unavailable())?;
    conn.disconnect().await.map_err(|_| unavailable())?;
    access.check(&mut *pool.acquire().await?, s).await?;
    Ok(Snapshot {
        rows,
        affiliations,
        access,
    })
}
async fn unique_key<Q: Queryable>(
    conn: &mut Q,
    s: &Syncer,
    columns: &[TableColumn],
    meta: &BTreeMap<String, Column>,
) -> AppResult<()> {
    let key = columns
        .iter()
        .find(|c| c.is_key)
        .ok_or_else(|| invalid("MySQL source key required"))?;
    if meta.get(&key.name).is_none_or(|c| c.nullable) {
        return Err(invalid("MySQL writable key must be nonnullable"));
    }
    let (name, _) = table(s, s.table_name.as_deref().unwrap_or_default())?;
    let indexes:Vec<(String,u64,Option<String>,Option<u64>)>=conn.exec("SELECT INDEX_NAME,NON_UNIQUE,COLUMN_NAME,SUB_PART FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=? AND TABLE_NAME=?",(s.database.as_deref().unwrap_or_default(),name.as_str())).await.map_err(|_|unavailable())?;
    let mut grouped: HashMap<String, Vec<(u64, Option<String>, Option<u64>)>> = HashMap::new();
    for (name, nonunique, column, prefix) in indexes {
        grouped
            .entry(name)
            .or_default()
            .push((nonunique, column, prefix));
    }
    if !grouped.values().any(|v| {
        v.len() == 1
            && v[0].0 == 0
            && v[0].1.as_deref() == Some(key.name.as_str())
            && v[0].2.is_none()
    }) {
        return Err(invalid(
            "MySQL writeback requires a full single-column unique key",
        ));
    }
    Ok(())
}
fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        _ => value.to_string(),
    }
}
fn coerce(v: &Value, column: &Column, target: &str) -> AppResult<(MysqlValue, Value)> {
    if v.is_null() {
        if !column.nullable {
            return Err(invalid("Cannot export NULL to a nonnullable MySQL column"));
        }
        return Ok((MysqlValue::NULL, Value::Null));
    }
    let raw = text(v);
    if matches!(
        column.kind.as_str(),
        "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint"
    ) {
        let field: String = target
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        let normalized = if matches!(field.as_str(), "isforbidden" | "emailverified") {
            match raw.as_str() {
                "true" => "1",
                "false" => "0",
                _ => &raw,
            }
        } else {
            &raw
        };
        if column.unsigned {
            let value = normalized
                .parse::<u64>()
                .map_err(|_| invalid("MySQL integer export is not lossless"))?;
            Ok((MysqlValue::UInt(value), Value::Number(value.into())))
        } else {
            let value = normalized
                .parse::<i64>()
                .map_err(|_| invalid("MySQL integer export is not lossless"))?;
            Ok((MysqlValue::Int(value), Value::Number(value.into())))
        }
    } else {
        Ok((
            MysqlValue::Bytes(raw.as_bytes().to_vec()),
            Value::String(raw),
        ))
    }
}
pub async fn apply<F>(
    local: &mut PgConnection,
    s: &Syncer,
    columns: &[TableColumn],
    source_key: &str,
    expected: Option<&Value>,
    desired: &Value,
    projection: F,
) -> AppResult<Option<Value>>
where
    F: Fn(&Map<String, Value>) -> AppResult<Value>,
{
    let access = Access::new(local, s).await?;
    let mut conn = connect(Checkpoint::Write(local), s, &access).await?;
    let mut options = TxOpts::default();
    options.with_isolation_level(IsolationLevel::RepeatableRead);
    let mut tx = conn
        .start_transaction(options)
        .await
        .map_err(|_| unavailable())?;
    let (table, meta) = metadata(&mut tx, s, s.table_name.as_deref().unwrap_or_default()).await?;
    let names = fields(columns)?;
    check_columns(&meta, &names, true)?;
    unique_key(&mut tx, s, columns, &meta).await?;
    let key = columns
        .iter()
        .find(|c| c.is_key)
        .ok_or_else(|| invalid("MySQL key required"))?;
    let mut typed = Map::new();
    let mut values = HashMap::new();
    for c in columns {
        let raw = desired
            .get(&c.name)
            .ok_or_else(|| invalid("Missing desired MySQL field"))?;
        let (param, value) = coerce(raw, &meta[&c.name], &c.casdoor_name)?;
        typed.insert(c.name.clone(), value);
        values.insert(c.name.clone(), param);
    }
    if text(&typed[&key.name]) != source_key {
        return Err(invalid("MySQL primary key cannot be converted losslessly"));
    }
    let desired_projection = projection(&typed)?;
    let query = format!(
        "SELECT {} FROM {table} WHERE {}=? FOR UPDATE",
        names
            .iter()
            .map(|n| ident(n))
            .collect::<AppResult<Vec<_>>>()?
            .join(","),
        ident(&key.name)?
    );
    access.check(local, s).await?;
    let current: Option<Row> = tx
        .exec_first(&query, Params::Positional(vec![values[&key.name].clone()]))
        .await
        .map_err(|_| unavailable())?;
    let current = current.as_ref().map(row).transpose()?;
    if current
        .as_ref()
        .is_some_and(|r| text(&r[&key.name]) != source_key)
    {
        return Ok(None);
    }
    let current_projection = current.as_ref().map(&projection).transpose()?;
    if current_projection.as_ref() != Some(&desired_projection) {
        if current_projection.as_ref() != expected {
            return Ok(None);
        }
        access.check(local, s).await?;
        if current.is_some() {
            let changed = columns
                .iter()
                .filter(|c| {
                    !c.is_key
                        && current_projection.as_ref().and_then(|v| v.get(&c.name))
                            != desired_projection.get(&c.name)
                })
                .collect::<Vec<_>>();
            if !changed.is_empty() {
                let update = format!(
                    "UPDATE {table} SET {} WHERE {}=?",
                    changed
                        .iter()
                        .map(|c| ident(&c.name).map(|q| format!("{q}=?")))
                        .collect::<AppResult<Vec<_>>>()?
                        .join(","),
                    ident(&key.name)?
                );
                let mut params = changed
                    .iter()
                    .map(|c| values[&c.name].clone())
                    .collect::<Vec<_>>();
                params.push(values[&key.name].clone());
                tx.exec_drop(update, Params::Positional(params))
                    .await
                    .map_err(|_| unavailable())?;
            }
        } else {
            let insert = format!(
                "INSERT INTO {table} ({}) VALUES ({})",
                names
                    .iter()
                    .map(|n| ident(n))
                    .collect::<AppResult<Vec<_>>>()?
                    .join(","),
                vec!["?"; names.len()].join(",")
            );
            tx.exec_drop(
                insert,
                Params::Positional(names.iter().map(|n| values[n].clone()).collect()),
            )
            .await
            .map_err(|_| unavailable())?;
        }
    }
    access.check(local, s).await?;
    let actual: Row = tx
        .exec_first(&query, Params::Positional(vec![values[&key.name].clone()]))
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    let actual = projection(&row(&actual)?)?;
    if actual != desired_projection {
        return Err(invalid(
            "MySQL source coerced an exported value; transaction rolled back",
        ));
    }
    access.check(local, s).await?;
    tx.commit().await.map_err(|_| unavailable())?;
    conn.disconnect().await.map_err(|_| unavailable())?;
    access.guard(local, s).await?;
    Ok(Some(actual))
}
