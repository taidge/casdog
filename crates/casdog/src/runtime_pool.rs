//! A request captures one immutable pool generation. Rotation never closes the
//! old generation; outstanding transactions retain it until their normal end.
use crate::{
    error::{AppError, AppResult},
    services::{CasbinService, runtime_settings_service::RuntimeSettings},
};
use salvo::prelude::*;
use serde_json::{Value, json};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::{
    str::FromStr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::sync::Mutex;

#[derive(Clone, Debug, PartialEq)]
pub struct PoolLimits {
    pub max_open: u32,
    pub idle_seconds: u32,
    pub lifetime: Option<Duration>,
}
impl PoolLimits {
    pub fn from_settings(s: &RuntimeSettings, server_capacity: u32) -> Self {
        // Reserve 20% for maintenance. Allow two instances, each with one
        // draining generation and one accepting new work.
        let ceiling = (server_capacity / 5).max(1);
        let requested = s.db_max_open_conns as u32;
        Self {
            max_open: if requested == 0 {
                ceiling
            } else {
                requested.min(ceiling)
            },
            idle_seconds: match s.db_idle_seconds {
                0 => 300,
                n => n as u32,
            },
            lifetime: if s.db_conn_max_lifetime == 0 {
                None
            } else {
                Some(Duration::from_secs(s.db_conn_max_lifetime as u64))
            },
        }
    }
}
pub struct PoolGeneration {
    pub sqlx: PgPool,
    pub casbin: CasbinService,
    pub limits: PoolLimits,
    pub id: String,
}
#[derive(Clone)]
pub struct RuntimePoolManager(Arc<Manager>);
struct Manager {
    url: String,
    server_capacity: AtomicU32,
    current: RwLock<Arc<PoolGeneration>>,
    refresh: Mutex<std::sync::Weak<PoolGeneration>>,
    last_error: RwLock<Option<String>>,
}
impl RuntimePoolManager {
    pub async fn new(url: &str, bootstrap: &PgPool) -> AppResult<Self> {
        let data: Value = sqlx::query_scalar("SELECT data FROM operation_settings WHERE singleton")
            .fetch_one(bootstrap)
            .await?;
        let server_capacity = Self::read_server_capacity(bootstrap).await?;
        let limits = PoolLimits::from_settings(&RuntimeSettings::parse(&data)?, server_capacity);
        let generation = Self::build(url, limits).await?;
        Ok(Self(Arc::new(Manager {
            url: url.into(),
            server_capacity: AtomicU32::new(server_capacity),
            current: RwLock::new(Arc::new(generation)),
            refresh: Mutex::new(std::sync::Weak::new()),
            last_error: RwLock::new(None),
        })))
    }
    async fn read_server_capacity(pool: &PgPool) -> AppResult<u32> {
        let capacity: i32 = sqlx::query_scalar("SELECT current_setting('max_connections')::int")
            .fetch_one(pool)
            .await?;
        u32::try_from(capacity)
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                AppError::Internal("PostgreSQL returned an invalid max_connections capacity".into())
            })
    }
    pub fn current(&self) -> Arc<PoolGeneration> {
        self.0.current.read().unwrap().clone()
    }
    async fn build(url: &str, limits: PoolLimits) -> AppResult<PoolGeneration> {
        let id = uuid::Uuid::new_v4().to_string();
        let tag = format!("casdog-pool-{id}");
        let sqlx = PgPoolOptions::new()
            .max_connections(limits.max_open)
            .min_connections(0)
            .max_lifetime(limits.lifetime)
            .idle_timeout(Duration::from_secs(limits.idle_seconds.into()))
            .acquire_timeout(Duration::from_secs(30))
            .before_acquire(move |_, meta| {
                Box::pin(async move { Ok(limits.lifetime.is_none_or(|max| meta.age < max)) })
            })
            .connect_with(PgConnectOptions::from_str(url)?.application_name(&tag))
            .await?;
        let casbin = CasbinService::with_pool(sqlx.clone()).await?;
        Ok(PoolGeneration {
            sqlx,
            casbin,
            limits,
            id,
        })
    }
    pub async fn refresh(&self) -> AppResult<()> {
        let mut draining = self.0.refresh.lock().await;
        let result = async {
            for _ in 0..8 {
                let current = self.current();
                let data: Value =
                    sqlx::query_scalar("SELECT data FROM operation_settings WHERE singleton")
                        .fetch_one(&current.sqlx)
                        .await?;
                let capacity = Self::read_server_capacity(&current.sqlx).await?;
                self.0.server_capacity.store(capacity, Ordering::Relaxed);
                let desired = PoolLimits::from_settings(&RuntimeSettings::parse(&data)?, capacity);
                if desired == current.limits {
                    return Ok(());
                }
                if draining.upgrade().is_some() {
                    return Err(AppError::Conflict(
                        "Previous database pool is still draining. Rotation will retry.".into(),
                    ));
                }
                let replacement = Arc::new(Self::build(&self.0.url, desired.clone()).await?);
                // Keep the saved version locked until publication. A newer
                // settings write cannot commit between recheck and publish.
                let mut publication = replacement.sqlx.begin().await?;
                let latest: Value = sqlx::query_scalar(
                    "SELECT data FROM operation_settings WHERE singleton FOR SHARE",
                )
                .fetch_one(&mut *publication)
                .await?;
                let latest_capacity: i32 =
                    sqlx::query_scalar("SELECT current_setting('max_connections')::int")
                        .fetch_one(&mut *publication)
                        .await?;
                if latest_capacity != capacity as i32
                    || PoolLimits::from_settings(&RuntimeSettings::parse(&latest)?, capacity)
                        != desired
                {
                    continue;
                }
                *self.0.current.write().unwrap() = replacement.clone();
                if let Err(error) = publication.commit().await {
                    *self.0.current.write().unwrap() = current;
                    return Err(error.into());
                }
                *draining = Arc::downgrade(&current);
                return Ok(());
            }
            Err(AppError::Conflict(
                "Pool settings changed repeatedly; the previous generation remains active".into(),
            ))
        }
        .await;
        *self.0.last_error.write().unwrap() = result.as_ref().err().map(ToString::to_string);
        result
    }
    pub fn status(&self, settings: &RuntimeSettings) -> Value {
        let c = self.current();
        let server_capacity = self.0.server_capacity.load(Ordering::Relaxed);
        let applied = c.limits == PoolLimits::from_settings(settings, server_capacity);
        json!({"recordRetentionApplied":true,"poolSettingsApplied":applied,"generation":c.id,"effectiveMaxOpen":c.limits.max_open,"effectiveIdleSeconds":c.limits.idle_seconds,"effectiveLifetimeSeconds":c.limits.lifetime.map(|d|d.as_secs()).unwrap_or(0),"serverMaxConnections":server_capacity,"zeroMaxOpenPolicy":"One fifth of max_connections per generation, minimum one","poolSettingsMessage":if applied{"Applied to new requests; existing requests retain their generation"}else{"Saved settings differ from the active generation"},"lastError":self.0.last_error.read().unwrap().clone()})
    }
}
#[derive(Clone)]
pub struct RuntimePools(pub RuntimePoolManager);
#[handler]
impl RuntimePools {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let generation = self.0.current();
        depot.insert_typed(generation.sqlx.clone());
        depot.insert_typed(generation.casbin.clone());
        depot.insert_typed(self.0.clone());
        depot.insert_typed(generation);
        ctrl.call_next(req, depot, res).await;
    }
}
