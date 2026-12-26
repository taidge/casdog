use casdog::{config, hoops, routes, runtime_pool, services};

use salvo::cors::Cors;
use salvo::http::Method;
use salvo::prelude::*;
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::AppConfig;
use crate::runtime_pool::{RuntimePoolManager, RuntimePools};
use crate::services::InitService;
use crate::services::syncer_executor::SyncerExecutor;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load()?;

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                format!(
                    "casdog={},salvo={}",
                    config.logging.level, config.logging.level
                )
                .into()
            }),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    tracing::info!("Starting Casdog IAM/SSO server...");

    let pool = PgPoolOptions::new()
        .max_connections(config.database.max_connections)
        .connect(&config.database.url)
        .await?;

    tracing::info!("SQLx database connection pool created");

    services::system_gap_service::reconcile_upgrades(
        &pool,
        &services::system_gap_service::SystemGapConfig::from_env(),
    )
    .await?;

    // Initialize database with built-in seed data (idempotent, skips if already done)
    InitService::init_db(&pool).await?;

    // Ensure uploads directory exists for local file storage
    std::fs::create_dir_all("./uploads").ok();

    let manager = RuntimePoolManager::new(&config.database.url, &pool).await?;
    manager.refresh().await?;
    drop(pool);
    let mut jobs = tokio::task::JoinSet::new();
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    for job in Job::ALL {
        jobs.spawn(job.run(manager.clone(), shutdown.clone()));
    }

    let cors = Cors::new()
        .allow_origin("*")
        .allow_methods(vec![
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(vec!["Content-Type", "Authorization"])
        .into_handler();

    let router = routes::create_router();

    let service = Service::new(router)
        .hoop(hoops::record_filter::RequestLogger)
        .hoop(cors)
        .hoop(RuntimePools(manager))
        .hoop(hoops::RecordFilter);

    let addr = format!("{}:{}", config.server.host, config.server.port);
    tracing::info!("Server listening on http://{}", addr);
    tracing::info!("Swagger UI available at http://{}/swagger-ui/", addr);

    let acceptor = TcpListener::new(addr).bind().await;
    let server = Server::new(acceptor);
    let handle = server.handle();
    let serving = server.serve(service);
    tokio::pin!(serving);
    let finished = tokio::select! {
        _=&mut serving=>true,
        _=shutdown_signal()=>false,
        failure=jobs.join_next()=>{
            tracing::error!(?failure,"Background job exited unexpectedly");
            false
        }
    };
    let _ = stop.send(true);
    let grace = std::time::Duration::from_secs(30);
    if !finished {
        handle.stop_graceful(grace);
        serving.await;
    }
    if tokio::time::timeout(grace, jobs.join_all()).await.is_err() {
        tracing::warn!("Background work exceeded the shutdown deadline");
    }

    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[derive(Debug, Clone, Copy)]
enum Job {
    Pool,
    Directory,
    Renewal,
    Payments,
    Retention,
    Webhooks,
    Storage,
}
impl Job {
    const ALL: [Self; 7] = [
        Self::Pool,
        Self::Directory,
        Self::Renewal,
        Self::Payments,
        Self::Retention,
        Self::Webhooks,
        Self::Storage,
    ];
    async fn run(
        self,
        manager: RuntimePoolManager,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let seconds = match self {
            Self::Pool | Self::Webhooks | Self::Storage => 5,
            _ => 60,
        };
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(seconds));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {biased;_=shutdown.changed()=>break,_=timer.tick()=>{}}
            let generation = manager.current();
            let pool = &generation.sqlx;
            let result = match self {
                Self::Pool => manager.refresh().await,
                Self::Directory => SyncerExecutor::execute_all_due(pool).await.map(|_| ()),
                Self::Renewal => {
                    services::subscription_renewal_service::SubscriptionRenewalService::run_once(
                        pool, 100,
                    )
                    .await
                    .map(|_| ())
                }
                Self::Payments => {
                    services::payment_reconcile_scheduler::PaymentReconcileScheduler::run_once(
                        pool, 20,
                    )
                    .await
                    .map(|_| ())
                }
                Self::Storage => services::storage_service::cleanup(pool).await,
                Self::Webhooks => services::WebhookExecutor::run_once(pool).await.map(|_| ()),
                Self::Retention => {
                    services::runtime_settings_service::RuntimeSettingsService::run_once(pool)
                        .await
                        .map(|_| ())
                }
            };
            if let Err(error) = result {
                tracing::error!(%error,job=?self,"Background job failed");
            }
        }
    }
}
