//! Durable, fenced directory-page staging. No database connection spans HTTP.
use super::{
    SyncerService,
    syncer_executor::{SyncRunResult, SyncerExecutor},
    syncer_network_service::{configuration_stamp, network_binding_conn},
};
use crate::{
    error::{AppError, AppResult},
    models::Syncer,
};
use chrono::{DateTime, Utc};
use salvo::oapi::ToSchema;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct CloudRunStatus {
    pub run_id: String,
    pub status: String,
    pub phase: String,
    pub pages: i32,
    pub bytes: i64,
    pub resumes: i32,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub error: Option<String>,
}
/// The caller must first apply the normal Syncer owner/organization authorization.
pub async fn run_status(pool: &PgPool, id: &str) -> AppResult<Option<CloudRunStatus>> {
    Ok(sqlx::query_as("SELECT run_id,status,phase,pages,bytes,resumes,started_at,updated_at,expires_at,error FROM syncer_cloud_runs WHERE syncer_id=$1").bind(id).fetch_optional(pool).await?)
}
#[derive(Clone)]
pub(crate) struct CloudStage {
    pub pool: PgPool,
    pub syncer: Syncer,
    pub run_id: String,
    pub binding: Option<String>,
    token: String,
}
fn changed() -> AppError {
    AppError::Conflict(
        "Cloud snapshot authority changed or lease expired; no local snapshot was applied".into(),
    )
}
impl CloudStage {
    pub async fn cleanup(pool: &PgPool) -> AppResult<()> {
        sqlx::query("DELETE FROM syncer_cloud_runs WHERE syncer_id IN (SELECT c.syncer_id FROM syncer_cloud_runs c LEFT JOIN syncer_runtime_state r ON r.syncer_id=c.syncer_id WHERE c.expires_at<clock_timestamp() AND (r.lease_until IS NULL OR r.lease_until<=clock_timestamp()) ORDER BY c.expires_at LIMIT 20)").execute(pool).await?;
        Ok(())
    }
    pub async fn start(pool: &PgPool, syncer: Syncer, token: &str) -> AppResult<Self> {
        Self::cleanup(pool).await?;
        let mut tx = pool.begin().await?;
        let current = SyncerService::get_run_conn(&mut tx, &syncer.id).await?;
        if configuration_stamp(&current) != configuration_stamp(&syncer) || !current.is_enabled {
            return Err(changed());
        }
        let binding = network_binding_conn(&mut tx, &syncer).await?;
        sqlx::query("SELECT syncer_id FROM syncer_runtime_state WHERE syncer_id=$1 FOR UPDATE")
            .bind(&syncer.id)
            .execute(&mut *tx)
            .await?;
        let owned:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM syncer_runtime_state WHERE syncer_id=$1 AND lease_token=$2 AND lease_until>clock_timestamp())").bind(&syncer.id).bind(token).fetch_one(&mut *tx).await?;
        if !owned {
            return Err(changed());
        }
        let old:Option<(String,String,Option<String>,String,bool)>=sqlx::query_as("SELECT run_id,configuration_stamp,approval_generation,status,expires_at>clock_timestamp() FROM syncer_cloud_runs WHERE syncer_id=$1 FOR UPDATE").bind(&syncer.id).fetch_optional(&mut *tx).await?;
        let stamp = configuration_stamp(&syncer);
        let resume = old.filter(|(_, old, b, status, fresh)| {
            old == &stamp
                && b == &binding
                && *fresh
                && matches!(status.as_str(), "collecting" | "ready")
        });
        let run_id = if let Some((id, _, _, _, _)) = resume {
            sqlx::query("UPDATE syncer_cloud_runs SET worker_token=$2,resumes=resumes+1,error=NULL,updated_at=clock_timestamp() WHERE syncer_id=$1").bind(&syncer.id).bind(token).execute(&mut *tx).await?;
            id
        } else {
            sqlx::query("DELETE FROM syncer_cloud_runs WHERE syncer_id=$1")
                .bind(&syncer.id)
                .execute(&mut *tx)
                .await?;
            let id = uuid::Uuid::new_v4().to_string();
            sqlx::query("INSERT INTO syncer_cloud_runs(syncer_id,run_id,configuration_stamp,approval_generation,worker_token,status) VALUES($1,$2,$3,$4,$5,'collecting')").bind(&syncer.id).bind(&id).bind(stamp).bind(&binding).bind(token).execute(&mut *tx).await?;
            id
        };
        tx.commit().await?;
        Ok(Self {
            pool: pool.clone(),
            syncer,
            run_id,
            binding,
            token: token.into(),
        })
    }
    pub async fn fence_conn(&self, conn: &mut PgConnection) -> AppResult<()> {
        let s = SyncerService::get_conn(conn, &self.syncer.id, false).await?;
        if !s.is_enabled
            || configuration_stamp(&s) != configuration_stamp(&self.syncer)
            || network_binding_conn(conn, &s).await? != self.binding
        {
            return Err(changed());
        }
        let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM syncer_runtime_state r JOIN syncer_cloud_runs c ON c.syncer_id=r.syncer_id JOIN organizations o ON o.name=$4 WHERE r.syncer_id=$1 AND r.lease_token=$2 AND r.lease_until>clock_timestamp() AND c.run_id=$3 AND c.worker_token=$2 AND c.expires_at>clock_timestamp() AND c.status IN ('collecting','ready') AND NOT o.is_deleted AND NOT o.disable_signin)").bind(&s.id).bind(&self.token).bind(&self.run_id).bind(&s.organization).fetch_one(conn).await?;
        if !valid {
            return Err(changed());
        }
        Ok(())
    }
    pub async fn fence(&self) -> AppResult<()> {
        self.fence_conn(&mut *self.pool.acquire().await?).await
    }
    pub async fn renew(&self) -> AppResult<()> {
        let mut conn = self.pool.acquire().await?;
        self.fence_conn(&mut conn).await?;
        if sqlx::query("UPDATE syncer_runtime_state SET lease_until=clock_timestamp()+INTERVAL '90 seconds' WHERE syncer_id=$1 AND lease_token=$2 AND lease_until>clock_timestamp()")
   .bind(&self.syncer.id).bind(&self.token).execute(&mut *conn).await?.rows_affected()!=1{return Err(changed())}
        Ok(())
    }
    async fn locked<'a>(&self, tx: &mut sqlx::Transaction<'a, sqlx::Postgres>) -> AppResult<()> {
        SyncerService::get_run_conn(tx, &self.syncer.id).await?;
        sqlx::query("SELECT syncer_id FROM syncer_runtime_state WHERE syncer_id=$1 FOR UPDATE")
            .bind(&self.syncer.id)
            .execute(&mut **tx)
            .await?;
        self.fence_conn(tx).await
    }
    pub async fn cached(&self, sequence: usize, url: &reqwest::Url) -> AppResult<Option<Value>> {
        let mut conn = self.pool.acquire().await?;
        self.fence_conn(&mut conn).await?;
        let page: Option<(String, Value)> = sqlx::query_as(
            "SELECT request_hash,payload FROM syncer_cloud_pages WHERE run_id=$1 AND sequence=$2",
        )
        .bind(&self.run_id)
        .bind(sequence as i32)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some((hash, value)) = page {
            if hash != hex::encode(Sha256::digest(url.as_str().as_bytes())) {
                return Err(changed());
            }
            Ok(Some(value))
        } else {
            Ok(None)
        }
    }
    pub async fn before_request(&self, phase: &str) -> AppResult<()> {
        let mut tx = self.pool.begin().await?;
        self.locked(&mut tx).await?;
        if sqlx::query("UPDATE syncer_cloud_runs SET requests=requests+1,phase=$3,updated_at=clock_timestamp() WHERE run_id=$1 AND worker_token=$2 AND requests<4096")
   .bind(&self.run_id).bind(&self.token).bind(phase).execute(&mut *tx).await?.rows_affected()!=1{return Err(AppError::Validation("Cloud snapshot exceeds 4096 requests across retries".into()))}
        tx.commit().await?;
        Ok(())
    }
    pub async fn account_bytes(&self, count: usize) -> AppResult<()> {
        let mut tx = self.pool.begin().await?;
        self.locked(&mut tx).await?;
        if sqlx::query("UPDATE syncer_cloud_runs SET bytes=bytes+$3,updated_at=clock_timestamp() WHERE run_id=$1 AND worker_token=$2 AND bytes+$3<=67108864")
   .bind(&self.run_id).bind(&self.token).bind(count as i64).execute(&mut *tx).await?.rows_affected()!=1{return Err(AppError::Validation("Cloud snapshot exceeds 64 MiB across retries".into()))}
        tx.commit().await?;
        Ok(())
    }
    pub async fn checkpoint(
        &self,
        sequence: usize,
        url: &reqwest::Url,
        value: &Value,
    ) -> AppResult<()> {
        let mut tx = self.pool.begin().await?;
        self.locked(&mut tx).await?;
        sqlx::query("INSERT INTO syncer_cloud_pages(run_id,sequence,request_hash,payload) VALUES($1,$2,$3,$4)").bind(&self.run_id).bind(sequence as i32).bind(hex::encode(Sha256::digest(url.as_str().as_bytes()))).bind(value).execute(&mut *tx).await?;
        sqlx::query("UPDATE syncer_cloud_runs SET pages=pages+1,updated_at=clock_timestamp() WHERE run_id=$1 AND worker_token=$2").bind(&self.run_id).bind(&self.token).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn ready(&self) -> AppResult<()> {
        let mut tx = self.pool.begin().await?;
        self.locked(&mut tx).await?;
        sqlx::query("UPDATE syncer_cloud_runs SET status='ready',phase='applying',updated_at=clock_timestamp() WHERE run_id=$1 AND worker_token=$2").bind(&self.run_id).bind(&self.token).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }
    async fn apply(
        &self,
        snapshot: super::syncer_cloud::CloudSnapshot,
    ) -> AppResult<SyncRunResult> {
        let mut tx = self.pool.begin().await?;
        self.locked(&mut tx).await?;
        sqlx::query("SET LOCAL statement_timeout='55s'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE syncer_runtime_state SET lease_until=clock_timestamp()+INTERVAL '90 seconds' WHERE syncer_id=$1 AND lease_token=$2").bind(&self.syncer.id).bind(&self.token).execute(&mut *tx).await?;
        sqlx::query("SELECT name FROM organizations WHERE name=$1 AND NOT is_deleted AND NOT disable_signin FOR SHARE").bind(&self.syncer.organization).fetch_optional(&mut *tx).await?.ok_or_else(changed)?;
        if let Some(binding) = &self.binding {
            let current: Option<String> = sqlx::query_scalar(
                "SELECT generation FROM syncer_network_approvals WHERE syncer_id=$1 FOR SHARE",
            )
            .bind(&self.syncer.id)
            .fetch_optional(&mut *tx)
            .await?;
            if current.as_ref() != Some(binding) {
                return Err(changed());
            }
        }
        let mut run =
            SyncerExecutor::apply_cloud_snapshot(&mut tx, &self.syncer, &snapshot).await?;
        self.fence_conn(&mut tx).await?;
        run.conflicts=sqlx::query_scalar::<_,i64>("SELECT COUNT(*) FROM syncer_user_links WHERE syncer_id=$1 AND conflict_state IS NOT NULL").bind(&self.syncer.id).fetch_one(&mut *tx).await? as u64;
        run.operations_pending = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM syncer_operations WHERE syncer_id=$1 AND status='pending'",
        )
        .bind(&self.syncer.id)
        .fetch_one(&mut *tx)
        .await? as u64;
        run.success = run.conflicts == 0 && run.operations_pending == 0;
        run.message = format!(
            "Cloud snapshot completed: {} imported, {} forbidden, {} conflicts",
            run.records_synced, run.records_forbidden, run.conflicts
        );
        sqlx::query("DELETE FROM syncer_cloud_pages WHERE run_id=$1")
            .bind(&self.run_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE syncer_cloud_runs SET status='applied',phase='completed',updated_at=clock_timestamp() WHERE run_id=$1 AND worker_token=$2").bind(&self.run_id).bind(&self.token).execute(&mut *tx).await?;
        let error = (!run.success).then(|| run.message.clone());
        super::syncer_executor::SyncerExecutor::complete(
            &mut tx,
            &self.syncer.id,
            &self.token,
            run.success,
            error.as_deref(),
            true,
        )
        .await?;
        tx.commit().await?;
        Ok(run)
    }
    async fn failed(&self, error: &AppError) {
        let retry = matches!(error, AppError::Internal(_) | AppError::Database(_));
        let _=sqlx::query("UPDATE syncer_cloud_runs c SET status=$3,error=$4,updated_at=clock_timestamp() FROM syncer_runtime_state r WHERE c.syncer_id=r.syncer_id AND c.run_id=$1 AND c.worker_token=$2 AND r.lease_token=$2 AND r.lease_until>clock_timestamp() AND c.status<>'applied'")
   .bind(&self.run_id).bind(&self.token).bind(if retry{"collecting"}else{"failed"}).bind(if retry{"Cloud source interrupted; durable pages retained for retry"}else{"Cloud snapshot validation or authority failed; start a new run"}).execute(&self.pool).await;
    }
}
struct Heartbeat(tokio::task::JoinHandle<AppResult<()>>);
impl Drop for Heartbeat {
    fn drop(&mut self) {
        self.0.abort();
    }
}
pub(crate) async fn execute(
    pool: &PgPool,
    syncer: Syncer,
    token: &str,
) -> AppResult<SyncRunResult> {
    let stage = CloudStage::start(pool, syncer, token).await?;
    let lease = stage.clone();
    let mut heartbeat = Heartbeat(tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(20));
        interval.tick().await;
        loop {
            interval.tick().await;
            lease.renew().await?;
        }
    }));
    let collect = async {
        let snapshot = super::syncer_cloud::CloudSource::snapshot_staged(&stage).await?;
        stage.ready().await?;
        Ok(snapshot)
    };
    let collected = tokio::select! {
     result=tokio::time::timeout(std::time::Duration::from_secs(21600),collect)=>result.unwrap_or_else(|_|Err(AppError::Internal("Cloud snapshot exceeded its six-hour collection limit; durable progress retained".into()))),
     result=&mut heartbeat.0=>match result{Ok(Err(error))=>Err(error),_=>Err(changed())}
    };
    drop(heartbeat);
    let result = match collected {
        Ok(snapshot) => {
            tokio::time::timeout(std::time::Duration::from_secs(60), stage.apply(snapshot))
                .await
                .unwrap_or_else(|_| {
                    Err(AppError::Internal(
                        "Cloud final apply exceeded 60 seconds; durable snapshot retained".into(),
                    ))
                })
        }
        Err(error) => Err(error),
    };
    if let Err(error) = &result {
        stage.failed(error).await;
    }
    result
}
