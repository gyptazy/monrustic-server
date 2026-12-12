use std::{sync::Arc, time::Duration};

use anyhow::Result;
use rusqlite::{params, OptionalExtension};
use serde_json::{Map, Value};
use tokio::sync::Semaphore;

use crate::{
    checks::{self, CheckContext, CheckResult},
    db::{now, Db},
    AppState,
};

#[derive(Debug, Clone)]
pub struct Job {
    pub service_id: i64,
    pub host_name: String,
    pub address: String,
    pub check_type: String,
    pub params: String,
    pub timeout_s: i64,
}

const JOB_SELECT: &str = "SELECT s.id, h.name, h.address, s.check_type, s.params, s.timeout_s
     FROM services s JOIN hosts h ON h.id = s.host_id";

fn job_from_row(r: &rusqlite::Row) -> rusqlite::Result<Job> {
    Ok(Job {
        service_id: r.get(0)?,
        host_name: r.get(1)?,
        address: r.get(2)?,
        check_type: r.get(3)?,
        params: r.get(4)?,
        timeout_s: r.get(5)?,
    })
}

pub fn load_job(db: &Db, service_id: i64) -> Result<Option<Job>> {
    let conn = db.conn();
    Ok(conn
        .query_row(&format!("{JOB_SELECT} WHERE s.id = ?1"), params![service_id], job_from_row)
        .optional()?)
}

/// Selects all due passive checks and pushes their next execution time forward
/// so they are not picked up twice.
fn claim_due(db: &Db) -> Result<Vec<Job>> {
    let ts = now();
    let conn = db.conn();
    let mut stmt = conn.prepare(&format!(
        "{JOB_SELECT} WHERE s.enabled = 1 AND h.enabled = 1 AND h.monitoring = 'passive'
           AND s.check_type <> 'agent' AND (s.next_check IS NULL OR s.next_check <= ?1)
         ORDER BY s.next_check LIMIT 500"
    ))?;
    let jobs: Vec<Job> = stmt.query_map(params![ts], job_from_row)?.collect::<rusqlite::Result<_>>()?;
    let mut upd = conn.prepare("UPDATE services SET next_check = ?1 + interval_s WHERE id = ?2")?;
    for j in &jobs {
        upd.execute(params![ts, j.service_id])?;
    }
    Ok(jobs)
}

/// Stores a check result; returns the previous status when the status changed.
pub fn store_result(db: &Db, service_id: i64, result: &CheckResult, duration_ms: f64) -> Result<Option<String>> {
    let ts = now();
    let metrics = serde_json::to_string(&result.metrics)?;
    let status = result.status.as_str();
    let conn = db.conn();
    let previous: Option<String> =
        conn.query_row("SELECT status FROM services WHERE id = ?1", params![service_id], |r| r.get(0)).optional()?;
    conn.execute(
        "UPDATE services SET
            last_change = CASE WHEN status <> ?1 THEN ?4 ELSE COALESCE(last_change, ?4) END,
            status = ?1, message = ?2, metrics = ?3, last_check = ?4
         WHERE id = ?5",
        params![status, result.message, metrics, ts, service_id],
    )?;
    conn.execute(
        "INSERT INTO check_results (service_id, ts, status, message, duration_ms, metrics) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![service_id, ts, status, result.message, duration_ms, metrics],
    )?;
    Ok(previous.filter(|p| p != status))
}

/// Executes a single job and stores its result.
pub async fn run_job(state: &AppState, job: &Job) -> Result<(CheckResult, f64)> {
    let registry = state.plugins.current();
    let (result, duration) = match registry.get(&job.check_type) {
        None => (CheckResult::unknown(format!("check type '{}' is not available", job.check_type)), 0.0),
        Some(plugin) => {
            let params: Map<String, Value> = serde_json::from_str(&job.params).unwrap_or_default();
            let ctx = CheckContext {
                host_name: &job.host_name,
                address: &job.address,
                params: &params,
                timeout: Duration::from_secs(job.timeout_s.clamp(1, 300) as u64),
            };
            checks::execute(plugin.as_ref(), &ctx).await
        }
    };
    tracing::debug!(
        "check {} on {} -> {} ({})",
        job.check_type,
        job.host_name,
        result.status.as_str(),
        result.message
    );
    if let Some(previous) = store_result(&state.db, job.service_id, &result, duration)? {
        state.alerts.service_changed(job.service_id, &previous, result.status.as_str(), &result.message);
    }
    Ok((result, duration))
}

pub fn housekeeping(db: &Db, retention_days: i64) -> Result<()> {
    let ts = now();
    let conn = db.conn();
    let deleted = conn.execute(
        "DELETE FROM check_results WHERE ts < ?1",
        params![ts - retention_days.max(1) * 86400],
    )?;
    conn.execute("DELETE FROM sessions WHERE expires_at < ?1", params![ts])?;
    conn.execute("DELETE FROM downtimes WHERE end_ts < ?1", params![ts - retention_days.max(1) * 86400])?;
    if deleted > 0 {
        tracing::info!("housekeeping: removed {deleted} old check results");
    }
    Ok(())
}

pub fn spawn(state: AppState) {
    // Spread the first run of all checks over up to 30 seconds after start-up.
    if let Err(e) = state.db.conn().execute(
        "UPDATE services SET next_check = ?1 + (abs(random()) % MIN(MAX(interval_s, 1), 30))",
        params![now()],
    ) {
        tracing::error!("scheduler init: {e}");
    }

    let sem = Arc::new(Semaphore::new(state.config.scheduler.max_concurrent_checks.max(1)));
    let st = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let jobs = match claim_due(&st.db) {
                Ok(j) => j,
                Err(e) => {
                    tracing::error!("scheduler: {e}");
                    continue;
                }
            };
            for job in jobs {
                let Ok(permit) = sem.clone().acquire_owned().await else { return };
                let st = st.clone();
                tokio::spawn(async move {
                    if let Err(e) = run_job(&st, &job).await {
                        tracing::error!("storing result of service {}: {e}", job.service_id);
                    }
                    drop(permit);
                });
            }
        }
    });

    let st = state;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            if let Err(e) = housekeeping(&st.db, st.settings.get().history_retention_days) {
                tracing::error!("housekeeping: {e}");
            }
        }
    });
}
