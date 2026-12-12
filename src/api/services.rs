use axum::{
    extract::{Path, Query, State},
    Json,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{require_name, ApiError, ApiResult};
use crate::{
    auth::{CurrentUser, Role},
    checks::{mask_secrets, normalize_params, restore_secrets, Registry},
    db::now,
    handling::Handling,
    scheduler, AppState,
};

const AWAITING_AGENT: &str = "Awaiting agent (active monitoring)";

pub async fn check_types(State(state): State<AppState>, _user: CurrentUser) -> ApiResult<Json<Value>> {
    Ok(Json(json!(state.plugins.current().list())))
}

pub async fn reload_plugins(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let plugins = state.plugins.clone();
    tokio::task::spawn_blocking(move || plugins.reload()).await.map_err(|e| ApiError::Internal(e.into()))?;
    Ok(Json(json!(state.plugins.current().list())))
}

#[derive(Deserialize)]
pub struct ServiceFilter {
    host_id: Option<i64>,
    status: Option<String>,
}

fn load_services(reg: &Registry, conn: &Connection, id: Option<i64>, host_id: Option<i64>, status: Option<&str>) -> ApiResult<Vec<Value>> {
    let mut stmt = conn.prepare(
        "SELECT s.id, s.host_id, h.name, h.address, h.monitoring, s.name, s.check_type, s.params, s.interval_s,
                s.timeout_s, s.enabled, s.status, s.message, s.metrics, s.last_check, s.last_change, s.next_check
         FROM services s JOIN hosts h ON h.id = s.host_id
         WHERE (?1 IS NULL OR s.id = ?1) AND (?2 IS NULL OR s.host_id = ?2) AND (?3 IS NULL OR s.status = ?3)
         ORDER BY h.name COLLATE NOCASE, s.name COLLATE NOCASE",
    )?;
    let rows = stmt.query_map(params![id, host_id, status], |r| {
        let params: String = r.get(7)?;
        let metrics: String = r.get(13)?;
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "host_id": r.get::<_, i64>(1)?,
            "host_name": r.get::<_, String>(2)?,
            "host_address": r.get::<_, String>(3)?,
            "host_monitoring": r.get::<_, String>(4)?,
            "name": r.get::<_, String>(5)?,
            "check_type": r.get::<_, String>(6)?,
            "params": serde_json::from_str::<Value>(&params).unwrap_or(json!({})),
            "interval_s": r.get::<_, i64>(8)?,
            "timeout_s": r.get::<_, i64>(9)?,
            "enabled": r.get::<_, bool>(10)?,
            "status": r.get::<_, String>(11)?,
            "message": r.get::<_, String>(12)?,
            "metrics": serde_json::from_str::<Value>(&metrics).unwrap_or(json!([])),
            "last_check": r.get::<_, Option<i64>>(14)?,
            "last_change": r.get::<_, Option<i64>>(15)?,
            "next_check": r.get::<_, Option<i64>>(16)?,
        }))
    })?;
    let mut out: Vec<Value> = rows.collect::<rusqlite::Result<_>>()?;
    let handling = Handling::load(conn)?;
    for svc in &mut out {
        let (sid, hid) = (svc["id"].as_i64().unwrap_or(0), svc["host_id"].as_i64().unwrap_or(0));
        let ack = handling.service_ack(sid).cloned();
        let downtime = handling.service_downtime(sid, hid);
        svc["handled"] = json!(ack.is_some() || downtime.is_some());
        svc["ack"] = json!(ack);
        svc["downtime"] = json!(downtime);
        let plugin = svc["check_type"].as_str().and_then(|t| reg.get(t));
        if let (Some(plugin), Some(params)) = (plugin, svc["params"].as_object_mut()) {
            mask_secrets(&plugin.info(), params);
        }
    }
    Ok(out)
}

pub async fn list_services(
    State(state): State<AppState>,
    _user: CurrentUser,
    Query(f): Query<ServiceFilter>,
) -> ApiResult<Json<Value>> {
    let conn = state.db.conn();
    let status = f.status.filter(|s| !s.is_empty()).map(|s| s.to_uppercase());
    Ok(Json(json!(load_services(&state.plugins.current(), &conn, None, f.host_id, status.as_deref())?)))
}

pub async fn get_service(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let conn = state.db.conn();
    load_services(&state.plugins.current(), &conn, Some(id), None, None)?.pop().map(Json).ok_or(ApiError::NotFound)
}

#[derive(Deserialize)]
pub struct ServiceInput {
    host_id: i64,
    name: String,
    check_type: String,
    #[serde(default)]
    params: Value,
    #[serde(default = "default_interval")]
    interval_s: i64,
    #[serde(default = "default_timeout")]
    timeout_s: i64,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_interval() -> i64 {
    60
}
fn default_timeout() -> i64 {
    10
}
fn default_true() -> bool {
    true
}

struct ValidService {
    name: String,
    params: String,
    interval_s: i64,
    timeout_s: i64,
}

fn validate(state: &AppState, input: &ServiceInput) -> ApiResult<ValidService> {
    let name = require_name("name", &input.name, 128)?;
    let registry = state.plugins.current();
    let plugin = registry
        .get(&input.check_type)
        .ok_or_else(|| ApiError::BadRequest(format!("unknown check type '{}'", input.check_type)))?;
    let params = normalize_params(&plugin.info(), &input.params).map_err(ApiError::BadRequest)?;
    if !(10..=86400).contains(&input.interval_s) {
        return Err(ApiError::BadRequest("interval must be between 10 and 86400 seconds".into()));
    }
    if !(1..=300).contains(&input.timeout_s) {
        return Err(ApiError::BadRequest("timeout must be between 1 and 300 seconds".into()));
    }
    Ok(ValidService {
        name,
        params: serde_json::to_string(&params)?,
        interval_s: input.interval_s,
        timeout_s: input.timeout_s,
    })
}

fn host_monitoring(conn: &Connection, host_id: i64) -> ApiResult<String> {
    conn.query_row("SELECT monitoring FROM hosts WHERE id = ?1", params![host_id], |r| r.get(0))
        .optional()?
        .ok_or_else(|| ApiError::BadRequest("host does not exist".into()))
}

pub async fn create_service(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(input): Json<ServiceInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let v = validate(&state, &input)?;
    let conn = state.db.conn();
    let monitoring = host_monitoring(&conn, input.host_id)?;
    let message = if monitoring == "active" { AWAITING_AGENT } else { "Waiting for first check" };
    conn.execute(
        "INSERT INTO services (host_id, name, check_type, params, interval_s, timeout_s, enabled, message, next_check)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![input.host_id, v.name, input.check_type, v.params, v.interval_s, v.timeout_s, input.enabled, message, now()],
    )?;
    let id = conn.last_insert_rowid();
    tracing::info!("user '{}' created service '{}' ({}) on host {}", user.username, v.name, input.check_type, input.host_id);
    load_services(&state.plugins.current(), &conn, Some(id), None, None)?.pop().map(Json).ok_or(ApiError::NotFound)
}

pub async fn update_service(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<i64>,
    Json(mut input): Json<ServiceInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    // Secrets come back masked when the user did not change them.
    let stored = {
        let conn = state.db.conn();
        conn.query_row("SELECT check_type, params FROM services WHERE id = ?1", params![id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .optional()?
    };
    if let Some((check_type, raw)) = stored {
        if check_type == input.check_type {
            if let Some(plugin) = state.plugins.current().get(&check_type) {
                let stored: serde_json::Map<String, Value> = serde_json::from_str(&raw).unwrap_or_default();
                restore_secrets(&plugin.info(), &mut input.params, &stored);
            }
        }
    }
    let v = validate(&state, &input)?;
    let conn = state.db.conn();
    host_monitoring(&conn, input.host_id)?;
    let n = conn.execute(
        "UPDATE services SET host_id = ?1, name = ?2, check_type = ?3, params = ?4, interval_s = ?5, timeout_s = ?6,
                enabled = ?7, next_check = ?8
         WHERE id = ?9",
        params![input.host_id, v.name, input.check_type, v.params, v.interval_s, v.timeout_s, input.enabled, now(), id],
    )?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    load_services(&state.plugins.current(), &conn, Some(id), None, None)?.pop().map(Json).ok_or(ApiError::NotFound)
}

pub async fn delete_service(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let n = state.db.conn().execute("DELETE FROM services WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(Json(json!({ "ok": true })))
}

/// Executes a check immediately and returns the fresh result.
pub async fn check_now(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let job = scheduler::load_job(&state.db, id)?.ok_or(ApiError::NotFound)?;
    let monitoring = {
        let conn = state.db.conn();
        conn.query_row(
            "SELECT h.monitoring FROM services s JOIN hosts h ON h.id = s.host_id WHERE s.id = ?1",
            params![id],
            |r| r.get::<_, String>(0),
        )?
    };
    if monitoring == "active" || job.check_type == crate::agents::AGENT_CHECK {
        return Err(ApiError::BadRequest("this service's results are reported by the Monrustic agent".into()));
    }
    let (result, duration) = scheduler::run_job(&state, &job).await?;
    Ok(Json(json!({
        "status": result.status,
        "message": result.message,
        "metrics": result.metrics,
        "duration_ms": duration,
    })))
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    hours: Option<i64>,
}

pub async fn history(
    State(state): State<AppState>,
    _user: CurrentUser,
    Path(id): Path<i64>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<Value>> {
    let hours = q.hours.unwrap_or(24).clamp(1, 24 * 90);
    let conn = state.db.conn();
    let mut stmt = conn.prepare(
        "SELECT ts, status, message, duration_ms, metrics FROM check_results
         WHERE service_id = ?1 AND ts >= ?2 ORDER BY ts DESC LIMIT 5000",
    )?;
    let rows = stmt.query_map(params![id, now() - hours * 3600], |r| {
        let metrics: String = r.get(4)?;
        Ok(json!({
            "ts": r.get::<_, i64>(0)?,
            "status": r.get::<_, String>(1)?,
            "message": r.get::<_, String>(2)?,
            "duration_ms": r.get::<_, f64>(3)?,
            "metrics": serde_json::from_str::<Value>(&metrics).unwrap_or(json!([])),
        }))
    })?;
    let mut out: Vec<Value> = rows.collect::<rusqlite::Result<_>>()?;
    out.reverse();
    Ok(Json(json!(out)))
}
