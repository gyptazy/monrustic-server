//! Acknowledging problems and scheduling downtimes.

use axum::{
    extract::{Path, Query, State},
    Json,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{ApiError, ApiResult};
use crate::{
    auth::{CurrentUser, Role},
    db::now,
    AppState,
};

#[derive(Deserialize)]
pub struct AckInput {
    comment: String,
}

fn require_comment(c: &str) -> ApiResult<String> {
    let c = c.trim();
    if c.is_empty() {
        return Err(ApiError::BadRequest("a comment is required".into()));
    }
    if c.chars().count() > 1000 {
        return Err(ApiError::BadRequest("the comment is too long (max. 1000 characters)".into()));
    }
    Ok(c.to_string())
}

pub async fn ack_service(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<i64>,
    Json(input): Json<AckInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let comment = require_comment(&input.comment)?;
    let (host_id, status): (i64, String) = {
        let conn = state.db.conn();
        let row: (i64, String) = conn
            .query_row("SELECT host_id, status FROM services WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .ok_or(ApiError::NotFound)?;
        if !matches!(row.1.as_str(), "WARNING" | "CRITICAL" | "UNKNOWN") {
            return Err(ApiError::BadRequest("only services with a problem can be acknowledged".into()));
        }
        conn.execute(
            "INSERT INTO acknowledgements (service_id, state, author, comment, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(service_id) WHERE service_id IS NOT NULL
             DO UPDATE SET state = excluded.state, author = excluded.author, comment = excluded.comment, created_at = excluded.created_at",
            params![id, row.1, user.username, comment, now()],
        )?;
        row
    };
    tracing::info!("user '{}' acknowledged service {id} ({status}): {comment}", user.username);
    state.alerts.acknowledged(host_id, Some(id), &status, &user.username, &comment);
    Ok(Json(json!({ "ok": true })))
}

pub async fn unack_service(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    state.db.conn().execute("DELETE FROM acknowledgements WHERE service_id = ?1", params![id])?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn ack_host(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<i64>,
    Json(input): Json<AckInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let comment = require_comment(&input.comment)?;
    let host_state = {
        let conn = state.db.conn();
        let st = super::hosts::all_host_states(&conn)?.get(&id).copied().ok_or(ApiError::NotFound)?;
        if !matches!(st, "DOWN" | "UNREACHABLE") {
            return Err(ApiError::BadRequest("only hosts that are DOWN or UNREACHABLE can be acknowledged".into()));
        }
        conn.execute(
            "INSERT INTO acknowledgements (host_id, state, author, comment, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(host_id) WHERE host_id IS NOT NULL
             DO UPDATE SET state = excluded.state, author = excluded.author, comment = excluded.comment, created_at = excluded.created_at",
            params![id, st, user.username, comment, now()],
        )?;
        st
    };
    tracing::info!("user '{}' acknowledged host {id} ({host_state}): {comment}", user.username);
    state.alerts.acknowledged(id, None, host_state, &user.username, &comment);
    Ok(Json(json!({ "ok": true })))
}

pub async fn unack_host(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    state.db.conn().execute("DELETE FROM acknowledgements WHERE host_id = ?1", params![id])?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct DowntimeFilter {
    host_id: Option<i64>,
    service_id: Option<i64>,
    /// Also return downtimes that ended in the last 7 days.
    #[serde(default)]
    past: bool,
}

pub async fn list_downtimes(State(state): State<AppState>, _user: CurrentUser, Query(f): Query<DowntimeFilter>) -> ApiResult<Json<Value>> {
    let ts = now();
    let since = if f.past { ts - 7 * 86400 } else { ts };
    let conn = state.db.conn();
    // Host filters include the downtimes of the host's services.
    let mut stmt = conn.prepare(
        "SELECT d.id, d.host_id, d.service_id, d.start_ts, d.end_ts, d.author, d.comment, d.created_at,
                h.id, h.name, s.name
         FROM downtimes d
         LEFT JOIN services s ON s.id = d.service_id
         JOIN hosts h ON h.id = COALESCE(d.host_id, s.host_id)
         WHERE d.end_ts > ?1 AND (?2 IS NULL OR h.id = ?2) AND (?3 IS NULL OR d.service_id = ?3 OR d.host_id = (SELECT host_id FROM services WHERE id = ?3))
         ORDER BY d.start_ts DESC",
    )?;
    let rows = stmt
        .query_map(params![since, f.host_id, f.service_id], |r| {
            let (start, end): (i64, i64) = (r.get(3)?, r.get(4)?);
            let status = if end <= ts {
                "ended"
            } else if start <= ts {
                "active"
            } else {
                "scheduled"
            };
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "kind": if r.get::<_, Option<i64>>(1)?.is_some() { "host" } else { "service" },
                "service_id": r.get::<_, Option<i64>>(2)?,
                "start_ts": start,
                "end_ts": end,
                "author": r.get::<_, String>(5)?,
                "comment": r.get::<_, String>(6)?,
                "created_at": r.get::<_, i64>(7)?,
                "host_id": r.get::<_, i64>(8)?,
                "host_name": r.get::<_, String>(9)?,
                "service_name": r.get::<_, Option<String>>(10)?,
                "status": status,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
pub struct DowntimeInput {
    host_id: Option<i64>,
    service_id: Option<i64>,
    /// Defaults to now.
    start_ts: Option<i64>,
    end_ts: i64,
    comment: String,
}

pub async fn create_downtime(State(state): State<AppState>, user: CurrentUser, Json(input): Json<DowntimeInput>) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let comment = require_comment(&input.comment)?;
    let ts = now();
    let start = input.start_ts.unwrap_or(ts).max(ts - 60);
    if input.end_ts <= start || input.end_ts <= ts {
        return Err(ApiError::BadRequest("the downtime must end in the future and after it starts".into()));
    }
    if input.end_ts - start > 366 * 86400 {
        return Err(ApiError::BadRequest("a downtime can last at most one year".into()));
    }
    let conn = state.db.conn();
    match (input.host_id, input.service_id) {
        (Some(h), None) => {
            conn.query_row("SELECT id FROM hosts WHERE id = ?1", params![h], |r| r.get::<_, i64>(0)).optional()?.ok_or(ApiError::NotFound)?;
        }
        (None, Some(s)) => {
            conn.query_row("SELECT id FROM services WHERE id = ?1", params![s], |r| r.get::<_, i64>(0)).optional()?.ok_or(ApiError::NotFound)?;
        }
        _ => return Err(ApiError::BadRequest("choose either a host or a service".into())),
    }
    conn.execute(
        "INSERT INTO downtimes (host_id, service_id, start_ts, end_ts, author, comment, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![input.host_id, input.service_id, start, input.end_ts, user.username, comment, ts],
    )?;
    let id = conn.last_insert_rowid();
    tracing::info!(
        "user '{}' scheduled downtime {id} for {} until {}: {comment}",
        user.username,
        input.host_id.map(|h| format!("host {h}")).unwrap_or_else(|| format!("service {}", input.service_id.unwrap_or(0))),
        input.end_ts
    );
    Ok(Json(json!({ "id": id })))
}

pub async fn delete_downtime(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let n = state.db.conn().execute("DELETE FROM downtimes WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    tracing::info!("user '{}' removed downtime {id}", user.username);
    Ok(Json(json!({ "ok": true })))
}
