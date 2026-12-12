use std::{collections::BTreeMap, time::Duration};

use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue},
    response::IntoResponse,
    Json,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{severity, ApiError, ApiResult};
use crate::{
    auth::{self, CurrentUser, DEFAULT_ADMIN_PASSWORD, SESSION_COOKIE},
    AppState,
};

#[derive(Deserialize)]
pub struct LoginRequest {
    username: String,
    password: String,
}

fn session_cookie(state: &AppState, value: &str, max_age: i64) -> HeaderValue {
    let secure = if state.config.server.secure_cookies { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"
    ))
    .expect("valid cookie header")
}

fn uses_default_password(state: &AppState, user_id: i64) -> ApiResult<bool> {
    let hash: String =
        state.db.conn().query_row("SELECT password_hash FROM users WHERE id = ?1", params![user_id], |r| r.get(0))?;
    Ok(auth::verify_password(DEFAULT_ADMIN_PASSWORD, &hash))
}

pub async fn login(State(state): State<AppState>, Json(req): Json<LoginRequest>) -> ApiResult<impl IntoResponse> {
    let row = state
        .db
        .conn()
        .query_row(
            "SELECT id, password_hash FROM users WHERE username = ?1 AND enabled = 1",
            params![req.username.trim()],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    let user_id = match row {
        Some((id, hash)) if auth::verify_password(&req.password, &hash) => id,
        _ => {
            tracing::warn!("failed login for user '{}'", req.username.trim());
            // Slow down brute force attempts a little.
            tokio::time::sleep(Duration::from_millis(750)).await;
            return Err(ApiError::BadRequest("invalid username or password".into()));
        }
    };
    let lifetime = state.config.server.session_lifetime_hours.max(1);
    let token = auth::create_session(&state.db, user_id, lifetime)?;
    let mut headers = HeaderMap::new();
    headers.insert(header::SET_COOKIE, session_cookie(&state, &token, lifetime * 3600));
    tracing::info!("user '{}' logged in", req.username.trim());
    Ok((headers, Json(json!({ "ok": true }))))
}

pub async fn logout(State(state): State<AppState>, user: CurrentUser) -> ApiResult<impl IntoResponse> {
    auth::delete_session(&state.db, &user.token)?;
    let mut headers = HeaderMap::new();
    headers.insert(header::SET_COOKIE, session_cookie(&state, "", 0));
    Ok((headers, Json(json!({ "ok": true }))))
}

pub async fn me(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    let default_pw = uses_default_password(&state, user.id)?;
    let (email, uploaded_at): (String, Option<i64>) = state.db.conn().query_row(
        "SELECT u.email, a.updated_at FROM users u LEFT JOIN user_avatars a ON a.user_id = u.id WHERE u.id = ?1",
        params![user.id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let avatar_url = super::avatars::avatar_url(&state, user.id, &email, uploaded_at);
    let avatar_source = if uploaded_at.is_some() { "upload" } else if avatar_url.is_some() { "gravatar" } else { "none" };
    Ok(Json(json!({
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "email": email,
        "avatar_url": avatar_url,
        "avatar_source": avatar_source,
        "gravatar_enabled": state.settings.get().gravatar_enabled,
        "role": user.role,
        "default_password": default_pw,
        "version": env!("CARGO_PKG_VERSION"),
        "agents_enabled": state.settings.get().agents_enabled,
    })))
}

#[derive(Deserialize)]
pub struct PasswordChange {
    current_password: String,
    new_password: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(req): Json<PasswordChange>,
) -> ApiResult<Json<Value>> {
    user.require_session()?;
    let hash: String =
        state.db.conn().query_row("SELECT password_hash FROM users WHERE id = ?1", params![user.id], |r| r.get(0))?;
    if !auth::verify_password(&req.current_password, &hash) {
        return Err(ApiError::BadRequest("current password is wrong".into()));
    }
    super::users::validate_password(&req.new_password)?;
    let new_hash = auth::hash_password(&req.new_password)?;
    let conn = state.db.conn();
    conn.execute("UPDATE users SET password_hash = ?1 WHERE id = ?2", params![new_hash, user.id])?;
    // Invalidate all other sessions of this user.
    conn.execute("DELETE FROM sessions WHERE user_id = ?1 AND token <> ?2", params![user.id, user.token])?;
    Ok(Json(json!({ "ok": true })))
}

/// Dashboard data: state counters, host group overview and current problems.
pub async fn summary(State(state): State<AppState>, _user: CurrentUser) -> ApiResult<Json<Value>> {
    let conn = state.db.conn();

    let mut service_counts: BTreeMap<String, i64> =
        ["OK", "WARNING", "CRITICAL", "UNKNOWN", "PENDING"].iter().map(|s| (s.to_string(), 0)).collect();
    let mut host_worst: BTreeMap<i64, String> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT h.id, h.monitoring, h.enabled, s.status, s.enabled FROM hosts h LEFT JOIN services s ON s.host_id = h.id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, bool>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<bool>>(4)?,
            ))
        })?;
        for row in rows {
            let (host_id, _monitoring, host_enabled, status, svc_enabled) = row?;
            let entry = host_worst.entry(host_id).or_insert_with(|| "PENDING".into());
            if let (Some(status), Some(true), true) = (status, svc_enabled, host_enabled) {
                *service_counts.entry(status.clone()).or_default() += 1;
                if entry == "PENDING" || severity(&status) > severity(entry) {
                    *entry = status;
                }
            }
        }
    }
    let mut host_counts: BTreeMap<String, i64> =
        ["OK", "WARNING", "CRITICAL", "UNKNOWN", "PENDING"].iter().map(|s| (s.to_string(), 0)).collect();
    for s in host_worst.values() {
        *host_counts.entry(s.clone()).or_default() += 1;
    }

    let mut groups = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT id, name FROM host_groups ORDER BY name COLLATE NOCASE")?;
        let gs: Vec<(i64, String)> =
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        let mut mstmt = conn.prepare("SELECT host_id FROM host_group_members WHERE group_id = ?1")?;
        for (id, name) in gs {
            let members: Vec<i64> =
                mstmt.query_map(params![id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            let mut counts: BTreeMap<String, i64> = BTreeMap::new();
            for h in &members {
                if let Some(s) = host_worst.get(h) {
                    *counts.entry(s.clone()).or_default() += 1;
                }
            }
            groups.push(json!({ "id": id, "name": name, "hosts": members.len(), "counts": counts }));
        }
    }

    let mut problems = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT s.id, s.name, s.status, s.message, s.last_change, s.last_check, h.id, h.name
             FROM services s JOIN hosts h ON h.id = s.host_id
             WHERE s.enabled = 1 AND h.enabled = 1 AND s.status IN ('WARNING','CRITICAL','UNKNOWN')
             ORDER BY CASE s.status WHEN 'CRITICAL' THEN 0 WHEN 'UNKNOWN' THEN 1 ELSE 2 END, s.last_change DESC
             LIMIT 100",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "status": r.get::<_, String>(2)?,
                "message": r.get::<_, String>(3)?,
                "last_change": r.get::<_, Option<i64>>(4)?,
                "last_check": r.get::<_, Option<i64>>(5)?,
                "host_id": r.get::<_, i64>(6)?,
                "host_name": r.get::<_, String>(7)?,
            }))
        })?;
        for r in rows {
            problems.push(r?);
        }
    }

    Ok(Json(json!({
        "hosts": { "total": host_worst.len(), "counts": host_counts },
        "services": { "total": service_counts.values().sum::<i64>(), "counts": service_counts },
        "groups": groups,
        "problems": problems,
    })))
}
