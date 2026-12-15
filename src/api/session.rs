use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, HeaderValue},
    response::IntoResponse,
    Json,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{severity, ApiError, ApiResult};
use crate::{
    auth::{self, CurrentUser, SESSION_COOKIE},
    realms::{self, Realm, RealmKind},
    AppState,
};

#[derive(Deserialize)]
pub struct LoginRequest {
    username: String,
    password: String,
    /// "local" (default) or the ID of an LDAP realm.
    #[serde(default)]
    realm: String,
}

pub(super) fn session_cookie(state: &AppState, value: &str, max_age: i64) -> HeaderValue {
    let secure = if state.config.server.secure_cookies { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"
    ))
    .expect("valid cookie header")
}

/// Creates a session for the user and returns the cookie header.
pub(super) fn start_session(state: &AppState, user_id: i64) -> ApiResult<HeaderMap> {
    let lifetime = state.config.server.session_lifetime_hours.max(1);
    let token = auth::create_session(&state.db, user_id, lifetime)?;
    let mut headers = HeaderMap::new();
    headers.insert(header::SET_COOKIE, session_cookie(state, &token, lifetime * 3600));
    Ok(headers)
}

async fn login_failed(username: &str, realm: &str, reason: &str) -> ApiError {
    tracing::warn!("failed login for user '{username}' (realm {realm}): {reason}");
    // Slow down brute force attempts a little.
    tokio::time::sleep(Duration::from_millis(750)).await;
    ApiError::BadRequest("invalid username or password".into())
}

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<impl IntoResponse> {
    let ip = peer.ip();
    let s = state.settings.get();
    if state.throttle.is_banned(ip, s.login_max_attempts, s.login_ban_minutes) {
        tracing::warn!("login blocked for {ip}: too many failed attempts");
        return Err(ApiError::TooManyRequests("too many failed login attempts, try again later".into()));
    }
    let username = req.username.trim();
    let realm_id = match req.realm.trim() {
        "" => "local",
        r => r,
    };
    let user_id = if realm_id == "local" {
        let row = state
            .db
            .conn()
            .query_row(
                "SELECT id, password_hash FROM users WHERE username = ?1 AND enabled = 1 AND realm = 'local'",
                params![username],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        match row {
            Some((id, hash)) if auth::verify_password(&req.password, &hash) => id,
            _ => {
                state.throttle.record_failure(ip);
                return Err(login_failed(username, realm_id, "wrong credentials").await);
            }
        }
    } else {
        let realm = realms::get(&state.db, realm_id)?.filter(|r| r.enabled);
        let Some(realm @ Realm { kind: RealmKind::Ldap(config), .. }) = realm.as_ref() else {
            return Err(ApiError::BadRequest("unknown sign-in realm".into()));
        };
        let ext = match realms::ldap_authenticate(config, username, Some(&req.password)).await {
            Ok(found) => found.user,
            Err(e) => {
                let msg = format!("{e:#}");
                // Connection problems are worth showing; wrong credentials are not detailed.
                if msg.contains("invalid username or password") {
                    state.throttle.record_failure(ip);
                    return Err(login_failed(username, realm_id, &msg).await);
                }
                tracing::error!("LDAP realm '{realm_id}': {msg}");
                return Err(ApiError::BadRequest(format!("the directory of '{}' is not available right now", realm.name)));
            }
        };
        realms::provision(&state.db, realm, &ext).map_err(|e| ApiError::BadRequest(e.to_string()))?
    };
    state.throttle.clear(ip);
    let headers = start_session(&state, user_id)?;
    tracing::info!("user '{username}' logged in (realm {realm_id})");
    Ok((headers, Json(json!({ "ok": true }))))
}

pub async fn logout(State(state): State<AppState>, user: CurrentUser) -> ApiResult<impl IntoResponse> {
    auth::delete_session(&state.db, &user.token)?;
    let mut headers = HeaderMap::new();
    headers.insert(header::SET_COOKIE, session_cookie(&state, "", 0));
    Ok((headers, Json(json!({ "ok": true }))))
}

pub async fn me(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    let (email, uploaded_at, realm): (String, Option<i64>, String) = state.db.conn().query_row(
        "SELECT u.email, a.updated_at, u.realm FROM users u LEFT JOIN user_avatars a ON a.user_id = u.id WHERE u.id = ?1",
        params![user.id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let avatar_url = super::avatars::avatar_url(&state, user.id, &email, uploaded_at);
    let avatar_source = if uploaded_at.is_some() { "upload" } else if avatar_url.is_some() { "gravatar" } else { "none" };
    Ok(Json(json!({
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "email": email,
        "realm": realm,
        "avatar_url": avatar_url,
        "avatar_source": avatar_source,
        "gravatar_enabled": state.settings.get().gravatar_enabled,
        "role": user.role,
        "default_password": false,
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
    let (hash, realm): (String, String) = state.db.conn().query_row(
        "SELECT password_hash, realm FROM users WHERE id = ?1",
        params![user.id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if realm != "local" {
        return Err(ApiError::BadRequest(format!("your password is managed by the '{realm}' realm")));
    }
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
        let handling = crate::handling::Handling::load(&conn)?;
        for r in rows {
            let mut p = r?;
            let (sid, hid) = (p["id"].as_i64().unwrap_or(0), p["host_id"].as_i64().unwrap_or(0));
            let ack = handling.service_ack(sid).cloned();
            let downtime = handling.service_downtime(sid, hid);
            p["handled"] = json!(ack.is_some() || downtime.is_some());
            p["ack"] = json!(ack);
            p["downtime"] = json!(downtime);
            problems.push(p);
        }
        // Unhandled problems first.
        problems.sort_by_key(|p| p["handled"].as_bool().unwrap_or(false));
    }

    Ok(Json(json!({
        "hosts": { "total": host_worst.len(), "counts": host_counts },
        "services": { "total": service_counts.values().sum::<i64>(), "counts": service_counts },
        "groups": groups,
        "problems": problems,
    })))
}
