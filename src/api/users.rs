use std::collections::BTreeMap;

use axum::{
    extract::{Path, State},
    Json,
};
use rusqlite::{params, Connection, Transaction};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{require_name, ApiError, ApiResult};
use crate::{
    auth::{self, CurrentUser, Role},
    db::now,
    AppState,
};

pub fn validate_password(pw: &str) -> ApiResult<()> {
    if pw.chars().count() < 12 {
        return Err(ApiError::BadRequest("password must be at least 12 characters long".into()));
    }
    if pw.len() > 1024 {
        return Err(ApiError::BadRequest("password is too long".into()));
    }
    Ok(())
}

/// Accepts an empty value or a plausible address (local@domain.tld); returns it trimmed.
pub fn validate_email(email: &str) -> ApiResult<String> {
    let e = email.trim();
    if e.is_empty() {
        return Ok(String::new());
    }
    let valid = e.len() <= 254
        && !e.chars().any(|c| c.is_whitespace() || c.is_control())
        && e.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.contains('@') && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
        });
    if valid {
        Ok(e.to_string())
    } else {
        Err(ApiError::BadRequest(format!("'{e}' is not a valid email address")))
    }
}

fn validate_role(role: &str) -> ApiResult<()> {
    Role::parse(role).map(|_| ()).ok_or_else(|| ApiError::BadRequest("role must be admin, editor or viewer".into()))
}

fn validate_username(name: &str) -> ApiResult<String> {
    let n = require_name("username", name, 64)?;
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')) {
        return Err(ApiError::BadRequest("username may only contain letters, digits and . _ - @".into()));
    }
    Ok(n)
}

/// Rolls back changes that would leave the system without an enabled administrator.
fn ensure_admin_left(tx: &Transaction) -> ApiResult<()> {
    let admins: i64 = tx.query_row(
        "SELECT COUNT(*) FROM users u WHERE u.enabled = 1 AND (u.role = 'admin' OR EXISTS (
            SELECT 1 FROM user_group_members m JOIN user_groups g ON g.id = m.group_id
            WHERE m.user_id = u.id AND g.role = 'admin'))",
        [],
        |r| r.get(0),
    )?;
    if admins == 0 {
        return Err(ApiError::BadRequest("at least one enabled administrator must remain".into()));
    }
    Ok(())
}

fn set_memberships(conn: &Connection, user_id: i64, groups: &[i64]) -> ApiResult<()> {
    conn.execute("DELETE FROM user_group_members WHERE user_id = ?1", params![user_id])?;
    for g in groups {
        conn.execute(
            "INSERT OR IGNORE INTO user_group_members (group_id, user_id) VALUES (?1, ?2)",
            params![g, user_id],
        )?;
    }
    Ok(())
}

fn load_users(state: &AppState, conn: &Connection) -> ApiResult<Vec<Value>> {
    let mut members: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    {
        let mut stmt = conn.prepare("SELECT user_id, group_id FROM user_group_members")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            let (u, g) = row?;
            members.entry(u).or_default().push(g);
        }
    }
    let mut stmt = conn.prepare(
        "SELECT u.id, u.username, u.display_name, u.email, u.role, u.enabled, u.created_at, u.last_login, a.updated_at, u.realm
         FROM users u LEFT JOIN user_avatars a ON a.user_id = u.id ORDER BY u.username COLLATE NOCASE",
    )?;
    let rows = stmt.query_map([], |r| {
        let id: i64 = r.get(0)?;
        let email: String = r.get(3)?;
        Ok(json!({
            "id": id,
            "username": r.get::<_, String>(1)?,
            "display_name": r.get::<_, String>(2)?,
            "avatar_url": super::avatars::avatar_url(state, id, &email, r.get::<_, Option<i64>>(8)?),
            "email": email,
            "realm": r.get::<_, String>(9)?,
            "role": r.get::<_, String>(4)?,
            "enabled": r.get::<_, bool>(5)?,
            "created_at": r.get::<_, i64>(6)?,
            "last_login": r.get::<_, Option<i64>>(7)?,
            "groups": members.get(&id).cloned().unwrap_or_default(),
        }))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub async fn list_users(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let conn = state.db.conn();
    Ok(Json(json!(load_users(&state, &conn)?)))
}

#[derive(Deserialize)]
pub struct UserInput {
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(default = "default_role")]
    role: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    groups: Vec<i64>,
}

fn default_role() -> String {
    "viewer".into()
}
fn default_true() -> bool {
    true
}

pub async fn create_user(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(input): Json<UserInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let username = validate_username(&input.username)?;
    validate_role(&input.role)?;
    validate_password(&input.password)?;
    let hash = auth::hash_password(&input.password)?;
    let mut conn = state.db.conn();
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO users (username, display_name, email, password_hash, role, enabled, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![username, input.display_name.trim(), validate_email(&input.email)?, hash, input.role, input.enabled, now()],
    )?;
    let id = tx.last_insert_rowid();
    set_memberships(&tx, id, &input.groups)?;
    tx.commit()?;
    tracing::info!("user '{}' created user '{username}'", user.username);
    Ok(Json(json!({ "id": id })))
}

pub async fn update_user(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<i64>,
    Json(input): Json<UserInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let username = validate_username(&input.username)?;
    validate_role(&input.role)?;
    let hash = if input.password.is_empty() {
        None
    } else {
        validate_password(&input.password)?;
        Some(auth::hash_password(&input.password)?)
    };
    let mut conn = state.db.conn();
    let tx = conn.transaction()?;
    if hash.is_some() {
        let realm: String = tx.query_row("SELECT realm FROM users WHERE id = ?1", params![id], |r| r.get(0))?;
        if realm != "local" {
            return Err(ApiError::BadRequest(format!("this user signs in through the '{realm}' realm and has no local password")));
        }
    }
    let n = tx.execute(
        "UPDATE users SET username = ?1, display_name = ?2, email = ?3, role = ?4, enabled = ?5 WHERE id = ?6",
        params![username, input.display_name.trim(), validate_email(&input.email)?, input.role, input.enabled, id],
    )?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    if let Some(hash) = hash {
        tx.execute("UPDATE users SET password_hash = ?1 WHERE id = ?2", params![hash, id])?;
        tx.execute("DELETE FROM sessions WHERE user_id = ?1 AND user_id <> ?2", params![id, user.id])?;
    }
    if !input.enabled {
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![id])?;
    }
    set_memberships(&tx, id, &input.groups)?;
    ensure_admin_left(&tx)?;
    tx.commit()?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn delete_user(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    if id == user.id {
        return Err(ApiError::BadRequest("you cannot delete your own account".into()));
    }
    let mut conn = state.db.conn();
    let tx = conn.transaction()?;
    let n = tx.execute("DELETE FROM users WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    ensure_admin_left(&tx)?;
    tx.commit()?;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// User groups
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct UserGroupInput {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_role")]
    role: String,
    #[serde(default)]
    members: Vec<i64>,
}

pub async fn list_groups(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let conn = state.db.conn();
    let mut members: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    {
        let mut stmt = conn.prepare("SELECT group_id, user_id FROM user_group_members")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            let (g, u) = row?;
            members.entry(g).or_default().push(u);
        }
    }
    let mut stmt = conn.prepare("SELECT id, name, description, role FROM user_groups ORDER BY name COLLATE NOCASE")?;
    let rows = stmt.query_map([], |r| {
        let id: i64 = r.get(0)?;
        Ok(json!({
            "id": id,
            "name": r.get::<_, String>(1)?,
            "description": r.get::<_, String>(2)?,
            "role": r.get::<_, String>(3)?,
            "members": members.get(&id).cloned().unwrap_or_default(),
        }))
    })?;
    Ok(Json(json!(rows.collect::<rusqlite::Result<Vec<_>>>()?)))
}

fn set_group_members(conn: &Connection, group_id: i64, members: &[i64]) -> ApiResult<()> {
    conn.execute("DELETE FROM user_group_members WHERE group_id = ?1", params![group_id])?;
    for u in members {
        conn.execute(
            "INSERT OR IGNORE INTO user_group_members (group_id, user_id) VALUES (?1, ?2)",
            params![group_id, u],
        )?;
    }
    Ok(())
}

pub async fn create_group(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(input): Json<UserGroupInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let name = require_name("name", &input.name, 128)?;
    validate_role(&input.role)?;
    let mut conn = state.db.conn();
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO user_groups (name, description, role) VALUES (?1, ?2, ?3)",
        params![name, input.description.trim(), input.role],
    )?;
    let id = tx.last_insert_rowid();
    set_group_members(&tx, id, &input.members)?;
    tx.commit()?;
    Ok(Json(json!({ "id": id })))
}

pub async fn update_group(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<i64>,
    Json(input): Json<UserGroupInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let name = require_name("name", &input.name, 128)?;
    validate_role(&input.role)?;
    let mut conn = state.db.conn();
    let tx = conn.transaction()?;
    let n = tx.execute(
        "UPDATE user_groups SET name = ?1, description = ?2, role = ?3 WHERE id = ?4",
        params![name, input.description.trim(), input.role, id],
    )?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    set_group_members(&tx, id, &input.members)?;
    ensure_admin_left(&tx)?;
    tx.commit()?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn delete_group(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let mut conn = state.db.conn();
    let tx = conn.transaction()?;
    let n = tx.execute("DELETE FROM user_groups WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    ensure_admin_left(&tx)?;
    tx.commit()?;
    Ok(Json(json!({ "ok": true })))
}
