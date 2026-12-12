//! The signed-in user's own account: profile and API keys.

use axum::{
    extract::{Path, State},
    Json,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{require_name, users::validate_email, ApiError, ApiResult};
use crate::{
    auth::{self, CurrentUser, Role},
    db::now,
    AppState,
};

#[derive(Deserialize)]
pub struct ProfileInput {
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    email: String,
}

pub async fn update_profile(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(input): Json<ProfileInput>,
) -> ApiResult<Json<Value>> {
    user.require_session()?;
    let display_name = input.display_name.trim();
    if display_name.chars().count() > 128 {
        return Err(ApiError::BadRequest("display name is too long".into()));
    }
    let email = validate_email(&input.email)?;
    state.db.conn().execute(
        "UPDATE users SET display_name = ?1, email = ?2 WHERE id = ?3",
        params![display_name, email, user.id],
    )?;
    tracing::info!("user '{}' updated their profile", user.username);
    let uploaded_at: Option<i64> = state
        .db
        .conn()
        .query_row("SELECT updated_at FROM user_avatars WHERE user_id = ?1", params![user.id], |r| r.get(0))
        .optional()?;
    let avatar_url = super::avatars::avatar_url(&state, user.id, &email, uploaded_at);
    let avatar_source = if uploaded_at.is_some() { "upload" } else if avatar_url.is_some() { "gravatar" } else { "none" };
    Ok(Json(json!({ "display_name": display_name, "email": email, "avatar_url": avatar_url, "avatar_source": avatar_source })))
}

pub async fn list_api_keys(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    user.require_session()?;
    let conn = state.db.conn();
    let mut stmt = conn.prepare(
        "SELECT id, name, prefix, role, created_at, expires_at, last_used FROM api_keys WHERE user_id = ?1 ORDER BY created_at DESC",
    )?;
    let ts = now();
    let keys = stmt
        .query_map(params![user.id], |r| {
            let expires_at: Option<i64> = r.get(5)?;
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "prefix": r.get::<_, String>(2)?,
                "role": r.get::<_, String>(3)?,
                "created_at": r.get::<_, i64>(4)?,
                "expires_at": expires_at,
                "expired": expires_at.is_some_and(|e| e <= ts),
                "last_used": r.get::<_, Option<i64>>(6)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!(keys)))
}

#[derive(Deserialize)]
pub struct ApiKeyInput {
    name: String,
    role: String,
    /// Days until the key expires; 0 or missing means it never expires.
    #[serde(default)]
    expires_days: i64,
}

pub async fn create_api_key(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(input): Json<ApiKeyInput>,
) -> ApiResult<Json<Value>> {
    user.require_session()?;
    let name = require_name("name", &input.name, 64)?;
    let role = Role::parse(&input.role).ok_or_else(|| ApiError::BadRequest("access must be viewer, editor or admin".into()))?;
    if role > user.role {
        return Err(ApiError::BadRequest(format!("a key cannot have more access than your own role ({})", user.role.as_str())));
    }
    if !(0..=3650).contains(&input.expires_days) {
        return Err(ApiError::BadRequest("expiry must be between 0 (never) and 3650 days".into()));
    }
    let count: i64 = state.db.conn().query_row("SELECT COUNT(*) FROM api_keys WHERE user_id = ?1", params![user.id], |r| r.get(0))?;
    if count >= 50 {
        return Err(ApiError::BadRequest("you already have 50 API keys; revoke unused ones first".into()));
    }
    let (key, prefix, hash) = auth::new_api_key();
    let ts = now();
    let expires_at = (input.expires_days > 0).then(|| ts + input.expires_days * 86400);
    let conn = state.db.conn();
    conn.execute(
        "INSERT INTO api_keys (user_id, name, prefix, token_hash, role, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![user.id, name, prefix, hash, role.as_str(), ts, expires_at],
    )?;
    let id = conn.last_insert_rowid();
    tracing::info!("user '{}' created API key '{name}' ({prefix}…, {})", user.username, role.as_str());
    Ok(Json(json!({
        "id": id, "name": name, "prefix": prefix, "role": role.as_str(), "created_at": ts,
        "expires_at": expires_at, "last_used": null, "expired": false,
        // Only returned once; the server keeps the hash.
        "key": key,
    })))
}

pub async fn delete_api_key(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require_session()?;
    let n = state.db.conn().execute("DELETE FROM api_keys WHERE id = ?1 AND user_id = ?2", params![id, user.id])?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    tracing::info!("user '{}' revoked API key {id}", user.username);
    Ok(Json(json!({ "ok": true })))
}
