//! Profile pictures: uploaded by the user, or fetched from Gravatar when allowed.
//!
//! Gravatar images are fetched by the server and served from here, so browsers never
//! contact Gravatar themselves and the page keeps its strict content security policy.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{ApiError, ApiResult};
use crate::{auth::CurrentUser, db::now, AppState};

const MAX_UPLOAD: usize = 1024 * 1024;
const GRAVATAR_TTL: Duration = Duration::from_secs(3600);

type Image = (String, Vec<u8>);
/// Fetch time and image (`None`: the address has no Gravatar) by email hash.
type GravatarCache = HashMap<String, (Instant, Option<Image>)>;

/// Gravatar responses by email hash, including "no Gravatar" answers.
static GRAVATAR_CACHE: Mutex<Option<GravatarCache>> = Mutex::new(None);

pub fn clear_cache() {
    *GRAVATAR_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn email_hash(email: &str) -> String {
    Sha256::digest(email.trim().to_lowercase().as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// URL of a user's profile picture, or `None` when the initial letter should be shown.
/// The query string changes with the picture, so browsers can cache it.
pub fn avatar_url(state: &AppState, user_id: i64, email: &str, uploaded_at: Option<i64>) -> Option<String> {
    if let Some(ts) = uploaded_at {
        return Some(format!("/api/users/{user_id}/avatar?v={ts}"));
    }
    if state.settings.get().gravatar_enabled && !email.trim().is_empty() {
        return Some(format!("/api/users/{user_id}/avatar?g={}", &email_hash(email)[..12]));
    }
    None
}

/// Detects the image type from its content; the declared content type is not trusted.
fn sniff(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if data.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if data.len() > 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        Some("image/webp")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else {
        None
    }
}

pub async fn upload(State(state): State<AppState>, user: CurrentUser, body: Bytes) -> ApiResult<Json<Value>> {
    user.require_session()?;
    if body.len() > MAX_UPLOAD {
        return Err(ApiError::BadRequest("the picture must be smaller than 1 MB".into()));
    }
    let content_type = sniff(&body).ok_or_else(|| ApiError::BadRequest("upload a PNG, JPEG, WebP or GIF picture".into()))?;
    let ts = now();
    state.db.conn().execute(
        "INSERT INTO user_avatars (user_id, content_type, data, updated_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(user_id) DO UPDATE SET content_type = excluded.content_type, data = excluded.data, updated_at = excluded.updated_at",
        params![user.id, content_type, body.as_ref(), ts],
    )?;
    tracing::info!("user '{}' uploaded a profile picture ({} bytes)", user.username, body.len());
    Ok(Json(json!({ "avatar_url": format!("/api/users/{}/avatar?v={ts}", user.id), "avatar_source": "upload" })))
}

pub async fn remove(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    user.require_session()?;
    state.db.conn().execute("DELETE FROM user_avatars WHERE user_id = ?1", params![user.id])?;
    let email: String = state.db.conn().query_row("SELECT email FROM users WHERE id = ?1", params![user.id], |r| r.get(0))?;
    let url = avatar_url(&state, user.id, &email, None);
    Ok(Json(json!({ "avatar_source": if url.is_some() { "gravatar" } else { "none" }, "avatar_url": url })))
}

async fn fetch_gravatar(hash: &str) -> Option<Image> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent(concat!("Monrustic/", env!("CARGO_PKG_VERSION")))
        .build()
        .ok()?;
    // d=404: no generated placeholder, the web interface shows the initial instead.
    let resp = client.get(format!("https://gravatar.com/avatar/{hash}?s=256&d=404")).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let data = resp.bytes().await.ok()?;
    let content_type = sniff(&data)?;
    (data.len() <= MAX_UPLOAD).then(|| (content_type.to_string(), data.to_vec()))
}

fn image_response(content_type: String, data: Vec<u8>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, content_type.parse().expect("valid content type"));
    headers.insert(header::CACHE_CONTROL, "private, max-age=3600".parse().expect("valid header"));
    (headers, data).into_response()
}

pub async fn get(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Response> {
    let (uploaded, email) = {
        let conn = state.db.conn();
        let uploaded: Option<Image> = conn
            .query_row("SELECT content_type, data FROM user_avatars WHERE user_id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let email: Option<String> = conn.query_row("SELECT email FROM users WHERE id = ?1", params![id], |r| r.get(0)).optional()?;
        (uploaded, email)
    };
    if let Some((ct, data)) = uploaded {
        return Ok(image_response(ct, data));
    }
    let email = email.ok_or(ApiError::NotFound)?;
    if !state.settings.get().gravatar_enabled || email.trim().is_empty() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let hash = email_hash(&email);
    let cached = GRAVATAR_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|c| c.get(&hash).filter(|(at, _)| at.elapsed() < GRAVATAR_TTL).map(|(_, img)| img.clone()));
    let image = match cached {
        Some(img) => img,
        None => {
            let img = fetch_gravatar(&hash).await;
            let mut cache = GRAVATAR_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            let cache = cache.get_or_insert_with(HashMap::new);
            cache.retain(|_, (at, _)| at.elapsed() < GRAVATAR_TTL);
            cache.insert(hash, (Instant::now(), img.clone()));
            img
        }
    };
    Ok(match image {
        Some((ct, data)) => image_response(ct, data),
        None => StatusCode::NOT_FOUND.into_response(),
    })
}
