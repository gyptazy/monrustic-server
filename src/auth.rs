use anyhow::Result;
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{extract::FromRequestParts, http::request::Parts};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    api::ApiError,
    db::{now, Db},
    AppState,
};

pub const SESSION_COOKIE: &str = "monrustic_session";
pub const API_KEY_PREFIX: &str = "mrk_";
pub const DEFAULT_ADMIN_USER: &str = "admin";
pub const DEFAULT_ADMIN_PASSWORD: &str = "password";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Editor,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Editor => "editor",
            Role::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "viewer" => Some(Role::Viewer),
            "editor" => Some(Role::Editor),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
}

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("hashing password: {e}"))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
        .unwrap_or(false)
}

pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Creates a new API key and returns (full key, display prefix, hash to store).
pub fn new_api_key() -> (String, String, String) {
    let key = format!("{API_KEY_PREFIX}{}", random_token(24));
    let prefix = key[..API_KEY_PREFIX.len() + 8].to_string();
    let hash = hash_api_key(&key);
    (key, prefix, hash)
}

/// API keys are long random values, so a plain SHA-256 is enough to store them safely.
pub fn hash_api_key(key: &str) -> String {
    Sha256::digest(key.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Creates the default administrator on an empty user database.
pub fn ensure_default_admin(db: &Db) -> Result<()> {
    let conn = db.conn();
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    if count == 0 {
        let hash = hash_password(DEFAULT_ADMIN_PASSWORD)?;
        conn.execute(
            "INSERT INTO users (username, display_name, password_hash, role, created_at) VALUES (?1, 'Administrator', ?2, 'admin', ?3)",
            params![DEFAULT_ADMIN_USER, hash, now()],
        )?;
        tracing::warn!(
            "created default user '{DEFAULT_ADMIN_USER}' with password '{DEFAULT_ADMIN_PASSWORD}' - change it after the first login"
        );
    }
    Ok(())
}

pub fn create_session(db: &Db, user_id: i64, lifetime_hours: i64) -> Result<String> {
    let token = random_token(32);
    let ts = now();
    let conn = db.conn();
    conn.execute(
        "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
        params![token, user_id, ts, ts + lifetime_hours * 3600],
    )?;
    conn.execute("UPDATE users SET last_login = ?1 WHERE id = ?2", params![ts, user_id])?;
    Ok(token)
}

pub fn delete_session(db: &Db, token: &str) -> Result<()> {
    db.conn().execute("DELETE FROM sessions WHERE token = ?1", params![token])?;
    Ok(())
}

/// Effective role of a user: the highest of the user's own role and the roles
/// of all user groups it belongs to.
pub fn effective_role(db: &Db, user_id: i64) -> Result<Role> {
    let conn = db.conn();
    let mut stmt = conn.prepare(
        "SELECT role FROM users WHERE id = ?1
         UNION ALL
         SELECT g.role FROM user_groups g JOIN user_group_members m ON m.group_id = g.id WHERE m.user_id = ?1",
    )?;
    let roles = stmt.query_map(params![user_id], |r| r.get::<_, String>(0))?;
    let mut best = Role::Viewer;
    for role in roles {
        if let Some(r) = Role::parse(&role?) {
            best = best.max(r);
        }
    }
    Ok(best)
}

pub fn session_token_from_parts(parts: &Parts) -> Option<String> {
    parts
        .headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == SESSION_COOKIE)
        .map(|(_, v)| v.to_string())
}

#[derive(Debug, Clone, Serialize)]
pub struct CurrentUser {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub role: Role,
    /// Session token; empty for requests authenticated with an API key.
    #[serde(skip)]
    pub token: String,
    /// Set when the request was authenticated with an API key.
    #[serde(skip)]
    pub api_key: Option<i64>,
}

impl CurrentUser {
    pub fn require(&self, role: Role) -> Result<(), ApiError> {
        if self.role >= role {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }

    /// Account management (password, profile, API keys) needs an interactive login,
    /// so a leaked API key cannot be used to take over the account.
    pub fn require_session(&self) -> Result<(), ApiError> {
        match self.api_key {
            None => Ok(()),
            Some(_) => Err(ApiError::BadRequest("this action is not available with an API key; sign in to the web interface".into())),
        }
    }
}

fn bearer_token(parts: &Parts) -> Option<String> {
    let value = parts.headers.get(axum::http::header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.trim().split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim().to_string())
}

fn user_from_api_key(state: &AppState, key: &str) -> Result<CurrentUser, ApiError> {
    let ts = now();
    let row = {
        let conn = state.db.conn();
        conn.query_row(
            "SELECT k.id, k.role, k.last_used, u.id, u.username, u.display_name FROM api_keys k JOIN users u ON u.id = k.user_id
             WHERE k.token_hash = ?1 AND (k.expires_at IS NULL OR k.expires_at > ?2) AND u.enabled = 1
               AND (u.realm = 'local' OR EXISTS (SELECT 1 FROM auth_realms r WHERE r.id = u.realm AND r.enabled = 1))",
            params![hash_api_key(key), ts],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?
    };
    let (key_id, key_role, last_used, id, username, display_name) = row.ok_or(ApiError::Unauthorized)?;
    if last_used.map_or(true, |t| ts - t >= 60) {
        state.db.conn().execute("UPDATE api_keys SET last_used = ?1 WHERE id = ?2", params![ts, key_id])?;
    }
    // A key never grants more than the user currently has.
    let role = effective_role(&state.db, id)?.min(Role::parse(&key_role).unwrap_or(Role::Viewer));
    Ok(CurrentUser { id, username, display_name, role, token: String::new(), api_key: Some(key_id) })
}

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        if let Some(key) = bearer_token(parts) {
            return user_from_api_key(state, &key);
        }
        let token = session_token_from_parts(parts).ok_or(ApiError::Unauthorized)?;
        let user = {
            let conn = state.db.conn();
            conn.query_row(
                "SELECT u.id, u.username, u.display_name FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.token = ?1 AND s.expires_at > ?2 AND u.enabled = 1
                   AND (u.realm = 'local' OR EXISTS (SELECT 1 FROM auth_realms r WHERE r.id = u.realm AND r.enabled = 1))",
                params![token, now()],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
            )
            .optional()?
        };
        let (id, username, display_name) = user.ok_or(ApiError::Unauthorized)?;
        let role = effective_role(&state.db, id)?;
        Ok(CurrentUser { id, username, display_name, role, token, api_key: None })
    }
}
