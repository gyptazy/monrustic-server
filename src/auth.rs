use anyhow::Result;
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{extract::FromRequestParts, http::request::Parts};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde::Serialize;

use crate::{
    api::ApiError,
    db::{now, Db},
    AppState,
};

pub const SESSION_COOKIE: &str = "monrustic_session";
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
    #[serde(skip)]
    pub token: String,
}

impl CurrentUser {
    pub fn require(&self, role: Role) -> Result<(), ApiError> {
        if self.role >= role {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }
}

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let token = session_token_from_parts(parts).ok_or(ApiError::Unauthorized)?;
        let user = {
            let conn = state.db.conn();
            conn.query_row(
                "SELECT u.id, u.username, u.display_name FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.token = ?1 AND s.expires_at > ?2 AND u.enabled = 1",
                params![token, now()],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
            )
            .optional()?
        };
        let (id, username, display_name) = user.ok_or(ApiError::Unauthorized)?;
        let role = effective_role(&state.db, id)?;
        Ok(CurrentUser { id, username, display_name, role, token })
    }
}
