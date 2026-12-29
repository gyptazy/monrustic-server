mod account;
mod alerting;
mod avatars;
mod database;
mod handling;
pub(crate) mod hosts;
mod realms;
mod services;
mod session;
mod settings;
mod updates;
pub(crate) mod users;

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use serde_json::json;

use crate::AppState;

#[derive(Debug)]
pub enum ApiError {
    Unauthorized,
    Forbidden,
    NotFound,
    BadRequest(String),
    Conflict(String),
    TooManyRequests(String),
    Internal(anyhow::Error),
}

pub type ApiResult<T> = Result<T, ApiError>;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (code, msg) = match self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "authentication required".to_string()),
            ApiError::Forbidden => (StatusCode::FORBIDDEN, "insufficient permissions".to_string()),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not found".to_string()),
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, m),
            ApiError::TooManyRequests(m) => (StatusCode::TOO_MANY_REQUESTS, m),
            ApiError::Internal(e) => {
                tracing::error!("internal error: {e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error".to_string())
            }
        };
        (code, Json(json!({ "error": msg }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError::Internal(e)
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(f, _) = &e {
            if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                || f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
            {
                return ApiError::Conflict("an entry with this name already exists".into());
            }
            if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY {
                return ApiError::BadRequest("referenced object does not exist".into());
            }
        }
        if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
            return ApiError::NotFound;
        }
        ApiError::Internal(e.into())
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        ApiError::Internal(e.into())
    }
}

/// Trims a required name-like field and enforces a sane length.
pub fn require_name(field: &str, value: &str, max: usize) -> ApiResult<String> {
    let v = value.trim();
    if v.is_empty() {
        return Err(ApiError::BadRequest(format!("{field} must not be empty")));
    }
    if v.chars().count() > max {
        return Err(ApiError::BadRequest(format!("{field} must be at most {max} characters")));
    }
    Ok(v.to_string())
}

/// Severity ordering used to aggregate states (higher is worse).
pub fn severity(status: &str) -> u8 {
    match status {
        "CRITICAL" => 4,
        "UNKNOWN" => 3,
        "WARNING" => 2,
        "PENDING" => 1,
        _ => 0,
    }
}

pub async fn rate_limit_middleware(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let rpm = state.settings.get().api_rate_limit_rpm;
    if state.rate_limiter.check_and_record(peer.ip(), rpm) {
        return ApiError::TooManyRequests("rate limit exceeded, try again later".into()).into_response();
    }
    next.run(req).await
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "name": "Monrustic", "version": env!("CARGO_PKG_VERSION") }))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/login", post(session::login))
        .route("/api/auth/realms", get(realms::public_list))
        .route("/api/auth/oidc/{id}/start", get(realms::oidc_start))
        .route("/api/auth/oidc/{id}/callback", get(realms::oidc_callback))
        .route("/api/services/{id}/acknowledge", post(handling::ack_service).delete(handling::unack_service))
        .route("/api/hosts/{id}/acknowledge", post(handling::ack_host).delete(handling::unack_host))
        .route("/api/downtimes", get(handling::list_downtimes).post(handling::create_downtime))
        .route("/api/downtimes/{id}", delete(handling::delete_downtime))
        .route("/api/alerting", get(alerting::get).put(alerting::update))
        .route("/api/alerting/test", post(alerting::test))
        .route("/api/alerting/log", get(alerting::log))
        .route("/api/realms", get(realms::list).post(realms::create))
        .route("/api/realms/{id}", put(realms::update).delete(realms::delete))
        .route("/api/realms/{id}/test", post(realms::test))
        .route("/api/logout", post(session::logout))
        .route("/api/me", get(session::me))
        .route("/api/me/password", post(session::change_password))
        .route("/api/me/profile", put(account::update_profile))
        .route("/api/me/avatar", put(avatars::upload).delete(avatars::remove))
        .route("/api/users/{id}/avatar", get(avatars::get))
        .route("/api/me/api-keys", get(account::list_api_keys).post(account::create_api_key))
        .route("/api/me/api-keys/{id}", delete(account::delete_api_key))
        .route("/api/summary", get(session::summary))
        .route("/api/settings", get(settings::get_settings).put(settings::update_settings))
        .route("/api/about", get(updates::about))
        .route("/api/update-check", get(updates::update_check))
        .route("/api/check-types", get(services::check_types))
        .route("/api/check-types/reload", post(services::reload_plugins))
        .route("/api/os-types", get(hosts::os_types))
        .route("/api/hosts", get(hosts::list_hosts).post(hosts::create_host))
        .route("/api/hosts/{id}", get(hosts::get_host).put(hosts::update_host).delete(hosts::delete_host))
        .route(
            "/api/hosts/{id}/agent-key",
            post(hosts::generate_agent_key).put(hosts::set_agent_public_key).delete(hosts::delete_agent_key),
        )
        .route("/api/agent-server", get(hosts::agent_server))
        .route("/api/hostgroups", get(hosts::list_groups).post(hosts::create_group))
        .route("/api/hostgroups/{id}", get(hosts::get_group).put(hosts::update_group).delete(hosts::delete_group))
        .route("/api/services", get(services::list_services).post(services::create_service))
        .route(
            "/api/services/{id}",
            get(services::get_service).put(services::update_service).delete(services::delete_service),
        )
        .route("/api/services/{id}/check", post(services::check_now))
        .route("/api/services/{id}/history", get(services::history))
        .route("/api/users", get(users::list_users).post(users::create_user))
        .route("/api/users/{id}", axum::routing::put(users::update_user).delete(users::delete_user))
        .route("/api/usergroups", get(users::list_groups).post(users::create_group))
        .route("/api/usergroups/{id}", axum::routing::put(users::update_group).delete(users::delete_group))
        .route("/api/database", get(database::get_database_config).put(database::update_database_config))
        .route("/api/database/test", post(database::test_database_connection))
}
