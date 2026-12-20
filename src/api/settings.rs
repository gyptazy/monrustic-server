//! Server settings that can be changed at runtime from the web interface.

use std::net::IpAddr;

use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{ApiError, ApiResult};
use crate::{
    auth::{CurrentUser, Role},
    scheduler,
    settings::Settings,
    AppState,
};

fn response(state: &AppState) -> Value {
    let mut listeners: Vec<String> = state.listeners.addrs().iter().map(|a| a.to_string()).collect();
    listeners.sort();
    json!({
        "settings": state.settings.get(),
        "listeners": listeners,
        "defaults": Settings::from_config(&state.config),
    })
}

pub async fn get_settings(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    Ok(Json(response(&state)))
}

#[derive(Deserialize)]
pub struct SettingsInput {
    port: u32,
    listen_addresses: Vec<String>,
    agents_enabled: bool,
    /// Omitted: keep the current value.
    #[serde(default)]
    agent_address: Option<String>,
    history_retention_days: i64,
    #[serde(default)]
    gravatar_enabled: bool,
    #[serde(default)]
    login_max_attempts: u32,
    #[serde(default)]
    login_ban_minutes: u32,
    #[serde(default)]
    api_rate_limit_rpm: u32,
}

pub async fn update_settings(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(input): Json<SettingsInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let mut addresses: Vec<IpAddr> = Vec::new();
    for a in &input.listen_addresses {
        let a = a.trim().trim_start_matches('[').trim_end_matches(']');
        if a.is_empty() {
            continue;
        }
        let ip: IpAddr = a.parse().map_err(|_| ApiError::BadRequest(format!("'{a}' is not an IPv4 or IPv6 address")))?;
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
    }
    let old = state.settings.get();
    let new = Settings {
        port: u16::try_from(input.port).map_err(|_| ApiError::BadRequest("port must be between 1 and 65535".into()))?,
        listen_addresses: addresses,
        agents_enabled: input.agents_enabled,
        agent_address: input.agent_address.map_or(old.agent_address.clone(), |a| a.trim().to_string()),
        history_retention_days: input.history_retention_days,
        gravatar_enabled: input.gravatar_enabled,
        login_max_attempts: input.login_max_attempts,
        login_ban_minutes: input.login_ban_minutes,
        api_rate_limit_rpm: input.api_rate_limit_rpm,
    };
    new.validate().map_err(ApiError::BadRequest)?;

    // Switch the listeners first: nothing is saved when the new addresses cannot be bound.
    if new.socket_addrs() != old.socket_addrs() {
        state
            .listeners
            .apply(&new.socket_addrs())
            .await
            .map_err(|e| ApiError::BadRequest(format!("cannot listen there, nothing was changed: {e:#}")))?;
    }
    new.save(&state.db).map_err(ApiError::Internal)?;
    state.settings.set(new.clone());
    tracing::info!(
        "user '{}' changed settings: listen {:?}, agents {} at {}, history {} days, gravatar {}, login throttle {}/{} min, api rate limit {} rpm",
        user.username,
        new.socket_addrs(),
        if new.agents_enabled { "allowed" } else { "denied" },
        if new.agent_address.is_empty() { "<browser host>" } else { &new.agent_address },
        new.history_retention_days,
        if new.gravatar_enabled { "on" } else { "off" },
        new.login_max_attempts,
        new.login_ban_minutes,
        new.api_rate_limit_rpm,
    );
    if new.gravatar_enabled != old.gravatar_enabled {
        super::avatars::clear_cache();
    }
    if new.history_retention_days < old.history_retention_days {
        let db = state.db.clone();
        let days = new.history_retention_days;
        tokio::task::spawn_blocking(move || {
            if let Err(e) = scheduler::housekeeping(&db, days) {
                tracing::error!("housekeeping: {e}");
            }
        });
    }
    Ok(Json(response(&state)))
}
