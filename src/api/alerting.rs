//! Alerting settings, test messages and the delivery log.

use axum::{extract::State, Json};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};

use super::{ApiError, ApiResult};
use crate::{
    alerting::{AlertSettings, SECRET_MASK},
    auth::{random_token, CurrentUser, Role},
    AppState,
};

fn response(state: &AppState) -> Value {
    json!({
        "settings": state.alerts.settings().masked(),
        "sendmail_path": state.config.alerting.sendmail_path,
        "sendmail_found": state.config.alerting.sendmail_path.exists(),
    })
}

pub async fn get(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    Ok(Json(response(&state)))
}

/// Restores masked secrets, gives new webhooks an id and validates.
fn prepare(state: &AppState, input: Value) -> ApiResult<AlertSettings> {
    let mut s: AlertSettings = serde_json::from_value(input).map_err(|e| ApiError::BadRequest(format!("invalid alerting settings: {e}")))?;
    s.restore_secrets(&state.alerts.settings());
    for w in &mut s.webhooks {
        if w.id.is_empty() {
            w.id = random_token(6);
        }
        w.name = w.name.trim().to_string();
        w.url = w.url.trim().to_string();
        // A masked URL that could not be restored (unknown webhook id) would replace the real one.
        if w.url.contains(SECRET_MASK) {
            return Err(ApiError::BadRequest(format!("enter the complete URL of webhook '{}'", w.name)));
        }
    }
    if s.email.smtp_password == SECRET_MASK {
        return Err(ApiError::BadRequest("enter the SMTP password".into()));
    }
    s.email.from = s.email.from.trim().to_string();
    s.email.recipients = s.email.recipients.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
    s.base_url = s.base_url.trim().trim_end_matches('/').to_string();
    s.validate().map_err(ApiError::BadRequest)?;
    Ok(s)
}

pub async fn update(State(state): State<AppState>, user: CurrentUser, Json(input): Json<Value>) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let s = prepare(&state, input)?;
    state.alerts.save(s).map_err(ApiError::Internal)?;
    tracing::info!("user '{}' changed the alerting settings", user.username);
    Ok(Json(response(&state)))
}

#[derive(Deserialize)]
pub struct TestInput {
    /// The settings as currently shown in the form (may be unsaved).
    settings: Value,
    /// "email" or a webhook id.
    channel: String,
}

pub async fn test(State(state): State<AppState>, user: CurrentUser, Json(input): Json<TestInput>) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let s = prepare(&state, input.settings)?;
    Ok(Json(match state.alerts.test(&s, &input.channel).await {
        Ok(msg) => json!({ "ok": true, "message": msg }),
        Err(e) => json!({ "ok": false, "message": format!("{e:#}") }),
    }))
}

pub async fn log(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let conn = state.db.conn();
    let mut stmt = conn.prepare("SELECT ts, subject, channel, ok, error FROM alert_log ORDER BY id DESC LIMIT 50")?;
    let rows = stmt
        .query_map(params![], |r| {
            Ok(json!({
                "ts": r.get::<_, i64>(0)?,
                "subject": r.get::<_, String>(1)?,
                "channel": r.get::<_, String>(2)?,
                "ok": r.get::<_, bool>(3)?,
                "error": r.get::<_, String>(4)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!(rows)))
}
