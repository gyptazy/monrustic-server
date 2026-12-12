//! Authentication realms: administration, the public list for the login page and the
//! OpenID Connect redirect endpoints.

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};

use super::{session::start_session, ApiError, ApiResult};
use crate::{
    auth::{CurrentUser, Role},
    realms::{self, Realm, RealmKind},
    AppState,
};

/// Realms the login page offers (no authentication needed).
pub async fn public_list(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = realms::list(&state.db)?
        .into_iter()
        .filter(|r| r.enabled)
        .map(|r| json!({ "id": r.id, "name": r.name, "type": r.type_name() }))
        .collect();
    Ok(Json(json!(list)))
}

pub async fn list(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let counts: std::collections::HashMap<String, i64> = {
        let conn = state.db.conn();
        let mut stmt = conn.prepare("SELECT realm, COUNT(*) FROM users WHERE realm <> 'local' GROUP BY realm")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let list: Vec<Value> = realms::list(&state.db)?
        .into_iter()
        .map(|r| {
            let mut v = serde_json::to_value(r.masked()).unwrap_or_default();
            v["users"] = json!(counts.get(&r.id).copied().unwrap_or(0));
            v
        })
        .collect();
    Ok(Json(json!(list)))
}

fn parse_realm(input: Value) -> ApiResult<Realm> {
    serde_json::from_value(input).map_err(|e| ApiError::BadRequest(format!("invalid realm: {e}")))
}

pub async fn create(State(state): State<AppState>, user: CurrentUser, Json(input): Json<Value>) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let realm = parse_realm(input)?;
    realm.validate().map_err(ApiError::BadRequest)?;
    if realms::get(&state.db, &realm.id)?.is_some() {
        return Err(ApiError::Conflict(format!("a realm with the ID '{}' already exists", realm.id)));
    }
    realms::save(&state.db, &realm, true)?;
    tracing::info!("user '{}' created {} realm '{}'", user.username, realm.type_name(), realm.id);
    Ok(Json(serde_json::to_value(realm.masked())?))
}

pub async fn update(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    Json(mut input): Json<Value>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let stored = realms::get(&state.db, &id)?.ok_or(ApiError::NotFound)?;
    input["id"] = json!(id);
    let mut realm = parse_realm(input)?;
    realm.restore_secrets(&stored);
    realm.validate().map_err(ApiError::BadRequest)?;
    realms::save(&state.db, &realm, false)?;
    tracing::info!("user '{}' updated realm '{id}'", user.username);
    Ok(Json(serde_json::to_value(realm.masked())?))
}

/// Deleting a realm keeps its users (an admin may remove them) but they can no longer sign in.
pub async fn delete(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let n = state.db.conn().execute("DELETE FROM auth_realms WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    tracing::info!("user '{}' deleted realm '{id}'", user.username);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
pub struct TestInput {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

/// Checks a saved realm: LDAP connection, service bind and optionally a user lookup or sign-in;
/// for OIDC the discovery document and signing keys.
pub async fn test(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Option<Json<TestInput>>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let realm = realms::get(&state.db, &id)?.ok_or(ApiError::NotFound)?;
    let input = body.map(|b| b.0).unwrap_or_default();
    let result = match &realm.kind {
        RealmKind::Ldap(c) => {
            if input.username.trim().is_empty() {
                // Connection and service account only: search for a user that cannot exist.
                match realms::ldap_authenticate(c, "monrustic-connection-test-0", None).await {
                    Err(e) if format!("{e:#}").contains("invalid username or password") => {
                        json!({ "ok": true, "message": "Connected and searched the directory successfully." })
                    }
                    Ok(_) => json!({ "ok": true, "message": "Connected and searched the directory successfully." }),
                    Err(e) => json!({ "ok": false, "message": format!("{e:#}") }),
                }
            } else {
                let password = (!input.password.is_empty()).then_some(input.password.as_str());
                match realms::ldap_authenticate(c, &input.username, password).await {
                    Ok(found) => {
                        let role = c.provisioning.role_for(&found.user.groups);
                        let allowed = !(c.provisioning.require_group && role.is_none());
                        json!({
                            "ok": true,
                            "message": if password.is_some() { "User found and password accepted." } else { "User found (password not checked)." },
                            "dn": found.dn,
                            "user": found.user,
                            "role": role.map(|r| r.as_str()).unwrap_or(&c.provisioning.default_role),
                            "role_source": if role.is_some() { "group mapping" } else { "default role" },
                            "allowed": allowed,
                        })
                    }
                    Err(e) => json!({ "ok": false, "message": format!("{e:#}") }),
                }
            }
        }
        RealmKind::Oidc(c) => match realms::discover(&c.issuer_url, true).await {
            Ok(d) => json!({
                "ok": true,
                "message": "The provider's configuration was loaded.",
                "discovery": d,
                "callback_url": redirect_uri(&state, &realm, &headers),
            }),
            Err(e) => json!({ "ok": false, "message": format!("{e:#}") }),
        },
    };
    Ok(Json(result))
}

/// Callback URL registered at the provider: configured, or derived from the request
/// (honouring X-Forwarded-Proto/-Host from a reverse proxy).
fn redirect_uri(state: &AppState, realm: &Realm, headers: &HeaderMap) -> String {
    if let RealmKind::Oidc(c) = &realm.kind {
        if !c.redirect_url.trim().is_empty() {
            return c.redirect_url.trim().to_string();
        }
    }
    let h = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(|v| v.split(',').next().unwrap_or("").trim().to_string());
    let scheme = h("x-forwarded-proto").filter(|s| s == "https" || s == "http").unwrap_or_else(|| {
        if state.config.server.secure_cookies { "https".into() } else { "http".into() }
    });
    let host = h("x-forwarded-host").or_else(|| h("host")).unwrap_or_else(|| "localhost".into());
    format!("{scheme}://{host}/api/auth/oidc/{}/callback", realm.id)
}

fn redirect(to: &str) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    resp.headers_mut().insert(header::LOCATION, HeaderValue::from_str(to).unwrap_or(HeaderValue::from_static("/")));
    resp
}

/// Back to the login page with a message.
fn login_error(msg: &str) -> Response {
    let encoded: String = msg
        .bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect();
    redirect(&format!("/#/login?error={encoded}"))
}

pub async fn oidc_start(State(state): State<AppState>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let realm = match realms::get(&state.db, &id) {
        Ok(Some(r)) if r.enabled && matches!(r.kind, RealmKind::Oidc(_)) => r,
        _ => return login_error("This sign-in method is not available."),
    };
    let uri = redirect_uri(&state, &realm, &headers);
    match realms::oidc_start(&realm, &uri).await {
        Ok(url) => redirect(&url),
        Err(e) => {
            tracing::error!("OIDC realm '{id}': {e:#}");
            login_error(&format!("{} is not available right now.", realm.name))
        }
    }
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

pub async fn oidc_callback(State(state): State<AppState>, Path(id): Path<String>, Query(q): Query<CallbackQuery>) -> Response {
    let realm = match realms::get(&state.db, &id) {
        Ok(Some(r)) if r.enabled && matches!(r.kind, RealmKind::Oidc(_)) => r,
        _ => return login_error("This sign-in method is not available."),
    };
    if let Some(err) = q.error {
        return login_error(&format!("{}: {}", realm.name, q.error_description.unwrap_or(err)));
    }
    let (Some(st), Some(code)) = (q.state, q.code) else {
        return login_error("The sign-in response was incomplete.");
    };
    let ext = match realms::oidc_finish(&realm, &st, &code).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!("OIDC sign-in via realm '{id}' failed: {e:#}");
            return login_error(&format!("Sign-in with {} failed: {e}", realm.name));
        }
    };
    let user_id = match realms::provision(&state.db, &realm, &ext) {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!("OIDC user '{}' of realm '{id}' was not signed in: {e:#}", ext.login);
            return login_error(&e.to_string());
        }
    };
    match start_session(&state, user_id) {
        Ok(headers) => {
            tracing::info!("user '{}' logged in (realm {id})", ext.login);
            let mut resp = redirect("/#/dashboard");
            resp.headers_mut().extend(headers);
            resp
        }
        Err(_) => login_error("Could not create a session."),
    }
}
