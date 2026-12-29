//! API endpoints for database configuration.
//!
//! GET  /api/database        — return current engine and (masked) postgres_url
//! POST /api/database/test   — test a PostgreSQL connection string
//! PUT  /api/database        — persist config to the YAML file and restart

use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{ApiError, ApiResult};
use crate::{
    auth::{CurrentUser, Role},
    db_postgres,
    AppState,
};

// ---------------------------------------------------------------------------
// GET /api/database
// ---------------------------------------------------------------------------

pub async fn get_database_config(
    State(state): State<AppState>,
    user: CurrentUser,
) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;
    let db_cfg = &state.config.database;
    Ok(Json(json!({
        "engine": db_cfg.engine,
        "postgres_url": db_postgres::mask_password(&db_cfg.postgres_url),
    })))
}

// ---------------------------------------------------------------------------
// POST /api/database/test
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct DbTestInput {
    pub postgres_url: String,
}

pub async fn test_database_connection(
    State(_state): State<AppState>,
    user: CurrentUser,
    Json(input): Json<DbTestInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;

    let url = input.postgres_url.trim().to_string();
    if url.is_empty() {
        return Err(ApiError::BadRequest("postgres_url must not be empty".into()));
    }

    match sqlx::PgPool::connect(&url).await {
        Ok(pool) => {
            pool.close().await;
            Ok(Json(json!({ "ok": true, "message": "Connection successful" })))
        }
        Err(e) => Ok(Json(json!({ "ok": false, "message": e.to_string() }))),
    }
}

// ---------------------------------------------------------------------------
// PUT /api/database
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct DbInput {
    pub engine: String,
    #[serde(default)]
    pub postgres_url: String,
}

pub async fn update_database_config(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(input): Json<DbInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Admin)?;

    let engine = input.engine.trim().to_string();
    if engine != "sqlite" && engine != "postgres" {
        return Err(ApiError::BadRequest(
            "engine must be 'sqlite' or 'postgres'".into(),
        ));
    }

    // For postgres: test connection and initialise schema before writing config.
    if engine == "postgres" {
        let url = input.postgres_url.trim().to_string();
        if url.is_empty() {
            return Err(ApiError::BadRequest(
                "postgres_url is required when engine is 'postgres'".into(),
            ));
        }
        // Test and initialise the schema; propagate errors as 400 Bad Request so
        // the operator can fix the connection string without crashing the service.
        db_postgres::connect_and_init(&url).await.map_err(|e| {
            ApiError::BadRequest(format!("PostgreSQL connection/init failed: {e:#}"))
        })?;
    }

    // Write database section to the YAML config file.
    write_database_config(&state, &engine, &input.postgres_url.trim().to_string())
        .map_err(|e| ApiError::Internal(e))?;

    // Trigger a non-blocking service restart so the server picks up the new engine.
    // We intentionally do not wait for the process — the client will simply lose the
    // connection and reconnect once the service comes back up.
    spawn_restart();

    tracing::info!(
        "user '{}' switched database engine to '{}'; service restart triggered",
        user.username,
        engine
    );

    Ok(Json(json!({
        "ok": true,
        "message": "Configuration saved. The service is restarting — reconnect in a few seconds."
    })))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Read the YAML config file, update the `database` section and write it back.
fn write_database_config(
    state: &AppState,
    engine: &str,
    postgres_url: &str,
) -> anyhow::Result<()> {
    use anyhow::Context;

    let path = state.config_path.as_ref();

    // Read existing config (or use an empty mapping if the file is missing).
    let raw = if path.exists() {
        std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?
    } else {
        String::new()
    };

    let mut doc: serde_yml::Value = if raw.is_empty() {
        serde_yml::Value::Mapping(serde_yml::Mapping::new())
    } else {
        serde_yml::from_str(&raw)
            .with_context(|| format!("parsing config file {}", path.display()))?
    };

    // Ensure top-level is a mapping.
    let mapping = doc
        .as_mapping_mut()
        .ok_or_else(|| anyhow::anyhow!("config file root is not a YAML mapping"))?;

    // Build the new database sub-mapping.
    let mut db_map = serde_yml::Mapping::new();
    db_map.insert(
        "path",
        serde_yml::Value::String(
            state
                .config
                .database
                .path
                .to_string_lossy()
                .into_owned(),
        ),
    );
    db_map.insert(
        "engine",
        serde_yml::Value::String(engine.to_string()),
    );
    if engine == "postgres" {
        db_map.insert(
            "postgres_url",
            serde_yml::Value::String(postgres_url.to_string()),
        );
    }

    mapping.insert(
        "database",
        serde_yml::Value::Mapping(db_map),
    );

    let updated =
        serde_yml::to_string(&doc).context("serialising updated config to YAML")?;
    std::fs::write(path, updated)
        .with_context(|| format!("writing config file {}", path.display()))?;

    Ok(())
}

/// Exit the process cleanly so systemd (Restart=always) brings it back up with the new config.
fn spawn_restart() {
    tokio::spawn(async move {
        // Give the HTTP response time to be flushed before we exit.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        tracing::info!("exiting for database engine switch; systemd will restart the service");
        std::process::exit(0);
    });
}
