//! PostgreSQL backend: schema initialisation.
//!
//! The schema is semantically equivalent to the SQLite schema in `db.rs`,
//! adapted to PostgreSQL syntax:
//!   - `INTEGER PRIMARY KEY AUTOINCREMENT` → `BIGSERIAL PRIMARY KEY`
//!   - `BLOB`                              → `BYTEA`
//!   - Partial unique indexes (`WHERE …`)  → supported by PostgreSQL natively
//!   - `information_schema.columns` is used for migration checks instead of
//!     `pragma_table_info`.

use anyhow::{Context, Result};
use sqlx::PgPool;

/// DDL executed once against a fresh or existing PostgreSQL database.
/// Every statement is idempotent (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX
/// IF NOT EXISTS`, `DO $$ … IF NOT EXISTS …`).
const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id            BIGSERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL DEFAULT '',
    email         TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','editor','viewer')),
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    BIGINT NOT NULL,
    last_login    BIGINT,
    realm         TEXT NOT NULL DEFAULT 'local',
    external_id   TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS users_external
    ON users (realm, external_id)
    WHERE external_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS user_groups (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    role        TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','editor','viewer'))
);

CREATE TABLE IF NOT EXISTS user_group_members (
    group_id BIGINT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    user_id  BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS sessions (
    token      TEXT PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    address          TEXT NOT NULL,
    description      TEXT NOT NULL DEFAULT '',
    monitoring       TEXT NOT NULL DEFAULT 'passive' CHECK (monitoring IN ('active','passive')),
    os_type          TEXT NOT NULL DEFAULT '',
    enabled          INTEGER NOT NULL DEFAULT 1,
    agent_public_key TEXT,
    created_at       BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_groups (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS host_group_members (
    group_id BIGINT NOT NULL REFERENCES host_groups(id) ON DELETE CASCADE,
    host_id  BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, host_id)
);

CREATE TABLE IF NOT EXISTS auth_realms (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 1,
    type       TEXT NOT NULL CHECK (type IN ('ldap','oidc')),
    config     TEXT NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_avatars (
    user_id      BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    content_type TEXT NOT NULL,
    data         BYTEA NOT NULL,
    updated_at   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id         BIGSERIAL PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    prefix     TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    role       TEXT NOT NULL CHECK (role IN ('admin','editor','viewer')),
    created_at BIGINT NOT NULL,
    expires_at BIGINT,
    last_used  BIGINT
);

CREATE TABLE IF NOT EXISTS services (
    id          BIGSERIAL PRIMARY KEY,
    host_id     BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    check_type  TEXT NOT NULL,
    params      TEXT NOT NULL DEFAULT '{}',
    interval_s  INTEGER NOT NULL DEFAULT 60,
    timeout_s   INTEGER NOT NULL DEFAULT 10,
    enabled     INTEGER NOT NULL DEFAULT 1,
    status      TEXT NOT NULL DEFAULT 'PENDING',
    message     TEXT NOT NULL DEFAULT '',
    metrics     TEXT NOT NULL DEFAULT '[]',
    last_check  BIGINT,
    last_change BIGINT,
    next_check  BIGINT,
    UNIQUE (host_id, name)
);

CREATE INDEX IF NOT EXISTS idx_services_host ON services(host_id);

CREATE TABLE IF NOT EXISTS acknowledgements (
    id         BIGSERIAL PRIMARY KEY,
    host_id    BIGINT REFERENCES hosts(id) ON DELETE CASCADE,
    service_id BIGINT REFERENCES services(id) ON DELETE CASCADE,
    state      TEXT NOT NULL,
    author     TEXT NOT NULL,
    comment    TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    CHECK ((host_id IS NULL) <> (service_id IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS acknowledgements_host
    ON acknowledgements (host_id)
    WHERE host_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS acknowledgements_service
    ON acknowledgements (service_id)
    WHERE service_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS downtimes (
    id         BIGSERIAL PRIMARY KEY,
    host_id    BIGINT REFERENCES hosts(id) ON DELETE CASCADE,
    service_id BIGINT REFERENCES services(id) ON DELETE CASCADE,
    start_ts   BIGINT NOT NULL,
    end_ts     BIGINT NOT NULL,
    author     TEXT NOT NULL,
    comment    TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    CHECK ((host_id IS NULL) <> (service_id IS NULL))
);

CREATE INDEX IF NOT EXISTS downtimes_end ON downtimes (end_ts);

CREATE TABLE IF NOT EXISTS host_alert_state (
    host_id BIGINT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    state   TEXT NOT NULL,
    since   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_alert_state (
    service_id           BIGINT PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    state                TEXT NOT NULL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    alerted              INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS alert_log (
    id      BIGSERIAL PRIMARY KEY,
    ts      BIGINT NOT NULL,
    subject TEXT NOT NULL,
    channel TEXT NOT NULL,
    ok      INTEGER NOT NULL,
    error   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_parents (
    host_id   BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    parent_id BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    PRIMARY KEY (host_id, parent_id),
    CHECK (host_id <> parent_id)
);

CREATE TABLE IF NOT EXISTS check_results (
    id          BIGSERIAL PRIMARY KEY,
    service_id  BIGINT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    ts          BIGINT NOT NULL,
    status      TEXT NOT NULL,
    message     TEXT NOT NULL,
    duration_ms DOUBLE PRECISION NOT NULL,
    metrics     TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_check_results_service_ts ON check_results(service_id, ts);
"#;

/// Connect to PostgreSQL, run the schema DDL and return the pool.
pub async fn connect_and_init(url: &str) -> Result<PgPool> {
    let pool = PgPool::connect(url)
        .await
        .context("connecting to PostgreSQL")?;

    // Execute each statement individually — sqlx does not support multi-statement
    // strings via execute() without the `multi-statement` feature.
    for stmt in split_statements(SCHEMA) {
        sqlx::query(stmt)
            .execute(&pool)
            .await
            .with_context(|| format!("executing PostgreSQL schema statement: {stmt}"))?;
    }

    tracing::info!("PostgreSQL schema initialised");
    Ok(pool)
}

/// Split a SQL string on `;` boundaries, skipping empty chunks.
fn split_statements(sql: &str) -> Vec<&str> {
    sql.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Mask the password component of a PostgreSQL URL so it is safe to log or
/// return in an API response.
///
/// `postgres://user:secret@host/db` → `postgres://user:***@host/db`
/// URLs without a password are returned unchanged.
pub fn mask_password(url: &str) -> String {
    // Use a simple string scan rather than pulling in a URL crate.
    // Format: scheme://[user[:pass]@]host[:port]/db
    if let Some(at_pos) = url.rfind('@') {
        // Everything up to (but not including) `@`.
        let authority = &url[..at_pos];
        if let Some(colon_pos) = authority.rfind(':') {
            // Check that the colon is after `//` (i.e. it separates user:pass,
            // not scheme:// — the scheme colon is always followed by `//`).
            let after_colon = &authority[colon_pos + 1..];
            if !after_colon.starts_with("//") {
                let masked = format!("{}:***{}", &authority[..colon_pos], &url[at_pos..]);
                return masked;
            }
        }
    }
    url.to_string()
}
