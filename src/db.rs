use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};

use anyhow::{Context, Result};
use rusqlite::Connection;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL DEFAULT '',
    email         TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','editor','viewer')),
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    INTEGER NOT NULL,
    last_login    INTEGER
);

CREATE TABLE IF NOT EXISTS user_groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    role        TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','editor','viewer'))
);

CREATE TABLE IF NOT EXISTS user_group_members (
    group_id INTEGER NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS sessions (
    token      TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    address     TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    monitoring  TEXT NOT NULL DEFAULT 'passive' CHECK (monitoring IN ('active','passive')),
    os_type     TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    agent_public_key TEXT,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS host_groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS host_group_members (
    group_id INTEGER NOT NULL REFERENCES host_groups(id) ON DELETE CASCADE,
    host_id  INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, host_id)
);

-- External authentication realms (LDAP / Active Directory, OpenID Connect).
CREATE TABLE IF NOT EXISTS auth_realms (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 1,
    type       TEXT NOT NULL CHECK (type IN ('ldap','oidc')),
    config     TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

-- Profile pictures uploaded by users.
CREATE TABLE IF NOT EXISTS user_avatars (
    user_id      INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    content_type TEXT NOT NULL,
    data         BLOB NOT NULL,
    updated_at   INTEGER NOT NULL
);

-- API keys for external tools. Only a SHA-256 hash of the key is stored.
CREATE TABLE IF NOT EXISTS api_keys (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    prefix     TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    role       TEXT NOT NULL CHECK (role IN ('admin','editor','viewer')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    last_used  INTEGER
);

-- Acknowledged problems (one per host or service), removed when the state changes.
CREATE TABLE IF NOT EXISTS acknowledgements (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id    INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
    service_id INTEGER REFERENCES services(id) ON DELETE CASCADE,
    state      TEXT NOT NULL,
    author     TEXT NOT NULL,
    comment    TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    CHECK ((host_id IS NULL) <> (service_id IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS acknowledgements_host ON acknowledgements (host_id) WHERE host_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS acknowledgements_service ON acknowledgements (service_id) WHERE service_id IS NOT NULL;

-- Planned downtimes of hosts (including their services) or single services.
CREATE TABLE IF NOT EXISTS downtimes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id    INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
    service_id INTEGER REFERENCES services(id) ON DELETE CASCADE,
    start_ts   INTEGER NOT NULL,
    end_ts     INTEGER NOT NULL,
    author     TEXT NOT NULL,
    comment    TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    CHECK ((host_id IS NULL) <> (service_id IS NULL))
);
CREATE INDEX IF NOT EXISTS downtimes_end ON downtimes (end_ts);

-- Last alerted state of every host, to detect host state changes.
CREATE TABLE IF NOT EXISTS host_alert_state (
    host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    state   TEXT NOT NULL,
    since   INTEGER NOT NULL
);

-- Last problem state an alert was sent for, so recoveries are only sent for alerted problems.
CREATE TABLE IF NOT EXISTS service_alert_state (
    service_id           INTEGER PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    state                TEXT NOT NULL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    alerted              INTEGER NOT NULL DEFAULT 0
);

-- Delivered (or failed) alerts.
CREATE TABLE IF NOT EXISTS alert_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    subject TEXT NOT NULL,
    channel TEXT NOT NULL,
    ok      INTEGER NOT NULL,
    error   TEXT NOT NULL DEFAULT ''
);

-- Settings changed in the web interface (JSON values), overriding the config file.
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Host dependencies: a host is only reachable through its parents.
CREATE TABLE IF NOT EXISTS host_parents (
    host_id   INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    parent_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    PRIMARY KEY (host_id, parent_id),
    CHECK (host_id <> parent_id)
);

CREATE TABLE IF NOT EXISTS services (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    check_type  TEXT NOT NULL,
    params      TEXT NOT NULL DEFAULT '{}',
    interval_s  INTEGER NOT NULL DEFAULT 60,
    timeout_s   INTEGER NOT NULL DEFAULT 10,
    enabled     INTEGER NOT NULL DEFAULT 1,
    status      TEXT NOT NULL DEFAULT 'PENDING',
    message     TEXT NOT NULL DEFAULT '',
    metrics     TEXT NOT NULL DEFAULT '[]',
    last_check  INTEGER,
    last_change INTEGER,
    next_check  INTEGER,
    UNIQUE (host_id, name)
);

CREATE TABLE IF NOT EXISTS check_results (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    service_id  INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    ts          INTEGER NOT NULL,
    status      TEXT NOT NULL,
    message     TEXT NOT NULL,
    duration_ms REAL NOT NULL,
    metrics     TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_check_results_service_ts ON check_results(service_id, ts);
CREATE INDEX IF NOT EXISTS idx_services_host ON services(host_id);
"#;

#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating database directory {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening database {}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;",
        )?;
        conn.execute_batch(SCHEMA)?;
        let has_os: bool = conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('hosts') WHERE name = 'os_type'",
            [],
            |r| r.get::<_, i64>(0),
        )? > 0;
        if !has_os {
            conn.execute_batch("ALTER TABLE hosts ADD COLUMN os_type TEXT NOT NULL DEFAULT ''")?;
        }
        // Users of external authentication realms.
        let has_realm: bool = conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'realm'",
            [],
            |r| r.get::<_, i64>(0),
        )? > 0;
        if !has_realm {
            conn.execute_batch(
                "ALTER TABLE users ADD COLUMN realm TEXT NOT NULL DEFAULT 'local';
                 ALTER TABLE users ADD COLUMN external_id TEXT;",
            )?;
        }
        // Agents authenticate with a Curve25519 key instead of the former token.
        let has_agent_key: bool = conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('hosts') WHERE name = 'agent_public_key'",
            [],
            |r| r.get::<_, i64>(0),
        )? > 0;
        if !has_agent_key {
            conn.execute_batch("ALTER TABLE hosts ADD COLUMN agent_public_key TEXT")?;
        }
        conn.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS users_external ON users (realm, external_id) WHERE external_id IS NOT NULL",
        )?;
        // The Proxmox check was renamed from `proxmox` to `proxmox_ve`.
        conn.execute("UPDATE services SET check_type = 'proxmox_ve' WHERE check_type = 'proxmox'", [])?;
        // Notification delay: track consecutive failures and whether a notification was sent.
        let has_notif_delay: bool = conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('service_alert_state') WHERE name = 'consecutive_failures'",
            [],
            |r| r.get::<_, i64>(0),
        )? > 0;
        if !has_notif_delay {
            conn.execute_batch(
                "ALTER TABLE service_alert_state ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE service_alert_state ADD COLUMN alerted INTEGER NOT NULL DEFAULT 0;
                 UPDATE service_alert_state SET alerted = 1;",
            )?;
        }
        Ok(Self(Arc::new(Mutex::new(conn))))
    }

    pub fn conn(&self) -> MutexGuard<'_, Connection> {
        // A poisoned lock only means another thread panicked while holding it;
        // SQLite itself keeps the connection consistent, so keep going.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
