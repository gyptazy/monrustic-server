use std::{net::SocketAddr, path::PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub scheduler: SchedulerConfig,
    pub plugins: PluginConfig,
    pub logging: LoggingConfig,
    pub alerting: AlertingConfig,
    pub agents: AgentsConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AgentsConfig {
    /// Addresses Monrustic agents connect to (Noise protocol over TCP).
    pub listen: Vec<SocketAddr>,
    /// Address agents use to reach this server ("host:port"), shown in generated agent
    /// configurations. Empty: the host name of the browser and the first listen port.
    pub address: String,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self { listen: vec!["0.0.0.0:7071".parse().unwrap(), "[::]:7071".parse().unwrap()], address: String::new() }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AlertingConfig {
    /// sendmail binary used for local mail delivery. Only configurable here (not in the web
    /// interface) so web interface admins cannot make the server run other programs.
    pub sendmail_path: PathBuf,
}

impl Default for AlertingConfig {
    fn default() -> Self {
        Self { sendmail_path: PathBuf::from("/usr/sbin/sendmail") }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Addresses the web interface listens on. IPv4 and IPv6 are both supported,
    /// e.g. "0.0.0.0:8080" and "[::]:8080".
    pub listen: Vec<SocketAddr>,
    /// Lifetime of a login session in hours.
    pub session_lifetime_hours: i64,
    /// Set the "Secure" flag on session cookies (enable when served via HTTPS).
    pub secure_cookies: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub path: PathBuf,
    /// Database engine: "sqlite" (default) or "postgres".
    pub engine: String,
    /// PostgreSQL connection URL, e.g. postgres://user:pass@host/dbname.
    /// Only used when engine = "postgres".
    pub postgres_url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SchedulerConfig {
    /// Maximum number of checks executed concurrently.
    pub max_concurrent_checks: usize,
    /// Days of check history to keep.
    pub history_retention_days: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PluginConfig {
    /// Directory containing custom (script based) passive check definitions (*.yaml).
    pub directory: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: vec![
                "0.0.0.0:8080".parse().unwrap(),
                "[::]:8080".parse().unwrap(),
            ],
            session_lifetime_hours: 12,
            secure_cookies: true,
        }
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/var/lib/monrustic-server/monrustic.db"),
            engine: "sqlite".to_string(),
            postgres_url: String::new(),
        }
    }
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self { max_concurrent_checks: 64, history_retention_days: 14 }
    }
}

impl Default for PluginConfig {
    fn default() -> Self {
        Self { directory: PathBuf::from("/etc/monrustic/plugins") }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self { level: "info".into() }
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        if !path.exists() {
            eprintln!("config file {} not found, using defaults", path.display());
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        let cfg: Config = serde_yml::from_str(&raw)
            .with_context(|| format!("parsing config file {}", path.display()))?;
        if cfg.server.listen.is_empty() {
            anyhow::bail!("server.listen must contain at least one address");
        }
        Ok(cfg)
    }
}
