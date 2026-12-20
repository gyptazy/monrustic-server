//! Runtime settings that can be changed from the web interface.
//!
//! The YAML config provides the defaults; once settings are saved in the web
//! interface they are stored in the database and take precedence.

use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    sync::{Mutex, OnceLock, RwLock},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use axum::Router;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{sync::oneshot, task::JoinHandle};

use crate::{config::Config, db::Db};

const KEY: &str = "server";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    /// TCP port of the web interface and API.
    pub port: u16,
    /// Addresses to listen on; `0.0.0.0` / `::` mean all IPv4 / IPv6 addresses.
    pub listen_addresses: Vec<IpAddr>,
    /// Whether Monrustic agents may connect (active monitoring).
    pub agents_enabled: bool,
    /// Address agents use to reach this server ("host:port"), shown in generated agent
    /// configurations. Empty: the host name of the browser and the first agent port.
    #[serde(default)]
    pub agent_address: String,
    /// Days of check history (states, messages and metrics) to keep.
    pub history_retention_days: i64,
    /// Use Gravatar for users without an uploaded profile picture.
    #[serde(default)]
    pub gravatar_enabled: bool,
    /// Maximum failed login attempts from a single IP before it is temporarily blocked.
    /// Set to 0 to disable IP-based throttling.
    #[serde(default = "default_login_max_attempts")]
    pub login_max_attempts: u32,
    /// How long (in minutes) a blocked IP must wait before it may try again.
    #[serde(default = "default_login_ban_minutes")]
    pub login_ban_minutes: u32,
    /// Maximum API requests per IP per minute across all endpoints. Set to 0 to disable.
    #[serde(default = "default_api_rate_limit_rpm")]
    pub api_rate_limit_rpm: u32,
}

fn default_login_max_attempts() -> u32 { 10 }
fn default_login_ban_minutes() -> u32 { 15 }
fn default_api_rate_limit_rpm() -> u32 { 300 }

impl Settings {
    /// Defaults from the YAML config file.
    pub fn from_config(config: &Config) -> Self {
        let listen = &config.server.listen;
        let mut addresses = Vec::new();
        for a in listen {
            if !addresses.contains(&a.ip()) {
                addresses.push(a.ip());
            }
        }
        Self {
            port: listen.first().map(|a| a.port()).unwrap_or(8080),
            listen_addresses: addresses,
            agents_enabled: true,
            agent_address: config.agents.address.trim().to_string(),
            history_retention_days: config.scheduler.history_retention_days,
            gravatar_enabled: false,
            login_max_attempts: default_login_max_attempts(),
            login_ban_minutes: default_login_ban_minutes(),
            api_rate_limit_rpm: default_api_rate_limit_rpm(),
        }
    }

    /// Loads the stored settings, or the config file defaults when none are stored.
    pub fn load(db: &Db, config: &Config) -> Result<Self> {
        let stored: Option<String> = db
            .conn()
            .query_row("SELECT value FROM settings WHERE key = ?1", params![KEY], |r| r.get(0))
            .optional()?;
        match stored {
            Some(raw) => serde_json::from_str(&raw).context("parsing stored settings"),
            None => Ok(Self::from_config(config)),
        }
    }

    pub fn save(&self, db: &Db) -> Result<()> {
        db.conn().execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![KEY, serde_json::to_string(self)?],
        )?;
        Ok(())
    }

    /// Removes the stored settings so the config file applies again.
    pub fn reset(db: &Db) -> Result<bool> {
        Ok(db.conn().execute("DELETE FROM settings WHERE key = ?1", params![KEY])? > 0)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.port == 0 {
            return Err("port must be between 1 and 65535".into());
        }
        if self.listen_addresses.is_empty() {
            return Err("at least one listen address is required".into());
        }
        if !(1..=3650).contains(&self.history_retention_days) {
            return Err("history must be kept between 1 and 3650 days".into());
        }
        validate_agent_address(&self.agent_address)?;
        if self.login_max_attempts > 1000 {
            return Err("login max attempts must be between 0 and 1000".into());
        }
        if self.login_ban_minutes > 1440 {
            return Err("login ban duration must be between 0 and 1440 minutes".into());
        }
        if self.api_rate_limit_rpm > 10_000 {
            return Err("API rate limit must be between 0 and 10000 requests per minute".into());
        }
        Ok(())
    }

    pub fn socket_addrs(&self) -> Vec<SocketAddr> {
        let set: BTreeSet<SocketAddr> = self.listen_addresses.iter().map(|ip| SocketAddr::new(*ip, self.port)).collect();
        set.into_iter().collect()
    }
}

/// An agent address is empty (derived in the browser) or "host", "host:port" or "[v6]:port",
/// as the agent's `server` option accepts it.
fn validate_agent_address(address: &str) -> Result<(), String> {
    if address.is_empty() {
        return Ok(());
    }
    let invalid = || Err(format!("'{address}' is not a valid agent address; use host:port, e.g. monitoring.example.com:7071"));
    if address.len() > 260 || address.contains("://") || address.chars().any(|c| c.is_whitespace() || c == '/' || c == '"') {
        return invalid();
    }
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ip, tail)) if ip.parse::<std::net::Ipv6Addr>().is_ok() => (ip, tail.strip_prefix(':')),
            _ => return invalid(),
        }
    } else if address.matches(':').count() > 1 {
        // A bare IPv6 address without port.
        return if address.parse::<std::net::Ipv6Addr>().is_ok() { Ok(()) } else { invalid() };
    } else {
        match address.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (address, None),
        }
    };
    if host.is_empty() || port.is_some_and(|p| p.parse::<u16>().map_or(true, |p| p == 0)) {
        return invalid();
    }
    Ok(())
}

/// Reads a JSON value stored in the settings table.
pub fn load_json<T: serde::de::DeserializeOwned>(db: &Db, key: &str) -> Result<Option<T>> {
    let raw: Option<String> =
        db.conn().query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| r.get(0)).optional()?;
    raw.map(|r| serde_json::from_str(&r).with_context(|| format!("parsing stored '{key}' settings"))).transpose()
}

pub fn save_json<T: Serialize>(db: &Db, key: &str, value: &T) -> Result<()> {
    db.conn().execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, serde_json::to_string(value)?],
    )?;
    Ok(())
}

/// Settings shared by the API, the scheduler and the listeners.
pub struct SharedSettings(RwLock<Settings>);

impl SharedSettings {
    pub fn new(s: Settings) -> Self {
        Self(RwLock::new(s))
    }

    pub fn get(&self) -> Settings {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set(&self, s: Settings) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = s;
    }
}

/// Creates a listener; IPv6 sockets are set to v6-only so "0.0.0.0" and "[::]"
/// can be bound side by side on the same port.
pub fn bind(addr: SocketAddr) -> Result<tokio::net::TcpListener> {
    let domain = if addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(tokio::net::TcpListener::from_std(socket.into())?)
}

struct Running {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

/// The HTTP listeners of the web interface, which can be changed at runtime.
#[derive(Default)]
pub struct Listeners {
    app: OnceLock<Router>,
    running: Mutex<Vec<Running>>,
}

impl Listeners {
    pub fn set_app(&self, app: Router) {
        let _ = self.app.set(app);
    }

    pub fn addrs(&self) -> Vec<SocketAddr> {
        self.running.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|r| r.addr).collect()
    }

    fn start(&self, addr: SocketAddr, listener: tokio::net::TcpListener) -> Running {
        let app = self.app.get().expect("router is set before listeners start").clone();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            // Accepting stops (and the socket closes) on shutdown; open connections finish their requests.
            let serve = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(async move {
                let _ = stopped.await;
            });
            if let Err(e) = serve.await {
                tracing::error!("listener {addr}: {e}");
            }
        });
        tracing::info!("Monrustic web interface listening on http://{addr}");
        Running { addr, stop, task }
    }

    fn stop(r: Running) {
        let _ = r.stop.send(());
        // Connections kept alive by browsers would delay the graceful end forever.
        let mut task = r.task;
        tokio::spawn(async move {
            if tokio::time::timeout(Duration::from_secs(30), &mut task).await.is_err() {
                task.abort();
            }
        });
        tracing::info!("stopped listening on {}", r.addr);
    }

    /// Switches to `wanted`. New sockets are bound before old ones are closed; when a new
    /// address conflicts with an old one, the old ones are closed first and restored on failure.
    pub async fn apply(&self, wanted: &[SocketAddr]) -> Result<()> {
        let current = self.addrs();
        let add: Vec<SocketAddr> = wanted.iter().filter(|a| !current.contains(a)).copied().collect();
        let remove: Vec<SocketAddr> = current.iter().filter(|a| !wanted.contains(a)).copied().collect();
        if add.is_empty() && remove.is_empty() {
            return Ok(());
        }

        let first: Result<Vec<_>> = add.iter().map(|a| bind(*a).with_context(|| format!("binding {a}"))).collect();
        let bound = match first {
            Ok(b) => b,
            Err(_) if !remove.is_empty() => {
                // e.g. moving from 0.0.0.0:8080 to 192.0.2.1:8080: free the old sockets first.
                self.take(&remove).into_iter().for_each(Self::stop);
                tokio::time::sleep(Duration::from_millis(200)).await;
                match add.iter().map(|a| bind(*a).with_context(|| format!("binding {a}"))).collect::<Result<Vec<_>>>() {
                    Ok(b) => b,
                    Err(e) => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        for a in &remove {
                            match bind(*a) {
                                Ok(l) => {
                                    let r = self.start(*a, l);
                                    self.running.lock().unwrap_or_else(|e| e.into_inner()).push(r);
                                }
                                Err(re) => tracing::error!("restoring listener {a}: {re}"),
                            }
                        }
                        return Err(e);
                    }
                }
            }
            Err(e) => return Err(e),
        };
        let started: Vec<Running> = add.iter().zip(bound).map(|(a, l)| self.start(*a, l)).collect();
        let old = self.take(&remove);
        self.running.lock().unwrap_or_else(|e| e.into_inner()).extend(started);
        old.into_iter().for_each(Self::stop);
        Ok(())
    }

    fn take(&self, addrs: &[SocketAddr]) -> Vec<Running> {
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let (take, keep): (Vec<_>, Vec<_>) = running.drain(..).partition(|r| addrs.contains(&r.addr));
        *running = keep;
        take
    }

    /// Initial start; fails when none of the addresses can be bound.
    pub fn start_all(&self, addrs: &[SocketAddr]) -> Result<()> {
        let mut started = Vec::new();
        for a in addrs {
            match bind(*a) {
                Ok(l) => started.push(self.start(*a, l)),
                Err(e) => tracing::error!("binding {a}: {e}"),
            }
        }
        if started.is_empty() {
            bail!("could not bind any listen address");
        }
        self.running.lock().unwrap_or_else(|e| e.into_inner()).extend(started);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::validate_agent_address;

    #[test]
    fn agent_address() {
        for ok in ["", "monitoring.example.com", "monitoring.example.com:7071", "192.0.2.10:7071", "[2001:db8::10]:7071", "2001:db8::10"] {
            assert!(validate_agent_address(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https://monitoring.example.com",
            "monitoring.example.com:0",
            "monitoring.example.com:70710",
            "monitoring.example.com:port",
            "monitoring example.com",
            "monitoring.example.com/agents",
            ":7071",
            "[2001:db8::10",
            "[not-v6]:7071",
            "2001:db8::zz",
            "host\":7071",
        ] {
            assert!(validate_agent_address(bad).is_err(), "{bad}");
        }
    }
}
