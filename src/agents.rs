//! Monrustic agents (active monitoring).
//!
//! Agents connect to a dedicated TCP port and authenticate with the Noise protocol framework,
//! using the same building blocks as WireGuard: `Noise_IK_25519_ChaChaPoly_BLAKE2s`
//! (Curve25519, ChaCha20-Poly1305, BLAKE2s). The agent knows the server's static public key,
//! the server knows the public key of every host's agent. The first handshake message carries
//! the agent's hostname (encrypted); the server only answers when a host with that name exists
//! and has the agent's public key, so unauthenticated peers learn nothing.
//!
//! Wire format: every Noise message is sent as a 2 byte big endian length followed by the
//! message. After the handshake, application messages are JSON documents prefixed with a 4 byte
//! big endian length, encrypted in chunks of at most 65519 bytes (one Noise message each).
//!
//! Agents report Nagios style results (exit code and output, optional perfdata after `|`).
//! The server creates a service named after each result on first sight, plus an `AGENT`
//! service that is CRITICAL when the agent stops reporting.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rusqlite::{params, OptionalExtension};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
};

use crate::{
    checks::{script::parse_perfdata, CheckResult, Status},
    db::{now, Db},
    settings::{load_json, save_json},
    AppState,
};

pub const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// Mixed into the handshake hash: both sides must speak the same protocol version.
const PROLOGUE: &[u8] = b"monrustic-agent/1";
/// Largest plaintext per Noise message (65535 minus the 16 byte authentication tag).
const CHUNK: usize = 65535 - 16;
const MAX_MESSAGE: usize = 4 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const KEY_SETTING: &str = "agent_server_key";
/// Service reporting the agent connection itself.
pub const AGENT_SERVICE: &str = "AGENT";
/// Check type of services whose results come from an agent.
pub const AGENT_CHECK: &str = "agent";
const STALE_SERVICE: &str = "No data from the agent since";
const STALE_AGENT: &str = "Agent not connected since";

/// Base64 encoded Curve25519 keypair.
#[derive(Clone, Serialize, Deserialize)]
pub struct Keypair {
    pub private_key: String,
    pub public_key: String,
}

impl Keypair {
    pub fn generate() -> Result<Self> {
        let kp = snow::Builder::new(NOISE_PARAMS.parse()?).generate_keypair()?;
        Ok(Self { private_key: B64.encode(kp.private), public_key: B64.encode(kp.public) })
    }
}

/// Normalizes a base64 encoded public key; `None` when it is not 32 bytes.
pub fn parse_public_key(key: &str) -> Option<String> {
    B64.decode(key.trim()).ok().filter(|k| k.len() == 32).map(|k| B64.encode(k))
}

/// An agent that is currently connected.
#[derive(Clone, Serialize)]
pub struct Session {
    #[serde(skip)]
    id: u64,
    pub peer: String,
    pub version: String,
    pub os: String,
    pub connected_since: i64,
    pub last_seen: i64,
}

/// Server key and the connected agents.
pub struct Hub {
    key: Keypair,
    sessions: Mutex<BTreeMap<i64, Session>>,
    next_id: AtomicU64,
}

impl Hub {
    /// Loads the server's static keypair, creating it on first start.
    pub fn load(db: &Db) -> Result<Arc<Self>> {
        let key = match load_json::<Keypair>(db, KEY_SETTING)? {
            Some(k) => k,
            None => {
                let k = Keypair::generate()?;
                save_json(db, KEY_SETTING, &k)?;
                tracing::info!("generated the agent server key");
                k
            }
        };
        Ok(Arc::new(Self { key, sessions: Mutex::default(), next_id: AtomicU64::new(1) }))
    }

    pub fn public_key(&self) -> &str {
        &self.key.public_key
    }

    pub fn session(&self, host_id: i64) -> Option<Session> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).get(&host_id).cloned()
    }

    fn register(&self, host_id: i64, mut s: Session) -> u64 {
        s.id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let id = s.id;
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).insert(host_id, s);
        id
    }

    /// Updates `last_seen`; false when a newer connection of the same host took over.
    fn touch(&self, host_id: i64, id: u64) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        match sessions.get_mut(&host_id) {
            Some(s) if s.id == id => {
                s.last_seen = now();
                true
            }
            _ => false,
        }
    }

    fn unregister(&self, host_id: i64, id: u64) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if sessions.get(&host_id).is_some_and(|s| s.id == id) {
            sessions.remove(&host_id);
        }
    }
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

async fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let len = stream.read_u16().await? as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_frame(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(2 + data.len());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    stream.write_all(&out).await
}

/// An established, encrypted connection.
struct Channel {
    stream: TcpStream,
    noise: snow::TransportState,
}

impl Channel {
    async fn send<T: Serialize>(&mut self, msg: &T) -> Result<()> {
        let body = serde_json::to_vec(msg)?;
        let mut plain = Vec::with_capacity(4 + body.len());
        plain.extend_from_slice(&(body.len() as u32).to_be_bytes());
        plain.extend_from_slice(&body);
        let mut out = vec![0u8; 65535];
        for chunk in plain.chunks(CHUNK) {
            let n = self.noise.write_message(chunk, &mut out)?;
            write_frame(&mut self.stream, &out[..n]).await?;
        }
        Ok(())
    }

    async fn recv<T: DeserializeOwned>(&mut self) -> Result<T> {
        let mut plain = Vec::new();
        let mut buf = vec![0u8; 65535];
        loop {
            let frame = read_frame(&mut self.stream).await?;
            let n = self.noise.read_message(&frame, &mut buf).context("decrypting message")?;
            plain.extend_from_slice(&buf[..n]);
            if plain.len() >= 4 {
                let len = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
                if len > MAX_MESSAGE {
                    bail!("message of {len} bytes exceeds the limit");
                }
                if plain.len() >= 4 + len {
                    if plain.len() > 4 + len {
                        bail!("unexpected data after message");
                    }
                    return Ok(serde_json::from_slice(&plain[4..])?);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Protocol
// ---------------------------------------------------------------------------

/// Payload of the first handshake message.
#[derive(Deserialize)]
struct Hello {
    hostname: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    os: String,
    /// Report interval of the agent in seconds.
    #[serde(default = "default_interval")]
    interval: i64,
}

fn default_interval() -> i64 {
    60
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AgentMessage {
    Report { results: Vec<AgentResult> },
    Ping,
}

#[derive(Deserialize)]
struct AgentResult {
    name: String,
    /// Nagios convention: 0 OK, 1 WARNING, 2 CRITICAL, everything else UNKNOWN.
    exit_code: i32,
    #[serde(default)]
    output: String,
    /// Execution interval of this check on the agent, in seconds.
    #[serde(default)]
    interval: i64,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ServerMessage {
    Welcome { host: String },
    Ack { accepted: usize },
    Error { message: String },
}

struct AgentHost {
    id: i64,
    name: String,
}

/// The host the agent authenticates as: matching name (case insensitive) and public key.
fn find_host(db: &Db, hostname: &str, public_key: &str) -> Result<Result<AgentHost, String>> {
    let conn = db.conn();
    let host = conn
        .query_row(
            "SELECT id, name FROM hosts WHERE lower(name) = lower(?1) AND agent_public_key = ?2",
            params![hostname.trim(), public_key],
            |r| Ok(AgentHost { id: r.get(0)?, name: r.get(1)? }),
        )
        .optional()?;
    if let Some(h) = host {
        return Ok(Ok(h));
    }
    let known: bool =
        conn.query_row("SELECT COUNT(*) FROM hosts WHERE lower(name) = lower(?1)", params![hostname.trim()], |r| r.get::<_, i64>(0))? > 0;
    Ok(Err(if known {
        format!("public key {public_key} does not belong to host '{hostname}'")
    } else {
        format!("no host named '{hostname}'")
    }))
}

/// Why an authenticated agent may not (or no longer) report, if anything.
fn refusal(state: &AppState, host_id: i64, public_key: &str) -> Result<Option<String>> {
    if !state.settings.get().agents_enabled {
        return Ok(Some("agent connections are disabled on the server".into()));
    }
    let row: Option<(String, bool, Option<String>)> = state
        .db
        .conn()
        .query_row("SELECT monitoring, enabled, agent_public_key FROM hosts WHERE id = ?1", params![host_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    Ok(match row {
        None => Some("the host was deleted".into()),
        Some((_, _, key)) if key.as_deref() != Some(public_key) => Some("the agent key of this host was changed".into()),
        Some((monitoring, _, _)) if monitoring != "active" => Some("the host is not configured for active monitoring".into()),
        Some((_, false, _)) => Some("monitoring of the host is disabled".into()),
        Some(_) => None,
    })
}

/// Converts exit code and output into a result; perfdata after `|` on the first line becomes metrics.
fn to_result(exit_code: i32, output: &str) -> CheckResult {
    let status = match exit_code {
        0 => Status::Ok,
        1 => Status::Warning,
        2 => Status::Critical,
        _ => Status::Unknown,
    };
    let output = output.trim();
    let (first, rest) = output.split_once('\n').unwrap_or((output, ""));
    let (text, perf) = first.split_once('|').unwrap_or((first, ""));
    let mut message = [text.trim(), rest.trim()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join("\n");
    if message.is_empty() {
        message = "(no output)".into();
    }
    if message.chars().count() > 4096 {
        message = message.chars().take(4096).collect::<String>() + "...";
    }
    CheckResult { status, message, metrics: parse_perfdata(perf) }
}

/// The id of the host's service with this name, created for agent results when missing.
/// `None` when the service exists but is disabled.
fn service_for(db: &Db, host_id: i64, name: &str, interval: i64) -> Result<Option<i64>> {
    let conn = db.conn();
    let existing: Option<(i64, bool, String)> = conn
        .query_row("SELECT id, enabled, check_type FROM services WHERE host_id = ?1 AND name = ?2", params![host_id, name], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let interval = interval.clamp(10, 86400);
    match existing {
        Some((id, enabled, check_type)) => {
            if check_type == AGENT_CHECK {
                conn.execute("UPDATE services SET interval_s = ?1 WHERE id = ?2 AND interval_s <> ?1", params![interval, id])?;
            }
            Ok(enabled.then_some(id))
        }
        None => {
            conn.execute(
                "INSERT INTO services (host_id, name, check_type, params, interval_s, timeout_s, enabled, message)
                 VALUES (?1, ?2, ?3, '{}', ?4, 10, 1, 'Reported by the agent')",
                params![host_id, name, AGENT_CHECK, interval],
            )?;
            tracing::info!("agent of host {host_id} reported the new service '{name}'");
            Ok(Some(conn.last_insert_rowid()))
        }
    }
}

fn store(state: &AppState, host_id: i64, name: &str, interval: i64, result: &CheckResult) -> Result<bool> {
    let Some(id) = service_for(&state.db, host_id, name, interval)? else { return Ok(false) };
    if let Some(previous) = crate::scheduler::store_result(&state.db, id, result, 0.0)? {
        state.alerts.service_changed(id, &previous, result.status.as_str(), &result.message);
    }
    Ok(true)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.chars().count() <= 128 && !name.chars().any(char::is_control) && name != AGENT_SERVICE
}

async fn handle(state: AppState, mut stream: TcpStream, peer: SocketAddr) -> Result<()> {
    stream.set_nodelay(true)?;
    let private = B64.decode(&state.agents.key.private_key)?;
    let mut hs = snow::Builder::new(NOISE_PARAMS.parse()?)
        .local_private_key(&private)?
        .prologue(PROLOGUE)?
        .build_responder()?;
    let mut buf = vec![0u8; 65535];
    let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(&mut stream)).await.context("handshake timed out")??;
    // Fails unless the peer used this server's public key.
    let n = hs.read_message(&first, &mut buf).context("invalid handshake (wrong server public key?)")?;
    let hello: Hello = serde_json::from_slice(&buf[..n]).context("invalid handshake payload")?;
    let public_key = B64.encode(hs.get_remote_static().context("handshake without static key")?);
    let host = match find_host(&state.db, &hello.hostname, &public_key)? {
        Ok(h) => h,
        // Drop the connection without answering: the peer learns nothing about the hosts.
        Err(reason) => bail!("{reason}"),
    };
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(&mut stream, &buf[..n]).await?;
    let mut ch = Channel { stream, noise: hs.into_transport_mode()? };

    if let Some(reason) = refusal(&state, host.id, &public_key)? {
        tracing::warn!("agent of host '{}' from {peer} refused: {reason}", host.name);
        let _ = ch.send(&ServerMessage::Error { message: reason }).await;
        return Ok(());
    }
    let interval = hello.interval.clamp(10, 3600);
    let version = hello.version.chars().take(64).collect::<String>();
    let os = hello.os.chars().take(128).collect::<String>();
    let session = state.agents.register(
        host.id,
        Session { id: 0, peer: peer.to_string(), version: version.clone(), os: os.clone(), connected_since: now(), last_seen: now() },
    );
    tracing::info!("agent {version} of host '{}' connected from {peer}", host.name);
    ch.send(&ServerMessage::Welcome { host: host.name.clone() }).await?;

    let result = serve(&state, &mut ch, &host, &public_key, session, interval, &version, &os, peer).await;
    state.agents.unregister(host.id, session);
    match &result {
        Ok(()) => tracing::info!("agent of host '{}' ({peer}) disconnected", host.name),
        Err(e) => tracing::info!("agent of host '{}' ({peer}) disconnected: {e:#}", host.name),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    state: &AppState,
    ch: &mut Channel,
    host: &AgentHost,
    public_key: &str,
    session: u64,
    interval: i64,
    version: &str,
    os: &str,
    peer: SocketAddr,
) -> Result<()> {
    // The agent sends at least a ping every interval.
    let idle = Duration::from_secs(interval as u64 * 3 + 30);
    let agent_result = CheckResult::new(
        Status::Ok,
        format!("Agent {version} connected from {}{}", peer.ip(), if os.is_empty() { String::new() } else { format!(" ({os})") }),
    );
    store(state, host.id, AGENT_SERVICE, interval, &agent_result)?;
    loop {
        let msg: AgentMessage = match tokio::time::timeout(idle, ch.recv()).await {
            Ok(m) => m?,
            Err(_) => bail!("no message for {}s", idle.as_secs()),
        };
        let reason = if state.agents.touch(host.id, session) {
            refusal(state, host.id, public_key)?
        } else {
            Some("a newer connection of this host's agent took over".into())
        };
        if let Some(reason) = reason {
            let _ = ch.send(&ServerMessage::Error { message: reason.clone() }).await;
            bail!("{reason}");
        }
        let mut accepted = 0;
        if let AgentMessage::Report { results } = msg {
            for r in results.iter().take(1000) {
                let name = r.name.trim();
                if !valid_name(name) {
                    tracing::warn!("agent of host '{}' reported an invalid service name '{name}'", host.name);
                    continue;
                }
                let interval = if r.interval > 0 { r.interval } else { interval };
                if store(state, host.id, name, interval, &to_result(r.exit_code, &r.output))? {
                    accepted += 1;
                }
            }
        }
        store(state, host.id, AGENT_SERVICE, interval, &agent_result)?;
        ch.send(&ServerMessage::Ack { accepted }).await?;
    }
}

/// Marks results of agents that stopped reporting: the `AGENT` service turns CRITICAL,
/// all other agent reported services UNKNOWN.
fn mark_stale(state: &AppState) -> Result<()> {
    let ts = now();
    let stale: Vec<(i64, String, String, i64)> = {
        let conn = state.db.conn();
        let mut stmt = conn.prepare(
            "SELECT s.id, s.name, s.status, s.last_check FROM services s JOIN hosts h ON h.id = s.host_id
             WHERE h.monitoring = 'active' AND h.enabled = 1 AND s.enabled = 1 AND s.last_check IS NOT NULL
               AND s.last_check < ?1 - MAX(s.interval_s * 3, 90)
               AND s.message NOT LIKE ?2 || '%' AND s.message NOT LIKE ?3 || '%'",
        )?;
        let rows = stmt.query_map(params![ts, STALE_SERVICE, STALE_AGENT], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for (id, name, _status, last) in stale {
        let since = chrono::DateTime::from_timestamp(last, 0).map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string()).unwrap_or_default();
        let result = if name == AGENT_SERVICE {
            CheckResult::critical(format!("{STALE_AGENT} {since}"))
        } else {
            CheckResult::unknown(format!("{STALE_SERVICE} {since}"))
        };
        if let Some(previous) = crate::scheduler::store_result(&state.db, id, &result, 0.0)? {
            state.alerts.service_changed(id, &previous, result.status.as_str(), &result.message);
        }
    }
    Ok(())
}

/// Opens the agent listeners and starts the stale result detection.
pub fn start(state: AppState) {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    for addr in state.config.agents.listen.clone() {
        let listener = match crate::settings::bind(addr) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("agent listener {addr}: {e}");
                continue;
            }
        };
        tracing::info!("Monrustic agents connect to {addr}");
        let (state, limit) = (state.clone(), limit.clone());
        tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!("agent listener {addr}: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    tracing::warn!("too many agent connections, rejecting {peer}");
                    continue;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle(state, stream, peer).await {
                        tracing::warn!("agent connection from {peer} rejected: {e:#}");
                    }
                    drop(permit);
                });
            }
        });
    }

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            if let Err(e) = mark_stale(&state) {
                tracing::error!("agent stale check: {e}");
            }
        }
    });
}

/// Agent connection details for the API.
pub fn server_info(state: &AppState) -> Value {
    let settings = state.settings.get();
    json!({
        "public_key": state.agents.public_key(),
        "ports": state.config.agents.listen.iter().map(|a| a.port()).collect::<std::collections::BTreeSet<_>>(),
        "enabled": settings.agents_enabled,
        // Empty: the web interface uses the browser's host name and the first port.
        "address": settings.agent_address,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_parsing() {
        let r = to_result(1, "MEMORY 85% used | used=85%;80;90\nsecond line\n");
        assert_eq!(r.status, Status::Warning);
        assert_eq!(r.message, "MEMORY 85% used\nsecond line");
        assert_eq!(r.metrics.len(), 1);
        assert_eq!(to_result(7, "").status, Status::Unknown);
        assert_eq!(to_result(0, "  ").message, "(no output)");
    }

    #[test]
    fn keys() {
        let k = Keypair::generate().unwrap();
        assert_eq!(parse_public_key(&k.public_key).as_deref(), Some(k.public_key.as_str()));
        assert!(parse_public_key("abc").is_none());
    }
}
