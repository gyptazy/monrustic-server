//! ZSvirt (ZStack-based KVM hypervisor) monitoring via the REST API.
//!
//! API base: `http://<host>:8080/zstack/v1/`
//! Auth:     PUT /zstack/v1/accounts/login — password must be SHA-512 hex encoded.
//!           Successful login returns a session UUID used as:
//!           `Authorization: OAuth <session-uuid>`
//!
//! Five check plugins:
//!
//!   ZSvirtHosts       → GET /zstack/v1/hosts              CRITICAL when any host is Disconnected,
//!                                                          WARNING when any host is in Maintenance/Disabled;
//!                                                          optional WARNING/CRITICAL on memory utilisation.
//!   ZSvirtVMs         → GET /zstack/v1/vm-instances        WARNING when any VM is not Running or Stopped.
//!   ZSvirtManagement  → GET /zstack/v1/management-nodes    CRITICAL when no management node is found or
//!                                                          the heartbeat timestamp is stale.
//!   ZSvirtNetworks    → GET /zstack/v1/l3-networks          WARNING when any L3 network is not Enabled.
//!   ZSvirtClusters    → GET /zstack/v1/clusters            WARNING when any cluster is not Enabled.

use std::{
    net::{IpAddr, SocketAddr},
    time::Instant,
};

use async_trait::async_trait;
use chrono::{NaiveDateTime, Utc};
use sha2::{Digest, Sha512};
use serde_json::Value;

use super::{clean_address, resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

// ── Shared connection parameters ─────────────────────────────────────────────

fn shared_params() -> Vec<ParamSpec> {
    vec![
        ParamSpec::select("scheme", "Protocol", &["http", "https"], "http",
            "ZSvirt management API — plain HTTP on port 8080 by default."),
        ParamSpec::number("port", "Port", 8080.0, "0 = default port of the protocol."),
        ParamSpec::boolean("verify_tls", "Verify TLS certificate", true,
            "Disable only when ZSvirt uses a self-signed certificate."),
        ParamSpec::string("username", "Account name", "admin", "ZSvirt management account."),
        ParamSpec::password("password", "Password", "Sent as SHA-512 hash — never transmitted in plain text."),
        ParamSpec::ip_version(),
        ParamSpec::number("warn_ms", "Warning response (ms)", 2000.0, "0 disables."),
        ParamSpec::number("crit_ms", "Critical response (ms)", 8000.0, "0 disables."),
    ]
}

// ── SHA-512 hex encoding (ZStack wire format) ─────────────────────────────────

fn sha512_hex(s: &str) -> String {
    let mut h = Sha512::new();
    h.update(s.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

// ── Shared REST client ────────────────────────────────────────────────────────

struct ZsClient {
    inner: reqwest::Client,
    base: String,
    session: String,
}

impl ZsClient {
    async fn connect(ctx: &CheckContext<'_>) -> Result<Self, CheckResult> {
        let scheme = if ctx.str("scheme") == "https" { "https" } else { "http" };
        let default_port: u16 = if scheme == "https" { 443 } else { 8080 };
        let port = match ctx.num("port").unwrap_or(0.0) as u16 {
            0 => default_port,
            p => p,
        };
        let address = clean_address(ctx.address);
        let ip = resolve(address, ctx.ip_pref()).await.map_err(CheckResult::unknown)?;

        let mut builder = reqwest::Client::builder()
            .timeout(ctx.timeout)
            .user_agent(concat!("Monrustic/", env!("CARGO_PKG_VERSION")))
            .danger_accept_invalid_certs(!ctx.bool("verify_tls"));
        if address.parse::<IpAddr>().is_err() {
            builder = builder.resolve(address, SocketAddr::new(ip, port));
        }
        let inner = builder.build()
            .map_err(|e| CheckResult::unknown(format!("building HTTP client: {e}")))?;

        let host = match ip {
            IpAddr::V6(v6) => format!("[{v6}]"),
            _ => address.to_string(),
        };
        let base = format!("{scheme}://{host}:{port}/zstack/v1");

        let username = ctx.str("username");
        let password = sha512_hex(&ctx.str("password"));

        let body = serde_json::json!({
            "logInByAccount": {
                "accountName": username,
                "password": password
            }
        })
        .to_string();

        let resp = inner
            .put(format!("{base}/accounts/login"))
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| CheckResult::critical(format!("{base}: {e}")))?;

        if resp.status().as_u16() == 401 {
            return Err(CheckResult::critical(format!(
                "{base}: login as '{username}' failed (HTTP 401)"
            )));
        }
        if !resp.status().is_success() {
            return Err(CheckResult::critical(format!(
                "{base}: login as '{username}' failed: HTTP {}",
                resp.status()
            )));
        }

        let body: Value = resp
            .bytes()
            .await
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| CheckResult::unknown(format!("{base}: invalid JSON on login response")))?;

        let session = body["inventory"]["uuid"]
            .as_str()
            .ok_or_else(|| CheckResult::critical(format!("{base}: login response missing session UUID")))?
            .to_string();

        Ok(ZsClient { inner, base, session })
    }

    async fn get(&self, path: &str) -> Result<Value, CheckResult> {
        let url = format!("{}{path}", self.base);
        let resp = self
            .inner
            .get(&url)
            .header("Authorization", format!("OAuth {}", self.session))
            .send()
            .await
            .map_err(|e| CheckResult::critical(format!("{url}: {e}")))?;

        match resp.status().as_u16() {
            401 => return Err(CheckResult::critical(format!("{url}: session expired or invalid (HTTP 401)"))),
            403 => return Err(CheckResult::critical(format!("{url}: permission denied (HTTP 403)"))),
            code if code >= 400 => return Err(CheckResult::critical(format!("{url}: HTTP {code}"))),
            _ => {}
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| CheckResult::unknown(format!("reading {path}: {e}")))?;
        serde_json::from_slice::<Value>(&bytes)
            .map_err(|e| CheckResult::unknown(format!("{url}: invalid JSON: {e}")))
    }
}

// Helper: extract the inventories array from a ZStack response.
fn inventories(v: &Value) -> Vec<Value> {
    v["inventories"].as_array().cloned().unwrap_or_default()
}

// ── ZSvirtHosts ───────────────────────────────────────────────────────────────

pub struct ZSvirtHosts;

#[async_trait]
impl CheckPlugin for ZSvirtHosts {
    fn info(&self) -> PluginInfo {
        let mut params = shared_params();
        params.extend([
            ParamSpec::number("warn_mem_pct", "Warning memory use (%)", 0.0, "0 disables."),
            ParamSpec::number("crit_mem_pct", "Critical memory use (%)", 0.0, "0 disables."),
        ]);
        PluginInfo {
            id: "zsvirt_hosts".into(),
            name: "ZSvirt — Hosts".into(),
            description: "Queries /zstack/v1/hosts and checks the state and connectivity of \
                every KVM host. CRITICAL when any host has status Disconnected; \
                WARNING when any host is in Maintenance or Disabled state. \
                Optionally alerts on memory utilisation.".into(),
            kind: "builtin",
            params,
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let zs = match ZsClient::connect(ctx).await {
            Ok(c) => c,
            Err(r) => return r,
        };

        let data = match zs.get("/hosts").await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        let hosts = inventories(&data);
        if hosts.is_empty() {
            return CheckResult::new(
                time_status,
                format!("{}: no hosts found, {ms:.0} ms", ctx.address),
            )
            .with_metric("response", ms, "ms");
        }

        let mut status = time_status;
        let mut parts: Vec<String> = Vec::new();

        // ── Connectivity: Disconnected → CRITICAL ─────────────────────────────
        let disconnected: Vec<&str> = hosts
            .iter()
            .filter(|h| h["status"].as_str() != Some("Connected"))
            .filter_map(|h| h["name"].as_str())
            .collect();
        if !disconnected.is_empty() {
            status = status.max(Status::Critical);
            parts.push(format!("disconnected: {}", disconnected.join(", ")));
        }

        // ── State: Maintenance/Disabled → WARNING ─────────────────────────────
        let not_enabled: Vec<String> = hosts
            .iter()
            .filter(|h| h["state"].as_str() != Some("Enabled"))
            .map(|h| {
                let name = h["name"].as_str().unwrap_or("?");
                let state = h["state"].as_str().unwrap_or("?");
                format!("{name} ({state})")
            })
            .collect();
        if !not_enabled.is_empty() {
            status = status.max(Status::Warning);
            parts.push(format!("not enabled: {}", not_enabled.join(", ")));
        }

        // ── Memory utilisation ────────────────────────────────────────────────
        let warn_mem = ctx.threshold("warn_mem_pct");
        let crit_mem = ctx.threshold("crit_mem_pct");
        let mut mem_issues: Vec<String> = Vec::new();
        for h in &hosts {
            let total = h["totalMemoryCapacity"].as_u64().unwrap_or(0);
            let avail = h["availableMemoryCapacity"].as_u64().unwrap_or(0);
            if total == 0 {
                continue;
            }
            let used_pct = (total - avail) as f64 / total as f64 * 100.0;
            let s = Status::from_thresholds(used_pct, warn_mem, crit_mem);
            if s > Status::Ok {
                status = status.max(s);
                let name = h["name"].as_str().unwrap_or("?");
                mem_issues.push(format!("{name} mem={used_pct:.0}%"));
            }
        }
        if !mem_issues.is_empty() {
            parts.push(format!("memory: {}", mem_issues.join(", ")));
        }

        let online = hosts.len() - disconnected.len();
        let summary = if parts.is_empty() {
            format!("{}/{} hosts Connected", online, hosts.len())
        } else {
            format!("{}/{} hosts Connected — {}", online, hosts.len(), parts.join("; "))
        };

        CheckResult::new(status, format!("{}: {summary}, {ms:.0} ms", ctx.address))
            .with_metric("hosts_total", hosts.len() as f64, "")
            .with_metric("hosts_connected", online as f64, "")
            .with_metric("response", ms, "ms")
    }
}

// ── ZSvirtVMs ─────────────────────────────────────────────────────────────────

pub struct ZSvirtVMs;

#[async_trait]
impl CheckPlugin for ZSvirtVMs {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "zsvirt_vms".into(),
            name: "ZSvirt — Virtual Machines".into(),
            description: "Queries /zstack/v1/vm-instances and reports the number of VMs in each \
                state. WARNING when any VM is in an unexpected transient state \
                (not Running, Stopped, or Paused).".into(),
            kind: "builtin",
            params: shared_params(),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let zs = match ZsClient::connect(ctx).await {
            Ok(c) => c,
            Err(r) => return r,
        };

        let data = match zs.get("/vm-instances").await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        let vms = inventories(&data);
        if vms.is_empty() {
            return CheckResult::new(
                time_status,
                format!("{}: no virtual machines found, {ms:.0} ms", ctx.address),
            )
            .with_metric("response", ms, "ms");
        }

        // States considered stable — anything else is a transient/error state
        let stable = ["Running", "Stopped", "Paused"];
        let running = vms.iter().filter(|v| v["state"].as_str() == Some("Running")).count();
        let stopped = vms.iter().filter(|v| v["state"].as_str() == Some("Stopped")).count();
        let unstable: Vec<String> = vms
            .iter()
            .filter(|v| !stable.contains(&v["state"].as_str().unwrap_or("")))
            .map(|v| {
                let name = v["name"].as_str().unwrap_or("?");
                let state = v["state"].as_str().unwrap_or("?");
                format!("{name} ({state})")
            })
            .collect();

        let vm_status = if unstable.is_empty() { Status::Ok } else { Status::Warning };
        let status = time_status.max(vm_status);

        let msg = if unstable.is_empty() {
            format!(
                "{}: {} VMs total — {} Running, {} Stopped, {ms:.0} ms",
                ctx.address,
                vms.len(),
                running,
                stopped,
            )
        } else {
            format!(
                "{}: {} VMs total — {} Running, {} Stopped; unstable: {}, {ms:.0} ms",
                ctx.address,
                vms.len(),
                running,
                stopped,
                unstable.join(", "),
            )
        };

        CheckResult::new(status, msg)
            .with_metric("vms_total", vms.len() as f64, "")
            .with_metric("vms_running", running as f64, "")
            .with_metric("vms_stopped", stopped as f64, "")
            .with_metric("response", ms, "ms")
    }
}

// ── ZSvirtManagement ──────────────────────────────────────────────────────────

/// Parses a ZStack timestamp like "Dec 23, 2026 2:58:36 AM" into a NaiveDateTime.
/// ZStack emits 12-hour times without leading zeros, so we try two format variants.
fn parse_zstack_time(s: &str) -> Option<NaiveDateTime> {
    for fmt in ["%b %e, %Y %l:%M:%S %p", "%b %d, %Y %I:%M:%S %p"] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(s.trim(), fmt) {
            return Some(dt);
        }
    }
    None
}

pub struct ZSvirtManagement;

#[async_trait]
impl CheckPlugin for ZSvirtManagement {
    fn info(&self) -> PluginInfo {
        let mut params = shared_params();
        params.extend([
            ParamSpec::number("stale_warn_secs", "Warning heartbeat age (s)", 120.0,
                "Warn when the management node heartbeat is older than this many seconds. 0 disables."),
            ParamSpec::number("stale_crit_secs", "Critical heartbeat age (s)", 300.0,
                "Critical when the management node heartbeat is older than this many seconds. 0 disables."),
        ]);
        PluginInfo {
            id: "zsvirt_management".into(),
            name: "ZSvirt — Management Node".into(),
            description: "Queries /zstack/v1/management-nodes and checks that at least one \
                management node is active and that its heartbeat timestamp is fresh. \
                CRITICAL when no management node is found or the heartbeat is stale.".into(),
            kind: "builtin",
            params,
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let zs = match ZsClient::connect(ctx).await {
            Ok(c) => c,
            Err(r) => return r,
        };

        let data = match zs.get("/management-nodes").await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        let nodes = inventories(&data);
        if nodes.is_empty() {
            return CheckResult::new(
                Status::Critical.max(time_status),
                format!("{}: no management nodes found, {ms:.0} ms", ctx.address),
            )
            .with_metric("response", ms, "ms");
        }

        let warn_secs = ctx.threshold("stale_warn_secs");
        let crit_secs = ctx.threshold("stale_crit_secs");
        let now = Utc::now().naive_utc();

        let mut status = time_status;
        let mut parts: Vec<String> = Vec::new();

        for node in &nodes {
            let host = node["hostName"].as_str().unwrap_or("?");
            let hb_str = node["heartBeat"].as_str().unwrap_or("");
            match parse_zstack_time(hb_str) {
                None => {
                    status = status.max(Status::Unknown);
                    parts.push(format!("{host}: cannot parse heartbeat '{hb_str}'"));
                }
                Some(hb) => {
                    let age_secs = (now - hb).num_seconds().max(0) as f64;
                    let hb_status = Status::from_thresholds(age_secs, warn_secs, crit_secs);
                    if hb_status > Status::Ok {
                        status = status.max(hb_status);
                        parts.push(format!("{host}: heartbeat {age_secs:.0}s ago"));
                    } else {
                        parts.push(format!("{host}: heartbeat {age_secs:.0}s ago"));
                    }
                }
            }
        }

        let msg = format!(
            "{}: {} management node(s) — {}, {ms:.0} ms",
            ctx.address,
            nodes.len(),
            parts.join("; ")
        );

        CheckResult::new(status, msg)
            .with_metric("management_nodes", nodes.len() as f64, "")
            .with_metric("response", ms, "ms")
    }
}

// ── ZSvirtNetworks ────────────────────────────────────────────────────────────

pub struct ZSvirtNetworks;

#[async_trait]
impl CheckPlugin for ZSvirtNetworks {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "zsvirt_networks".into(),
            name: "ZSvirt — Networks".into(),
            description: "Queries /zstack/v1/l3-networks and checks that all virtual networks \
                are in Enabled state. WARNING when any network is Disabled.".into(),
            kind: "builtin",
            params: shared_params(),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let zs = match ZsClient::connect(ctx).await {
            Ok(c) => c,
            Err(r) => return r,
        };

        let data = match zs.get("/l3-networks").await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        let networks = inventories(&data);
        if networks.is_empty() {
            return CheckResult::new(
                time_status,
                format!("{}: no networks found, {ms:.0} ms", ctx.address),
            )
            .with_metric("response", ms, "ms");
        }

        let disabled: Vec<&str> = networks
            .iter()
            .filter(|n| n["state"].as_str() != Some("Enabled"))
            .filter_map(|n| n["name"].as_str())
            .collect();

        let net_status = if disabled.is_empty() { Status::Ok } else { Status::Warning };
        let status = time_status.max(net_status);

        let msg = if disabled.is_empty() {
            format!("{}: {}/{} networks Enabled, {ms:.0} ms", ctx.address, networks.len(), networks.len())
        } else {
            format!(
                "{}: {}/{} networks Enabled — disabled: {}, {ms:.0} ms",
                ctx.address,
                networks.len() - disabled.len(),
                networks.len(),
                disabled.join(", ")
            )
        };

        CheckResult::new(status, msg)
            .with_metric("networks_total", networks.len() as f64, "")
            .with_metric("networks_disabled", disabled.len() as f64, "")
            .with_metric("response", ms, "ms")
    }
}

// ── ZSvirtClusters ────────────────────────────────────────────────────────────

pub struct ZSvirtClusters;

#[async_trait]
impl CheckPlugin for ZSvirtClusters {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "zsvirt_clusters".into(),
            name: "ZSvirt — Clusters".into(),
            description: "Queries /zstack/v1/clusters and checks that all compute clusters \
                are in Enabled state. WARNING when any cluster is Disabled.".into(),
            kind: "builtin",
            params: shared_params(),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let zs = match ZsClient::connect(ctx).await {
            Ok(c) => c,
            Err(r) => return r,
        };

        let data = match zs.get("/clusters").await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        let clusters = inventories(&data);
        if clusters.is_empty() {
            return CheckResult::new(
                time_status,
                format!("{}: no clusters found, {ms:.0} ms", ctx.address),
            )
            .with_metric("response", ms, "ms");
        }

        let disabled: Vec<String> = clusters
            .iter()
            .filter(|c| c["state"].as_str() != Some("Enabled"))
            .map(|c| {
                let name = c["name"].as_str().unwrap_or("?");
                let state = c["state"].as_str().unwrap_or("?");
                format!("{name} ({state})")
            })
            .collect();

        let cluster_status = if disabled.is_empty() { Status::Ok } else { Status::Warning };
        let status = time_status.max(cluster_status);

        let msg = if disabled.is_empty() {
            format!("{}: {}/{} clusters Enabled, {ms:.0} ms", ctx.address, clusters.len(), clusters.len())
        } else {
            format!(
                "{}: {}/{} clusters Enabled — disabled: {}, {ms:.0} ms",
                ctx.address,
                clusters.len() - disabled.len(),
                clusters.len(),
                disabled.join(", ")
            )
        };

        CheckResult::new(status, msg)
            .with_metric("clusters_total", clusters.len() as f64, "")
            .with_metric("clusters_disabled", disabled.len() as f64, "")
            .with_metric("response", ms, "ms")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn password_hashing() {
        // Known SHA-512 of "password"
        let expected = "b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86";
        assert_eq!(sha512_hex("password"), expected);
    }

    fn host(name: &str, state: &str, status: &str, total_mem: u64, avail_mem: u64) -> Value {
        json!({
            "name": name,
            "state": state,
            "status": status,
            "totalMemoryCapacity": total_mem,
            "availableMemoryCapacity": avail_mem,
        })
    }

    fn vm(name: &str, state: &str) -> Value {
        json!({"name": name, "state": state})
    }

    #[test]
    fn all_hosts_ok() {
        let hosts = [host("h1", "Enabled", "Connected", 8_000_000_000, 4_000_000_000)];
        let disc: Vec<_> = hosts.iter().filter(|h| h["status"].as_str() != Some("Connected")).collect();
        assert!(disc.is_empty());
    }

    #[test]
    fn disconnected_host_is_critical() {
        let hosts = [
            host("h1", "Enabled", "Connected", 8_000_000_000, 4_000_000_000),
            host("h2", "Enabled", "Disconnected", 8_000_000_000, 8_000_000_000),
        ];
        let disc: Vec<_> = hosts.iter().filter(|h| h["status"].as_str() != Some("Connected")).collect();
        assert_eq!(disc.len(), 1);
        assert_eq!(disc[0]["name"].as_str(), Some("h2"));
    }

    #[test]
    fn maintenance_host_is_warning() {
        let hosts = [host("h1", "Maintenance", "Connected", 8_000_000_000, 8_000_000_000)];
        let not_enabled: Vec<_> = hosts.iter().filter(|h| h["state"].as_str() != Some("Enabled")).collect();
        assert_eq!(not_enabled.len(), 1);
    }

    #[test]
    fn memory_utilisation_math() {
        let total: u64 = 8_000_000_000;
        let avail: u64 = 800_000_000; // 90% used
        let pct = (total - avail) as f64 / total as f64 * 100.0;
        assert!((pct - 90.0).abs() < 0.001);
    }

    #[test]
    fn unstable_vm_is_warning() {
        let vms = [vm("vm1", "Running"), vm("vm2", "Starting"), vm("vm3", "Stopped")];
        let stable = ["Running", "Stopped", "Paused"];
        let unstable: Vec<_> = vms.iter().filter(|v| !stable.contains(&v["state"].as_str().unwrap_or(""))).collect();
        assert_eq!(unstable.len(), 1);
        assert_eq!(unstable[0]["name"].as_str(), Some("vm2"));
    }

    #[test]
    fn all_vms_stable() {
        let vms = [vm("vm1", "Running"), vm("vm2", "Stopped"), vm("vm3", "Paused")];
        let stable = ["Running", "Stopped", "Paused"];
        let unstable: Vec<_> = vms.iter().filter(|v| !stable.contains(&v["state"].as_str().unwrap_or(""))).collect();
        assert!(unstable.is_empty());
    }

    #[test]
    fn heartbeat_parsing() {
        // Both formats that ZStack emits
        assert!(parse_zstack_time("Dec 23, 2026 2:58:36 AM").is_some());
        assert!(parse_zstack_time("Dec 23, 2026 11:30:00 PM").is_some());
        assert!(parse_zstack_time("Dec  2, 2026 9:08:57 PM").is_some()); // space-padded single digit day
        assert!(parse_zstack_time("garbage").is_none());
    }

    #[test]
    fn heartbeat_age_thresholds() {
        // A heartbeat 10 seconds ago is fresh
        let now = Utc::now().naive_utc();
        let recent = now - chrono::Duration::seconds(10);
        let age = (now - recent).num_seconds() as f64;
        assert!(Status::from_thresholds(age, Some(120.0), Some(300.0)) == Status::Ok);

        // A heartbeat 200 seconds ago is warning
        let old = now - chrono::Duration::seconds(200);
        let age2 = (now - old).num_seconds() as f64;
        assert!(Status::from_thresholds(age2, Some(120.0), Some(300.0)) == Status::Warning);

        // A heartbeat 400 seconds ago is critical
        let stale = now - chrono::Duration::seconds(400);
        let age3 = (now - stale).num_seconds() as f64;
        assert!(Status::from_thresholds(age3, Some(120.0), Some(300.0)) == Status::Critical);
    }

    #[test]
    fn network_state_check() {
        let nets = [
            json!({"name": "net-prod", "state": "Enabled"}),
            json!({"name": "net-dev", "state": "Disabled"}),
        ];
        let disabled: Vec<_> = nets.iter().filter(|n| n["state"].as_str() != Some("Enabled")).collect();
        assert_eq!(disabled.len(), 1);
        assert_eq!(disabled[0]["name"].as_str(), Some("net-dev"));
    }

    #[test]
    fn cluster_state_check() {
        let clusters = [
            json!({"name": "prod-cluster", "state": "Enabled"}),
            json!({"name": "staging-cluster", "state": "Maintenance"}),
        ];
        let disabled: Vec<_> = clusters.iter().filter(|c| c["state"].as_str() != Some("Enabled")).collect();
        assert_eq!(disabled.len(), 1);
    }
}
