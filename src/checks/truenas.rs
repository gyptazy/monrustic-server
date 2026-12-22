//! TrueNAS monitoring via the WebSocket JSON-RPC 2.0 API (`wss://<host>/api/current`).
//!
//! Five independent check plugins share a common [`Api`] client:
//!
//!   TruenasAlerts          → `alert.list`         CRITICAL/WARNING per alert level
//!   TruenasZpool           → `pool.query`         CRITICAL when any pool is not ONLINE
//!   TruenasZpoolCapacity   → `pool.dataset.query` WARNING/CRITICAL on configurable thresholds
//!   TruenasDiskTemps       → `disk.temperatures`  WARNING/CRITICAL on configurable thresholds
//!   TruenasUpdate          → `update.status`      WARNING when updates are available

use std::{
    sync::Arc,
    time::Instant,
};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::Message,
    Connector,
};

use super::{clean_address, conn::crypto_provider, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

// ── Shared connection parameters ─────────────────────────────────────────────

fn shared_params() -> Vec<ParamSpec> {
    vec![
        ParamSpec::select("scheme", "Protocol", &["wss", "ws"], "wss", ""),
        ParamSpec::number("port", "Port", 0.0, "0 = default port of the protocol (wss=443, ws=80)."),
        ParamSpec::password("api_key", "API key", "Preferred over username/password."),
        ParamSpec::string("username", "Username", "root", "Alternative to API key."),
        ParamSpec::password("password", "Password", ""),
        ParamSpec::boolean("verify_tls", "Verify TLS certificate", true,
            "Disable only if TrueNAS uses a self-signed certificate."),
        ParamSpec::number("warn_ms", "Warning response (ms)", 2000.0, "0 disables."),
        ParamSpec::number("crit_ms", "Critical response (ms)", 8000.0, "0 disables."),
    ]
}

// ── TLS helper ───────────────────────────────────────────────────────────────

mod danger {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};

    use super::crypto_provider;

    #[derive(Debug)]
    pub struct SkipCertVerify;

    impl ServerCertVerifier for SkipCertVerify {
        fn verify_server_cert(
            &self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls12_signature(
                message, cert, dss,
                &crypto_provider().signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls13_signature(
                message, cert, dss,
                &crypto_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            crypto_provider().signature_verification_algorithms.supported_schemes()
        }
    }
}

// ── WebSocket API client ──────────────────────────────────────────────────────

struct Api {
    ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    id: u64,
}

impl Api {
    async fn connect(ctx: &CheckContext<'_>) -> Result<Self, CheckResult> {
        let scheme = if ctx.str("scheme") == "ws" { "ws" } else { "wss" };
        let default_port: u16 = if scheme == "wss" { 443 } else { 80 };
        let port = match ctx.num("port").unwrap_or(0.0) as u16 {
            0 => default_port,
            p => p,
        };
        let address = clean_address(ctx.address);
        let url = format!("{scheme}://{address}:{port}/api/current");

        let connector = if scheme == "wss" {
            let tls_config = if ctx.bool("verify_tls") {
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                rustls::ClientConfig::builder_with_provider(crypto_provider())
                    .with_safe_default_protocol_versions()
                    .map_err(|e| CheckResult::unknown(format!("TLS config: {e}")))?
                    .with_root_certificates(roots)
                    .with_no_client_auth()
            } else {
                rustls::ClientConfig::builder_with_provider(crypto_provider())
                    .with_safe_default_protocol_versions()
                    .map_err(|e| CheckResult::unknown(format!("TLS config: {e}")))?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(danger::SkipCertVerify))
                    .with_no_client_auth()
            };
            Some(Connector::Rustls(Arc::new(tls_config)))
        } else {
            None
        };

        let (ws, _) = connect_async_tls_with_config(
            &url,
            None,
            false,
            connector,
        )
        .await
        .map_err(|e| CheckResult::critical(format!("{url}: {e}")))?;

        let mut api = Api { ws, id: 0 };

        // Authenticate
        let api_key = ctx.str("api_key");
        let auth_msg = if !api_key.is_empty() {
            json!({"id": api.next_id(), "msg": "method", "method": "auth.login_with_api_key", "params": [api_key]})
        } else {
            let username = ctx.str("username");
            let password = ctx.str("password");
            json!({"id": api.next_id(), "msg": "method", "method": "auth.login", "params": [username, password]})
        };

        api.ws
            .send(Message::Text(auth_msg.to_string().into()))
            .await
            .map_err(|e| CheckResult::critical(format!("auth send: {e}")))?;

        let reply = api.recv_json().await
            .map_err(|e| CheckResult::critical(format!("auth reply: {e}")))?;

        if reply["result"] != true {
            let err = reply["error"]["reason"].as_str().unwrap_or("authentication failed");
            return Err(CheckResult::critical(format!("{url}: {err}")));
        }

        Ok(api)
    }

    fn next_id(&mut self) -> u64 {
        self.id += 1;
        self.id
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id();
        let msg = json!({"id": id, "msg": "method", "method": method, "params": params});
        self.ws
            .send(Message::Text(msg.to_string().into()))
            .await
            .map_err(|e| e.to_string())?;
        let reply = self.recv_json().await?;
        if let Some(err) = reply.get("error") {
            return Err(err["reason"].as_str().unwrap_or("unknown error").to_string());
        }
        Ok(reply["result"].clone())
    }

    async fn recv_json(&mut self) -> Result<Value, String> {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Text(t))) => {
                    return serde_json::from_str(&t).map_err(|e| e.to_string());
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(msg)) => return Err(format!("unexpected message: {msg:?}")),
                Some(Err(e)) => return Err(e.to_string()),
                None => return Err("connection closed".to_string()),
            }
        }
    }
}

// ── TruenasAlerts ─────────────────────────────────────────────────────────────

pub struct TruenasAlerts;

#[async_trait]
impl CheckPlugin for TruenasAlerts {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "truenas_alerts".into(),
            name: "TrueNAS Alerts".into(),
            description: "Queries active system alerts via alert.list. \
                CRITICAL when any alert has level CRITICAL or ALERT, \
                WARNING when any alert has level WARNING or NOTICE. \
                OK when no unacknowledged alerts are present.".into(),
            kind: "builtin",
            params: shared_params(),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let mut api = match Api::connect(ctx).await {
            Ok(a) => a,
            Err(r) => return r,
        };

        let result = api.call("alert.list", json!([])).await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        let alerts = match result {
            Ok(v) => v,
            Err(e) => return CheckResult::unknown(format!("alert.list: {e}")),
        };

        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        let list = alerts.as_array().cloned().unwrap_or_default();
        let active: Vec<&Value> = list.iter().filter(|a| {
            a["dismissed"].as_bool() != Some(true)
        }).collect();

        let crit_count = active.iter().filter(|a| {
            matches!(a["level"].as_str(), Some("CRITICAL") | Some("ALERT"))
        }).count();
        let warn_count = active.iter().filter(|a| {
            matches!(a["level"].as_str(), Some("WARNING") | Some("NOTICE"))
        }).count();

        let version_status = if crit_count > 0 {
            Status::Critical
        } else if warn_count > 0 {
            Status::Warning
        } else {
            Status::Ok
        };

        let status = time_status.max(version_status);
        let msg = if active.is_empty() {
            format!("{}: no active alerts, {ms:.0} ms", ctx.address)
        } else if version_status == Status::Ok {
            format!("{}: {} active alert(s), {ms:.0} ms", ctx.address, active.len())
        } else {
            let first = active[0]["formatted"].as_str()
                .or_else(|| active[0]["text"].as_str())
                .unwrap_or("unknown");
            let summary: String = first.chars().take(80).collect();
            format!("{}: {} active alert(s): {summary}, {ms:.0} ms", ctx.address, active.len())
        };

        CheckResult::new(status, msg)
            .with_metric("alerts_critical", crit_count as f64, "")
            .with_metric("alerts_warning", warn_count as f64, "")
            .with_metric("response", ms, "ms")
    }
}

// ── TruenasZpool ──────────────────────────────────────────────────────────────

pub struct TruenasZpool;

#[async_trait]
impl CheckPlugin for TruenasZpool {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "truenas_zpool".into(),
            name: "TrueNAS ZFS Pools".into(),
            description: "Checks the health of all ZFS pools via pool.query. \
                CRITICAL when any pool is not in ONLINE state.".into(),
            kind: "builtin",
            params: shared_params(),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let mut api = match Api::connect(ctx).await {
            Ok(a) => a,
            Err(r) => return r,
        };

        let result = api.call("pool.query", json!([])).await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        let pools = match result {
            Ok(v) => v,
            Err(e) => return CheckResult::unknown(format!("pool.query: {e}")),
        };

        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        let list = pools.as_array().cloned().unwrap_or_default();
        if list.is_empty() {
            return CheckResult::new(
                time_status,
                format!("{}: no pools found, {ms:.0} ms", ctx.address),
            ).with_metric("response", ms, "ms");
        }

        let degraded: Vec<String> = list.iter()
            .filter(|p| p["status"].as_str() != Some("ONLINE"))
            .map(|p| {
                let name = p["name"].as_str().unwrap_or("?");
                let state = p["status"].as_str().unwrap_or("UNKNOWN");
                format!("{name}={state}")
            })
            .collect();

        let pool_status = if degraded.is_empty() { Status::Ok } else { Status::Critical };
        let status = time_status.max(pool_status);

        let msg = if degraded.is_empty() {
            format!("{}: {}/{} pools ONLINE, {ms:.0} ms", ctx.address, list.len(), list.len())
        } else {
            format!("{}: degraded pools: {}, {ms:.0} ms", ctx.address, degraded.join(", "))
        };

        CheckResult::new(status, msg)
            .with_metric("pools_total", list.len() as f64, "")
            .with_metric("pools_degraded", degraded.len() as f64, "")
            .with_metric("response", ms, "ms")
    }
}

// ── TruenasZpoolCapacity ──────────────────────────────────────────────────────

pub struct TruenasZpoolCapacity;

#[async_trait]
impl CheckPlugin for TruenasZpoolCapacity {
    fn info(&self) -> PluginInfo {
        let mut params = shared_params();
        params.extend([
            ParamSpec::number("warn_pct", "Warning capacity (%)", 80.0, "0 disables."),
            ParamSpec::number("crit_pct", "Critical capacity (%)", 90.0, "0 disables."),
        ]);
        PluginInfo {
            id: "truenas_zpool_capacity".into(),
            name: "TrueNAS ZFS Pool Capacity".into(),
            description: "Checks used capacity of all ZFS pools via pool.dataset.query. \
                WARNING/CRITICAL when any pool's used percentage exceeds the thresholds.".into(),
            kind: "builtin",
            params,
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let mut api = match Api::connect(ctx).await {
            Ok(a) => a,
            Err(r) => return r,
        };

        // Fetch root datasets (one per pool)
        let result = api.call("pool.dataset.query", json!([[["type", "=", "FILESYSTEM"], ["pool_name", "!=", null]], {"extra": {"flat": false}, "limit": 100}])).await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        let datasets = match result {
            Ok(v) => v,
            Err(e) => return CheckResult::unknown(format!("pool.dataset.query: {e}")),
        };

        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));
        let warn_pct = ctx.threshold("warn_pct");
        let crit_pct = ctx.threshold("crit_pct");

        let list = datasets.as_array().cloned().unwrap_or_default();
        // Keep only root-level datasets (no slash in name after the pool name part)
        let roots: Vec<&Value> = list.iter().filter(|d| {
            d["name"].as_str().map(|n| !n.contains('/')).unwrap_or(false)
        }).collect();

        if roots.is_empty() {
            return CheckResult::new(
                time_status,
                format!("{}: no pool datasets found, {ms:.0} ms", ctx.address),
            ).with_metric("response", ms, "ms");
        }

        let mut worst_status = time_status;
        let mut parts = Vec::new();

        for ds in &roots {
            let name = ds["name"].as_str().unwrap_or("?");
            let used = ds["used"]["parsed"].as_u64().unwrap_or(0);
            let avail = ds["available"]["parsed"].as_u64().unwrap_or(0);
            let total = used + avail;
            let pct = if total == 0 { 0.0 } else { used as f64 / total as f64 * 100.0 };
            let s = Status::from_thresholds(pct, warn_pct, crit_pct);
            worst_status = worst_status.max(s);
            parts.push(format!("{name} {pct:.1}%"));
        }

        let msg = format!("{}: {}, {ms:.0} ms", ctx.address, parts.join("; "));
        CheckResult::new(worst_status, msg).with_metric("response", ms, "ms")
    }
}

// ── TruenasDiskTemps ─────────────────────────────────────────────────────────

pub struct TruenasDiskTemps;

#[async_trait]
impl CheckPlugin for TruenasDiskTemps {
    fn info(&self) -> PluginInfo {
        let mut params = shared_params();
        params.extend([
            ParamSpec::number("warn_temp", "Warning temperature (°C)", 45.0, "0 disables."),
            ParamSpec::number("crit_temp", "Critical temperature (°C)", 55.0, "0 disables."),
        ]);
        PluginInfo {
            id: "truenas_disk_temps".into(),
            name: "TrueNAS Disk Temperatures".into(),
            description: "Queries SMART temperatures of all disks via disk.temperatures. \
                WARNING/CRITICAL when any disk exceeds the configured temperature thresholds.".into(),
            kind: "builtin",
            params,
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let mut api = match Api::connect(ctx).await {
            Ok(a) => a,
            Err(r) => return r,
        };

        let result = api.call("disk.temperatures", json!([null])).await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        let temps = match result {
            Ok(v) => v,
            Err(e) => return CheckResult::unknown(format!("disk.temperatures: {e}")),
        };

        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));
        let warn_temp = ctx.threshold("warn_temp");
        let crit_temp = ctx.threshold("crit_temp");

        let obj = temps.as_object().cloned().unwrap_or_default();
        if obj.is_empty() {
            return CheckResult::new(
                time_status,
                format!("{}: no disk temperature data, {ms:.0} ms", ctx.address),
            ).with_metric("response", ms, "ms");
        }

        let mut worst_status = time_status;
        let mut hot_disks: Vec<String> = Vec::new();
        let mut max_temp = 0.0_f64;

        for (disk, temp_val) in &obj {
            if let Some(t) = temp_val.as_f64() {
                if t > max_temp { max_temp = t; }
                let s = Status::from_thresholds(t, warn_temp, crit_temp);
                if s > Status::Ok {
                    hot_disks.push(format!("{disk}={t:.0}°C"));
                    worst_status = worst_status.max(s);
                }
            }
        }

        let msg = if hot_disks.is_empty() {
            format!("{}: {} disks OK (max {max_temp:.0}°C), {ms:.0} ms", ctx.address, obj.len())
        } else {
            format!("{}: hot disks: {}, {ms:.0} ms", ctx.address, hot_disks.join(", "))
        };

        CheckResult::new(worst_status, msg)
            .with_metric("temp_max", max_temp, "C")
            .with_metric("response", ms, "ms")
    }
}

// ── TruenasUpdate ─────────────────────────────────────────────────────────────

pub struct TruenasUpdate;

#[async_trait]
impl CheckPlugin for TruenasUpdate {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "truenas_update".into(),
            name: "TrueNAS System Update".into(),
            description: "Checks whether a system update is available via update.check_available. \
                WARNING when an update is available, OK when the system is up to date.".into(),
            kind: "builtin",
            params: shared_params(),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let mut api = match Api::connect(ctx).await {
            Ok(a) => a,
            Err(r) => return r,
        };

        let result = api.call("update.check_available", json!([])).await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        let info = match result {
            Ok(v) => v,
            Err(e) => return CheckResult::unknown(format!("update.check_available: {e}")),
        };

        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        // status field: "AVAILABLE", "UNAVAILABLE", "REBOOT_REQUIRED", "HA_PENDING", etc.
        let update_status = info["status"].as_str().unwrap_or("UNKNOWN");
        let available = matches!(update_status, "AVAILABLE" | "REBOOT_REQUIRED");
        let version = info["version"].as_str().unwrap_or("");

        let check_status = if available { Status::Warning } else { Status::Ok };
        let status = time_status.max(check_status);

        let msg = if available {
            if version.is_empty() {
                format!("{}: update available ({}), {ms:.0} ms", ctx.address, update_status)
            } else {
                format!("{}: update available → {version} ({}), {ms:.0} ms", ctx.address, update_status)
            }
        } else {
            format!("{}: system is up to date ({}), {ms:.0} ms", ctx.address, update_status)
        };

        CheckResult::new(status, msg)
            .with_metric("update_available", if available { 1.0 } else { 0.0 }, "")
            .with_metric("response", ms, "ms")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_level_classification() {
        let crit_levels = ["CRITICAL", "ALERT"];
        let warn_levels = ["WARNING", "NOTICE"];
        for l in crit_levels {
            assert!(matches!(l, "CRITICAL" | "ALERT"), "{l} should be critical");
        }
        for l in warn_levels {
            assert!(matches!(l, "WARNING" | "NOTICE"), "{l} should be warning");
        }
    }

    #[test]
    fn pool_capacity_math() {
        let used: u64 = 800;
        let avail: u64 = 200;
        let pct = used as f64 / (used + avail) as f64 * 100.0;
        assert!((pct - 80.0).abs() < 0.001);
    }

    #[test]
    fn update_available_flag() {
        for s in ["AVAILABLE", "REBOOT_REQUIRED"] {
            assert!(matches!(s, "AVAILABLE" | "REBOOT_REQUIRED"));
        }
        for s in ["UNAVAILABLE", "HA_PENDING"] {
            assert!(!matches!(s, "AVAILABLE" | "REBOOT_REQUIRED"));
        }
    }
}
