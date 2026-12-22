//! Matrix Synapse check: verifies health, federation and client API endpoints.
//!
//! Three sub-checks run in parallel against the configured host and port:
//!
//!   /health                          → body must be "OK"           (CRITICAL if fails)
//!   /_matrix/federation/v1/version   → must return server version  (WARNING if fails)
//!   /_matrix/client/versions         → must return versions array  (WARNING if fails)

use std::{
    net::{IpAddr, SocketAddr},
    time::Instant,
};

use async_trait::async_trait;
use serde_json::Value;

use super::{clean_address, resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

pub struct Synapse;

#[async_trait]
impl CheckPlugin for Synapse {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "synapse".into(),
            name: "Matrix Synapse".into(),
            description: "Checks a Matrix Synapse homeserver by querying three endpoints in \
                parallel: /health (must return \"OK\"), /_matrix/federation/v1/version \
                (federation reachability) and /_matrix/client/versions (client API). \
                A failing health endpoint is CRITICAL; failing federation or client API \
                is WARNING.".into(),
            kind: "builtin",
            params: vec![
                ParamSpec::select("scheme", "Protocol", &["http", "https"], "http",
                    "Synapse usually listens on plain HTTP internally (port 8008) and relies on a reverse proxy for TLS."),
                ParamSpec::number("port", "Port", 8008.0, "Default Synapse HTTP listener port."),
                ParamSpec::boolean("verify_tls", "Verify TLS certificate", true,
                    "Disable only when Synapse terminates TLS itself with a self-signed certificate."),
                ParamSpec::ip_version(),
                ParamSpec::number("warn_ms", "Warning response (ms)", 2000.0, "0 disables."),
                ParamSpec::number("crit_ms", "Critical response (ms)", 8000.0, "0 disables."),
            ],
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let scheme = if ctx.str("scheme") == "https" { "https" } else { "http" };
        let port = match ctx.num("port").unwrap_or(0.0) as u16 {
            0 => 8008,
            p => p,
        };
        let address = clean_address(ctx.address);
        let ip = match resolve(address, ctx.ip_pref()).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };

        let mut builder = reqwest::Client::builder()
            .timeout(ctx.timeout)
            .user_agent(concat!("Monrustic/", env!("CARGO_PKG_VERSION")))
            .danger_accept_invalid_certs(!ctx.bool("verify_tls"));
        if address.parse::<IpAddr>().is_err() {
            builder = builder.resolve(address, SocketAddr::new(ip, port));
        }
        let client = match builder.build() {
            Ok(c) => c,
            Err(e) => return CheckResult::unknown(format!("building HTTP client: {e}")),
        };

        let host = match ip {
            IpAddr::V6(v6) => format!("[{v6}]"),
            _ => address.to_string(),
        };
        let base = format!("{scheme}://{host}:{port}");

        // ── Run all three checks in parallel ──────────────────────────────────
        let started = Instant::now();
        let (health, federation, client_api) = tokio::join!(
            fetch_health(&client, &base),
            fetch_federation(&client, &base),
            fetch_client_versions(&client, &base),
        );
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        let time_status =
            Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        // ── Health failure → CRITICAL immediately ─────────────────────────────
        if let Err(ref e) = health {
            return CheckResult::new(
                Status::Critical.max(time_status),
                format!("{ip}: health check failed: {e}, {ms:.0} ms"),
            )
            .with_metric("response", ms, "ms");
        }

        // ── Build status and message from remaining checks ────────────────────
        let mut status = time_status;
        let mut parts = vec!["health OK".to_string()];

        match federation {
            Ok(ref version) => parts.push(format!("federation OK (Synapse {version})")),
            Err(ref e) => {
                status = status.max(Status::Warning);
                parts.push(format!("federation: {e}"));
            }
        }

        match client_api {
            Ok(count) => parts.push(format!("client API OK ({count} versions)")),
            Err(ref e) => {
                status = status.max(Status::Warning);
                parts.push(format!("client API: {e}"));
            }
        }

        parts.push(format!("{ms:.0} ms"));
        CheckResult::new(status, format!("{ip}: {}", parts.join(", ")))
            .with_metric("response", ms, "ms")
    }
}

/// GET /health — expects HTTP 200 with body "OK".
async fn fetch_health(client: &reqwest::Client, base: &str) -> Result<(), String> {
    let url = format!("{base}/health");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let body = resp.text().await.map_err(|e| e.to_string())?;
    if body.trim() != "OK" {
        let preview: String = body.trim().chars().take(60).collect();
        return Err(format!("unexpected response: '{preview}'"));
    }
    Ok(())
}

/// GET /_matrix/federation/v1/version — returns the Synapse version string.
async fn fetch_federation(client: &reqwest::Client, base: &str) -> Result<String, String> {
    let url = format!("{base}/_matrix/federation/v1/version");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let body: Value = resp
        .bytes()
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| "invalid JSON response".to_string())?;
    let version = body["server"]["version"]
        .as_str()
        .ok_or_else(|| "missing server.version field".to_string())?
        .to_string();
    Ok(version)
}

/// GET /_matrix/client/versions — returns the number of supported spec versions.
async fn fetch_client_versions(client: &reqwest::Client, base: &str) -> Result<usize, String> {
    let url = format!("{base}/_matrix/client/versions");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let body: Value = resp
        .bytes()
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| "invalid JSON response".to_string())?;
    let count = body["versions"]
        .as_array()
        .ok_or_else(|| "missing 'versions' array".to_string())?
        .len();
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_health() -> Result<(), String> { Ok(()) }
    fn err_health() -> Result<(), String> { Err("connection refused".into()) }
    fn ok_fed() -> Result<String, String> { Ok("1.156.0".into()) }
    fn err_fed() -> Result<String, String> { Err("HTTP 403".into()) }
    fn ok_client() -> Result<usize, String> { Ok(19) }
    fn err_client() -> Result<usize, String> { Err("HTTP 500".into()) }

    fn eval(
        health: Result<(), String>,
        federation: Result<String, String>,
        client_api: Result<usize, String>,
    ) -> (Status, String) {
        let ms = 42.0_f64;
        let ip = "10.0.1.27";

        if let Err(ref e) = health {
            return (Status::Critical, format!("{ip}: health check failed: {e}, {ms:.0} ms"));
        }

        let mut status = Status::Ok;
        let mut parts = vec!["health OK".to_string()];

        match federation {
            Ok(ref v) => parts.push(format!("federation OK (Synapse {v})")),
            Err(ref e) => {
                status = status.max(Status::Warning);
                parts.push(format!("federation: {e}"));
            }
        }
        match client_api {
            Ok(c) => parts.push(format!("client API OK ({c} versions)")),
            Err(ref e) => {
                status = status.max(Status::Warning);
                parts.push(format!("client API: {e}"));
            }
        }
        parts.push(format!("{ms:.0} ms"));
        (status, format!("{ip}: {}", parts.join(", ")))
    }

    #[test]
    fn all_ok() {
        let (s, msg) = eval(ok_health(), ok_fed(), ok_client());
        assert_eq!(s, Status::Ok);
        assert!(msg.contains("health OK"));
        assert!(msg.contains("federation OK (Synapse 1.156.0)"));
        assert!(msg.contains("client API OK (19 versions)"));
    }

    #[test]
    fn health_fail_is_critical() {
        let (s, msg) = eval(err_health(), ok_fed(), ok_client());
        assert_eq!(s, Status::Critical);
        assert!(msg.contains("health check failed"));
    }

    #[test]
    fn federation_fail_is_warning() {
        let (s, _) = eval(ok_health(), err_fed(), ok_client());
        assert_eq!(s, Status::Warning);
    }

    #[test]
    fn client_api_fail_is_warning() {
        let (s, _) = eval(ok_health(), ok_fed(), err_client());
        assert_eq!(s, Status::Warning);
    }

    #[test]
    fn both_soft_checks_fail_is_warning() {
        let (s, msg) = eval(ok_health(), err_fed(), err_client());
        assert_eq!(s, Status::Warning);
        assert!(msg.contains("federation: HTTP 403"));
        assert!(msg.contains("client API: HTTP 500"));
    }

    #[test]
    fn health_fail_overrides_soft_failures() {
        let (s, _) = eval(err_health(), err_fed(), err_client());
        assert_eq!(s, Status::Critical);
    }
}
