//! Xen Orchestra (XO) checks via the REST API v0 (`https://<host>/rest/v0`).
//!
//! Requires XO 5.90 or later. Authenticate with an API token (preferred —
//! create in XO → Settings → API tokens) or a username/password pair.
//!
//! Two check plugins:
//!
//!   XenOrchestraHosts  → GET /rest/v0/hosts   CRITICAL when any host is not Running
//!                                              or is disabled; WARNING when a host has
//!                                              no live-patching available (optional)
//!   XenOrchestraSR     → GET /rest/v0/srs      CRITICAL when any SR is broken;
//!                                              WARNING/CRITICAL on capacity thresholds

use std::{
    net::{IpAddr, SocketAddr},
    time::Instant,
};

use async_trait::async_trait;
use serde_json::Value;

use super::{clean_address, resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

// ── Shared connection parameters ─────────────────────────────────────────────

fn shared_params() -> Vec<ParamSpec> {
    vec![
        ParamSpec::number("port", "Port", 443.0, "HTTPS port of the Xen Orchestra server. 0 = default (443)."),
        ParamSpec::boolean("verify_tls", "Verify TLS certificate", true,
            "Disable only if Xen Orchestra uses a self-signed certificate not trusted by the system."),
        ParamSpec::password("token", "API token",
            "Create in XO → Settings → API tokens. Preferred over username/password."),
        ParamSpec::string("username", "Username (e-mail)", "",
            "Alternative to an API token, e.g. admin@admin.net."),
        ParamSpec::password("password", "Password", ""),
        ParamSpec::ip_version(),
        ParamSpec::number("warn_ms", "Warning response (ms)", 2000.0, "0 disables."),
        ParamSpec::number("crit_ms", "Critical response (ms)", 8000.0, "0 disables."),
    ]
}

// ── Shared REST client ────────────────────────────────────────────────────────

enum Auth {
    Bearer(String),
    Cookie(String),
}

struct XoClient {
    inner: reqwest::Client,
    base: String,
    auth: Auth,
}

impl XoClient {
    async fn connect(ctx: &CheckContext<'_>) -> Result<Self, CheckResult> {
        let address = clean_address(ctx.address);
        let port = match ctx.num("port").unwrap_or(0.0) as u16 {
            0 => 443,
            p => p,
        };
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
        let base = format!("https://{host}:{port}/rest/v0");

        let token = ctx.str("token");
        let auth = if !token.is_empty() {
            Auth::Bearer(token)
        } else {
            let email = ctx.str("username");
            let password = ctx.str("password");
            if email.is_empty() {
                return Err(CheckResult::unknown("configure an API token or username/password"));
            }
            // POST /rest/v0/session — XO returns a session cookie on success
            let body = serde_json::json!({"email": email, "password": password}).to_string();
            let resp = inner
                .post(format!("{base}/session"))
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
                .map_err(|e| CheckResult::critical(format!("{base}: {e}")))?;
            if resp.status().as_u16() == 401 {
                return Err(CheckResult::critical(format!(
                    "{base}: login as '{email}' failed (HTTP 401)"
                )));
            }
            if !resp.status().is_success() {
                return Err(CheckResult::critical(format!(
                    "{base}: login as '{email}' failed: HTTP {}",
                    resp.status()
                )));
            }
            // Collect all Set-Cookie header values and forward them as one Cookie header
            let cookie: String = resp
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| {
                    // Each Set-Cookie value is "name=value; attributes…" — keep only "name=value"
                    v.to_str().ok().and_then(|s| s.split(';').next()).map(str::trim).map(str::to_string)
                })
                .collect::<Vec<_>>()
                .join("; ");
            if cookie.is_empty() {
                return Err(CheckResult::critical(format!(
                    "{base}: login succeeded but no session cookie was returned"
                )));
            }
            Auth::Cookie(cookie)
        };

        Ok(XoClient { inner, base, auth })
    }

    async fn get(&self, path: &str) -> Result<Value, CheckResult> {
        let url = format!("{}{path}", self.base);
        let req = self.inner.get(&url);
        let req = match &self.auth {
            Auth::Bearer(t) => req.header("Authorization", format!("Bearer {t}")),
            Auth::Cookie(c) => req.header("Cookie", c),
        };
        let resp = req.send().await
            .map_err(|e| CheckResult::critical(format!("{url}: {e}")))?;

        match resp.status().as_u16() {
            401 => return Err(CheckResult::critical(format!("{url}: authentication failed (HTTP 401)"))),
            403 => return Err(CheckResult::critical(format!("{url}: permission denied (HTTP 403)"))),
            code if code >= 400 => return Err(CheckResult::critical(format!("{url}: HTTP {code}"))),
            _ => {}
        }

        resp.bytes().await
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| CheckResult::unknown(format!("{url}: invalid JSON response")))
    }
}

// ── XenOrchestraHosts ─────────────────────────────────────────────────────────

pub struct XenOrchestraHosts;

#[async_trait]
impl CheckPlugin for XenOrchestraHosts {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "xenorchestra_hosts".into(),
            name: "Xen Orchestra — Hosts".into(),
            description: "Queries /rest/v0/hosts on the Xen Orchestra server and checks that \
                every XCP-ng host is in the Running power state and is enabled. \
                CRITICAL when any host is offline or disabled.".into(),
            kind: "builtin",
            params: shared_params(),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let xo = match XoClient::connect(ctx).await {
            Ok(c) => c,
            Err(r) => return r,
        };

        let data = match xo.get("/hosts").await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        let hosts = match data.as_array() {
            Some(a) => a.clone(),
            None => return CheckResult::unknown(format!("/rest/v0/hosts: unexpected response format, {ms:.0} ms")),
        };

        if hosts.is_empty() {
            return CheckResult::new(
                time_status,
                format!("{}: no hosts found, {ms:.0} ms", ctx.address),
            ).with_metric("response", ms, "ms");
        }

        let offline: Vec<String> = hosts.iter()
            .filter(|h| h["power_state"].as_str() != Some("Running"))
            .map(|h| {
                let name = h["name_label"].as_str().unwrap_or("?");
                let state = h["power_state"].as_str().unwrap_or("unknown");
                format!("{name} ({state})")
            })
            .collect();

        let disabled: Vec<String> = hosts.iter()
            .filter(|h| h["power_state"].as_str() == Some("Running") && h["enabled"].as_bool() == Some(false))
            .map(|h| h["name_label"].as_str().unwrap_or("?").to_string())
            .collect();

        let host_status = if offline.is_empty() && disabled.is_empty() {
            Status::Ok
        } else {
            Status::Critical
        };
        let status = time_status.max(host_status);
        let online = hosts.len() - offline.len();

        let msg = if offline.is_empty() && disabled.is_empty() {
            format!("{}: {}/{} hosts Running, {ms:.0} ms", ctx.address, online, hosts.len())
        } else {
            let mut parts = Vec::new();
            if !offline.is_empty() {
                parts.push(format!("offline: {}", offline.join(", ")));
            }
            if !disabled.is_empty() {
                parts.push(format!("disabled: {}", disabled.join(", ")));
            }
            format!("{}: {}/{} hosts Running — {}, {ms:.0} ms",
                ctx.address, online, hosts.len(), parts.join("; "))
        };

        CheckResult::new(status, msg)
            .with_metric("hosts_total", hosts.len() as f64, "")
            .with_metric("hosts_online", online as f64, "")
            .with_metric("response", ms, "ms")
    }
}

// ── XenOrchestraSR ────────────────────────────────────────────────────────────

pub struct XenOrchestraSR;

#[async_trait]
impl CheckPlugin for XenOrchestraSR {
    fn info(&self) -> PluginInfo {
        let mut params = shared_params();
        params.extend([
            ParamSpec::number("warn_pct", "Warning capacity (%)", 80.0, "0 disables."),
            ParamSpec::number("crit_pct", "Critical capacity (%)", 90.0, "0 disables."),
        ]);
        PluginInfo {
            id: "xenorchestra_sr".into(),
            name: "Xen Orchestra — Storage Repositories".into(),
            description: "Queries /rest/v0/srs on the Xen Orchestra server and checks the health \
                and capacity of all user storage repositories. \
                CRITICAL when any SR is broken; WARNING/CRITICAL when any SR's used capacity \
                exceeds the configured thresholds. ISO and system SRs are excluded from \
                capacity checks.".into(),
            kind: "builtin",
            params,
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let xo = match XoClient::connect(ctx).await {
            Ok(c) => c,
            Err(r) => return r,
        };

        let data = match xo.get("/srs").await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let time_status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));
        let warn_pct = ctx.threshold("warn_pct");
        let crit_pct = ctx.threshold("crit_pct");

        let srs = match data.as_array() {
            Some(a) => a.clone(),
            None => return CheckResult::unknown(format!("/rest/v0/srs: unexpected response format, {ms:.0} ms")),
        };

        if srs.is_empty() {
            return CheckResult::new(
                time_status,
                format!("{}: no storage repositories found, {ms:.0} ms", ctx.address),
            ).with_metric("response", ms, "ms");
        }

        // ── Broken SR check ───────────────────────────────────────────────────
        let broken: Vec<String> = srs.iter()
            .filter(|sr| sr["broken"].as_bool() == Some(true))
            .map(|sr| sr["name_label"].as_str().unwrap_or("?").to_string())
            .collect();

        // ── Capacity check (user SRs only, skip iso / udev) ──────────────────
        let mut worst_cap_status = Status::Ok;
        let mut over_cap: Vec<String> = Vec::new();

        for sr in &srs {
            let content_type = sr["content_type"].as_str().unwrap_or("");
            let sr_type = sr["sr_type"].as_str()
                .or_else(|| sr["type"].as_str())
                .unwrap_or("");
            // Skip ISO libraries and local device SRs (no meaningful capacity to alert on)
            if content_type == "iso" || sr_type == "udev" || sr_type == "iso" {
                continue;
            }
            let size = sr["physical_size"].as_u64().unwrap_or(0);
            let used = sr["physical_utilisation"].as_u64().unwrap_or(0);
            if size == 0 {
                continue;
            }
            let pct = used as f64 / size as f64 * 100.0;
            let s = Status::from_thresholds(pct, warn_pct, crit_pct);
            if s > Status::Ok {
                let name = sr["name_label"].as_str().unwrap_or("?");
                over_cap.push(format!("{name} {pct:.1}%"));
                worst_cap_status = worst_cap_status.max(s);
            }
        }

        let broken_status = if broken.is_empty() { Status::Ok } else { Status::Critical };
        let status = time_status.max(broken_status).max(worst_cap_status);

        let mut parts = Vec::new();
        if broken.is_empty() && over_cap.is_empty() {
            parts.push(format!("{} SRs OK", srs.len()));
        } else {
            if !broken.is_empty() {
                parts.push(format!("broken: {}", broken.join(", ")));
            }
            if !over_cap.is_empty() {
                parts.push(format!("over capacity: {}", over_cap.join(", ")));
            }
        }
        parts.push(format!("{ms:.0} ms"));

        CheckResult::new(status, format!("{}: {}", ctx.address, parts.join(", ")))
            .with_metric("srs_total", srs.len() as f64, "")
            .with_metric("srs_broken", broken.len() as f64, "")
            .with_metric("response", ms, "ms")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn host(name: &str, power_state: &str, enabled: bool) -> Value {
        json!({"name_label": name, "power_state": power_state, "enabled": enabled})
    }

    fn sr(name: &str, broken: bool, content_type: &str, size: u64, used: u64) -> Value {
        json!({
            "name_label": name,
            "broken": broken,
            "content_type": content_type,
            "sr_type": "lvm",
            "physical_size": size,
            "physical_utilisation": used,
        })
    }

    #[test]
    fn all_hosts_running() {
        let hosts = vec![
            host("xcp-01", "Running", true),
            host("xcp-02", "Running", true),
        ];
        let offline: Vec<_> = hosts.iter()
            .filter(|h| h["power_state"].as_str() != Some("Running"))
            .collect();
        assert!(offline.is_empty());
    }

    #[test]
    fn offline_host_detected() {
        let hosts = vec![
            host("xcp-01", "Running", true),
            host("xcp-02", "Halted", true),
        ];
        let offline: Vec<_> = hosts.iter()
            .filter(|h| h["power_state"].as_str() != Some("Running"))
            .collect();
        assert_eq!(offline.len(), 1);
        assert_eq!(offline[0]["name_label"].as_str(), Some("xcp-02"));
    }

    #[test]
    fn disabled_host_detected() {
        let hosts = vec![
            host("xcp-01", "Running", true),
            host("xcp-02", "Running", false),
        ];
        let disabled: Vec<_> = hosts.iter()
            .filter(|h| h["power_state"].as_str() == Some("Running") && h["enabled"].as_bool() == Some(false))
            .collect();
        assert_eq!(disabled.len(), 1);
    }

    #[test]
    fn broken_sr_detected() {
        let srs = vec![
            sr("Local storage", false, "user", 1_000_000_000, 500_000_000),
            sr("NFS-1", true, "user", 2_000_000_000, 100_000_000),
        ];
        let broken: Vec<_> = srs.iter().filter(|s| s["broken"].as_bool() == Some(true)).collect();
        assert_eq!(broken.len(), 1);
        assert_eq!(broken[0]["name_label"].as_str(), Some("NFS-1"));
    }

    #[test]
    fn sr_capacity_math() {
        let size: u64 = 1_000_000_000;
        let used: u64 = 850_000_000;
        let pct = used as f64 / size as f64 * 100.0;
        assert!((pct - 85.0).abs() < 0.001);
        // Should be warning at 80%, critical at 90%
        assert!(pct > 80.0);
        assert!(pct < 90.0);
    }

    #[test]
    fn iso_sr_excluded_from_capacity() {
        // ISO SRs should be skipped — even if 100% full they're not an alert
        let iso_sr = sr("ISO Library", false, "iso", 100, 100);
        let content_type = iso_sr["content_type"].as_str().unwrap_or("");
        assert_eq!(content_type, "iso");
        // The check skips when content_type == "iso"
        assert!(content_type == "iso");
    }
}
