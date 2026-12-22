//! Forgejo version check: queries /api/v1/version on the target instance and compares
//! the installed version against the latest stable release on code.forgejo.org.
//!
//! WARNING  → a patch update is available (same major.minor, higher patch)
//! CRITICAL → a minor or major update is available

use std::{
    net::{IpAddr, SocketAddr},
    time::Instant,
};

use async_trait::async_trait;
use serde_json::Value;

use super::{clean_address, resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

pub struct Forgejo;

#[async_trait]
impl CheckPlugin for Forgejo {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "forgejo".into(),
            name: "Forgejo".into(),
            description: "Queries /api/v1/version on the Forgejo instance and compares the \
                installed version against the latest stable release published on \
                code.forgejo.org. WARNING when only a patch update is available, \
                CRITICAL when a minor or major update is available.".into(),
            kind: "builtin",
            params: vec![
                ParamSpec::select("scheme", "Protocol", &["https", "http"], "https", ""),
                ParamSpec::number("port", "Port", 0.0, "0 = default port of the protocol."),
                ParamSpec::boolean("verify_tls", "Verify TLS certificate", true,
                    "Disable only if Forgejo uses a self-signed certificate not trusted by the system."),
                ParamSpec::password("token", "Access token", "",
                    "Optional. Required only if the instance restricts anonymous API access."),
                ParamSpec::ip_version(),
                ParamSpec::number("warn_ms", "Warning response (ms)", 2000.0, "0 disables."),
                ParamSpec::number("crit_ms", "Critical response (ms)", 8000.0, "0 disables."),
            ],
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let scheme = if ctx.str("scheme") == "http" { "http" } else { "https" };
        let default_port: u16 = if scheme == "https" { 443 } else { 80 };
        let port = match ctx.num("port").unwrap_or(0.0) as u16 {
            0 => default_port,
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

        // ── Query installed version ────────────────────────────────────────────
        let host = match ip {
            IpAddr::V6(v6) => format!("[{v6}]"),
            _ => address.to_string(),
        };
        let version_url = format!("{scheme}://{host}:{port}/api/v1/version");
        let started = Instant::now();

        let token = ctx.str("token");
        let mut req = client.get(&version_url);
        if !token.is_empty() {
            req = req.header("Authorization", format!("token {token}"));
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => return CheckResult::critical(format!("{version_url} ({ip}): {e}")),
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        if !resp.status().is_success() {
            return CheckResult::critical(format!(
                "{version_url} ({ip}): HTTP {}",
                resp.status()
            ));
        }
        let body: Value = match resp.bytes().await.ok().and_then(|b| serde_json::from_slice(&b).ok()) {
            Some(v) => v,
            None => return CheckResult::unknown(format!("{version_url}: invalid JSON response")),
        };
        let raw_installed = match body["version"].as_str() {
            Some(v) => v.to_string(),
            None => return CheckResult::unknown(format!("{version_url}: response missing 'version' field")),
        };
        let installed = match parse_version(&raw_installed) {
            Some(v) => v,
            None => return CheckResult::unknown(format!("cannot parse installed version: '{raw_installed}'")),
        };

        // ── Fetch latest stable release from code.forgejo.org ─────────────────
        let upstream_client = match reqwest::Client::builder()
            .timeout(ctx.timeout)
            .user_agent(concat!("Monrustic/", env!("CARGO_PKG_VERSION")))
            .build()
        {
            Ok(c) => c,
            Err(e) => return CheckResult::unknown(format!("building upstream client: {e}")),
        };
        let upstream_url =
            "https://code.forgejo.org/api/v1/repos/forgejo/forgejo/releases?limit=1&page=1&draft=false&pre-release=false";
        let releases: Value = match upstream_client.get(upstream_url).send().await {
            Ok(r) if r.status().is_success() => {
                match r.bytes().await.ok().and_then(|b| serde_json::from_slice(&b).ok()) {
                    Some(v) => v,
                    None => return CheckResult::unknown("cannot parse release list from code.forgejo.org"),
                }
            }
            Ok(r) => return CheckResult::unknown(format!("code.forgejo.org: HTTP {}", r.status())),
            Err(e) => return CheckResult::unknown(format!("cannot reach code.forgejo.org: {e}")),
        };
        let latest_tag = releases
            .as_array()
            .and_then(|a| a.first())
            .and_then(|r| r["tag_name"].as_str())
            .unwrap_or_default();
        let latest = match parse_version(latest_tag) {
            Some(v) => v,
            None => return CheckResult::unknown(format!("cannot parse latest release tag: '{latest_tag}'")),
        };

        // ── Compare and report ────────────────────────────────────────────────
        let time_status =
            Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));

        let installed_str = format_version(installed);
        let latest_str = format_version(latest);

        let version_status = if installed >= latest {
            Status::Ok
        } else if installed.0 < latest.0 || installed.1 < latest.1 {
            Status::Critical
        } else {
            Status::Warning
        };

        let status = time_status.max(version_status);
        let msg = if version_status == Status::Ok {
            format!("{ip}: Forgejo {installed_str} is up to date, {ms:.0} ms")
        } else {
            format!(
                "{ip}: Forgejo {installed_str} is outdated, latest is {latest_str}, {ms:.0} ms"
            )
        };

        CheckResult::new(status, msg).with_metric("response", ms, "ms")
    }
}

/// Parses a version string like "v9.0.3", "9.0.3", "9.0.3+gitea-1.22.0", or
/// "9.0.3+0-0+gitea-1.22.0" into (major, minor, patch).
fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim_start_matches('v');
    // Strip build metadata and pre-release suffixes (everything from '+' or '-' onward).
    let s = s.split(['+', '-']).next()?;
    let mut parts = s.splitn(3, '.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn format_version((major, minor, patch): (u32, u32, u32)) -> String {
    format!("{major}.{minor}.{patch}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_plain() {
        assert_eq!(parse_version("9.0.3"), Some((9, 0, 3)));
    }

    #[test]
    fn parse_with_v_prefix() {
        assert_eq!(parse_version("v9.0.3"), Some((9, 0, 3)));
    }

    #[test]
    fn parse_with_build_metadata() {
        assert_eq!(parse_version("9.0.3+gitea-1.22.0"), Some((9, 0, 3)));
        assert_eq!(parse_version("9.0.3+0-0+gitea-1.22.0"), Some((9, 0, 3)));
    }

    #[test]
    fn parse_with_prerelease() {
        assert_eq!(parse_version("v9.1.0-rc1"), Some((9, 1, 0)));
    }

    #[test]
    fn parse_two_part() {
        assert_eq!(parse_version("9.0"), Some((9, 0, 0)));
    }

    #[test]
    fn version_ordering() {
        assert!((9, 0, 3) > (9, 0, 2));
        assert!((9, 1, 0) > (9, 0, 9));
        assert!((10, 0, 0) > (9, 9, 9));
        assert!((9, 0, 3) >= (9, 0, 3));
    }

    #[test]
    fn version_status_up_to_date() {
        let installed = (9, 0, 3);
        let latest = (9, 0, 3);
        assert!(installed >= latest);
    }

    #[test]
    fn version_status_patch_behind() {
        let installed = (9, 0, 2);
        let latest = (9, 0, 3);
        // Not major or minor behind → Warning
        assert!(installed < latest);
        assert!(!(installed.0 < latest.0 || installed.1 < latest.1));
    }

    #[test]
    fn version_status_minor_behind() {
        let installed = (9, 0, 3);
        let latest = (9, 1, 0);
        // Minor behind → Critical
        assert!(installed.1 < latest.1);
    }

    #[test]
    fn version_status_major_behind() {
        let installed = (9, 9, 9);
        let latest = (10, 0, 0);
        // Major behind → Critical
        assert!(installed.0 < latest.0);
    }
}
