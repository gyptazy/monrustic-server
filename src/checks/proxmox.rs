//! Proxmox VE cluster check via the REST API: quorum and node availability.

use std::{
    net::{IpAddr, SocketAddr},
    time::Instant,
};

use async_trait::async_trait;
use serde_json::Value;

use super::{clean_address, resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

pub struct Proxmox;

#[async_trait]
impl CheckPlugin for Proxmox {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "proxmox".into(),
            name: "Proxmox VE".into(),
            description: "Connects to the Proxmox VE API and checks cluster quorum and that all nodes are online. Needs Sys.Audit on / (e.g. the PVEAuditor role).".into(),
            kind: "builtin",
            params: vec![
                ParamSpec::number("port", "Port", 8006.0, ""),
                ParamSpec::string("token_id", "API token ID", "", "e.g. monitoring@pve!monrustic. Preferred over username/password."),
                ParamSpec::password("token_secret", "API token secret", ""),
                ParamSpec::string("username", "Username", "", "Alternative to an API token, e.g. monitoring@pve."),
                ParamSpec::password("password", "Password", ""),
                ParamSpec::boolean("verify_tls", "Verify TLS certificate", false, "Proxmox uses self-signed certificates by default."),
                ParamSpec::number("expected_nodes", "Expected nodes", 0.0, "CRITICAL when the cluster has fewer nodes. 0 disables."),
                ParamSpec::select("offline_state", "Offline node state", &["critical", "warning"], "critical", "State when a node is offline."),
                ParamSpec::ip_version(),
                ParamSpec::number("warn_ms", "Warning response (ms)", 2000.0, "0 disables."),
                ParamSpec::number("crit_ms", "Critical response (ms)", 8000.0, "0 disables."),
            ],
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let ip = match resolve(ctx.address, ctx.ip_pref()).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };
        let port = match ctx.num("port").unwrap_or(8006.0) as u16 {
            0 => 8006,
            p => p,
        };
        let address = clean_address(ctx.address);
        let host = match address.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            _ => address.to_string(),
        };
        let base = format!("https://{host}:{port}/api2/json");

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

        let started = Instant::now();
        let token_id = ctx.str("token_id");
        let username = ctx.str("username");
        let mut req = client.get(format!("{base}/cluster/status"));
        if !token_id.is_empty() {
            req = req.header("Authorization", format!("PVEAPIToken={token_id}={}", ctx.str("token_secret")));
        } else if !username.is_empty() {
            let login = client
                .post(format!("{base}/access/ticket"))
                .form(&[("username", username.as_str()), ("password", ctx.str("password").as_str())])
                .send()
                .await;
            let ticket = match login {
                Ok(r) if r.status().is_success() => match r.bytes().await.ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
                    Some(v) => v["data"]["ticket"].as_str().map(str::to_string),
                    None => None,
                },
                Ok(r) => return CheckResult::critical(format!("{base}: login as '{username}' failed: HTTP {}", r.status())),
                Err(e) => return CheckResult::critical(format!("{base}: {}", error_chain(&e))),
            };
            let Some(ticket) = ticket else {
                return CheckResult::critical(format!("{base}: login as '{username}' failed (no ticket returned)"));
            };
            req = req.header("Cookie", format!("PVEAuthCookie={ticket}"));
        } else {
            return CheckResult::unknown("configure an API token or username/password");
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => return CheckResult::critical(format!("{base}: {}", error_chain(&e))),
        };
        let code = resp.status();
        if code.as_u16() == 401 {
            return CheckResult::critical(format!("{base}: authentication failed (HTTP 401)"));
        }
        if code.as_u16() == 403 {
            return CheckResult::critical(format!("{base}: permission denied - the user/token needs Sys.Audit on /"));
        }
        if !code.is_success() {
            return CheckResult::critical(format!("{base}/cluster/status: HTTP {code}"));
        }
        let body: Value = match resp.bytes().await.map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
            Ok(v) => v,
            Err(e) => return CheckResult::unknown(format!("invalid API response: {e}")),
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        evaluate(ctx, &body, ms)
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut msg = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    msg
}

/// Evaluates a /cluster/status response.
fn evaluate(ctx: &CheckContext<'_>, body: &Value, ms: f64) -> CheckResult {
    let entries = body["data"].as_array().cloned().unwrap_or_default();
    let cluster = entries.iter().find(|e| e["type"] == "cluster");
    let nodes: Vec<&Value> = entries.iter().filter(|e| e["type"] == "node").collect();
    if nodes.is_empty() {
        return CheckResult::unknown("API returned no node information");
    }
    let online = |n: &&Value| n["online"].as_i64() == Some(1) || n["online"].as_bool() == Some(true);
    let offline: Vec<String> = nodes.iter().filter(|n| !online(n)).map(|n| n["name"].as_str().unwrap_or("?").to_string()).collect();
    let online_count = nodes.len() - offline.len();

    let mut status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));
    let mut parts = Vec::new();
    match cluster {
        Some(c) => {
            let name = c["name"].as_str().unwrap_or("?");
            let quorate = c["quorate"].as_i64() == Some(1) || c["quorate"].as_bool() == Some(true);
            if quorate {
                parts.push(format!("cluster '{name}' is quorate"));
            } else {
                status = Status::Critical;
                parts.push(format!("cluster '{name}' has NO QUORUM"));
            }
        }
        None => parts.push("standalone node (no cluster)".into()),
    }
    parts.push(format!("{online_count}/{} nodes online", nodes.len()));
    if !offline.is_empty() {
        status = status.max(if ctx.str("offline_state") == "warning" { Status::Warning } else { Status::Critical });
        parts.push(format!("offline: {}", offline.join(", ")));
    }
    let expected = ctx.num("expected_nodes").unwrap_or(0.0) as usize;
    if expected > 0 && nodes.len() < expected {
        status = Status::Critical;
        parts.push(format!("expected {expected} nodes, cluster has {}", nodes.len()));
    }
    parts.push(format!("{ms:.0} ms"));
    CheckResult::new(status, parts.join(", "))
        .with_metric("nodes_online", online_count as f64, "")
        .with_metric("nodes_total", nodes.len() as f64, "")
        .with_metric("response", ms, "ms")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Map};

    fn run(body: Value, params: Value) -> CheckResult {
        let params: Map<String, Value> = params.as_object().cloned().unwrap_or_default();
        let ctx = CheckContext { host_name: "pve", address: "pve", params: &params, timeout: std::time::Duration::from_secs(5) };
        evaluate(&ctx, &body, 10.0)
    }

    #[test]
    fn quorate_cluster() {
        let r = run(
            json!({"data": [
                {"type": "cluster", "name": "c1", "quorate": 1, "nodes": 2},
                {"type": "node", "name": "a", "online": 1},
                {"type": "node", "name": "b", "online": 1}]}),
            json!({}),
        );
        assert_eq!(r.status, Status::Ok);
    }

    #[test]
    fn lost_quorum_and_offline_node() {
        let r = run(
            json!({"data": [
                {"type": "cluster", "name": "c1", "quorate": 0},
                {"type": "node", "name": "a", "online": 1},
                {"type": "node", "name": "b", "online": 0}]}),
            json!({"offline_state": "warning"}),
        );
        assert_eq!(r.status, Status::Critical);
        assert!(r.message.contains("NO QUORUM") && r.message.contains("offline: b"));
    }

    #[test]
    fn offline_warning_only() {
        let r = run(
            json!({"data": [
                {"type": "cluster", "name": "c1", "quorate": 1},
                {"type": "node", "name": "a", "online": 1},
                {"type": "node", "name": "b", "online": 0}]}),
            json!({"offline_state": "warning"}),
        );
        assert_eq!(r.status, Status::Warning);
    }

    #[test]
    fn expected_nodes() {
        let r = run(json!({"data": [{"type": "node", "name": "a", "online": 1}]}), json!({"expected_nodes": 3}));
        assert_eq!(r.status, Status::Critical);
    }
}
