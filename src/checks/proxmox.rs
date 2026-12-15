//! Proxmox VE check via the REST API: quorum, node availability and HA maintenance mode.
//! Also holds the API client shared with the Proxmox Backup Server check.

use std::{
    net::{IpAddr, SocketAddr},
    time::Instant,
};

use async_trait::async_trait;
use serde_json::Value;

use super::{clean_address, resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

pub struct ProxmoxVe;

#[async_trait]
impl CheckPlugin for ProxmoxVe {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "proxmox_ve".into(),
            name: "Proxmox VE".into(),
            description: "Connects to the Proxmox VE API and checks cluster quorum, that all nodes are online and that the node is not in HA maintenance mode. Needs Sys.Audit on / (e.g. the PVEAuditor role).".into(),
            kind: "builtin",
            params: [
                api_params(Product::Pve),
                vec![
                    ParamSpec::string("node", "Node name", "", "Proxmox node to check for maintenance mode. Empty: the node answering the API (this host)."),
                    ParamSpec::number("expected_nodes", "Expected nodes", 0.0, "CRITICAL when the cluster has fewer nodes. 0 disables."),
                    ParamSpec::select("offline_state", "Offline node state", &["critical", "warning"], "critical", "State when a node is offline."),
                    ParamSpec::ip_version(),
                    ParamSpec::number("warn_ms", "Warning response (ms)", 2000.0, "0 disables."),
                    ParamSpec::number("crit_ms", "Critical response (ms)", 8000.0, "0 disables."),
                ],
            ]
            .concat(),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let api = match Api::connect(ctx, Product::Pve).await {
            Ok(api) => api,
            Err(r) => return r,
        };
        let (cluster, ha) = tokio::join!(api.get("/cluster/status"), api.get("/cluster/ha/status/current"));
        let cluster = match cluster {
            Ok(v) => v,
            Err(r) => return r,
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        evaluate(ctx, &cluster, ha.as_ref().ok(), ms)
    }
}

/// The Proxmox products share their API style but differ in port and auth details.
#[derive(Clone, Copy)]
pub enum Product {
    Pve,
    Pbs,
}

impl Product {
    fn default_port(self) -> u16 {
        match self {
            Product::Pve => 8006,
            Product::Pbs => 8007,
        }
    }

    fn token_header(self, id: &str, secret: &str) -> String {
        match self {
            Product::Pve => format!("PVEAPIToken={id}={secret}"),
            Product::Pbs => format!("PBSAPIToken={id}:{secret}"),
        }
    }

    fn cookie(self) -> &'static str {
        match self {
            Product::Pve => "PVEAuthCookie",
            Product::Pbs => "PBSAuthCookie",
        }
    }

    fn privilege_hint(self) -> &'static str {
        match self {
            Product::Pve => "the user/token needs Sys.Audit on /",
            Product::Pbs => "the user/token needs the Audit role on /",
        }
    }
}

/// Connection parameters shared by the Proxmox checks.
pub fn api_params(product: Product) -> Vec<ParamSpec> {
    let (token_example, user_example) = match product {
        Product::Pve => ("e.g. monitoring@pve!monrustic", "e.g. monitoring@pve"),
        Product::Pbs => ("e.g. monitoring@pbs!monrustic", "e.g. monitoring@pbs"),
    };
    vec![
        ParamSpec::number("port", "Port", product.default_port() as f64, ""),
        ParamSpec::string("token_id", "API token ID", "", &format!("{token_example}. Preferred over username/password.")),
        ParamSpec::password("token_secret", "API token secret", ""),
        ParamSpec::string("username", "Username", "", &format!("Alternative to an API token, {user_example}.")),
        ParamSpec::password("password", "Password", ""),
        ParamSpec::boolean("verify_tls", "Verify TLS certificate", true, "Disable only if Proxmox uses a self-signed certificate not trusted by the system."),
    ]
}

/// An authenticated Proxmox API client.
pub struct Api {
    client: reqwest::Client,
    base: String,
    auth: (&'static str, String),
    product: Product,
}

impl Api {
    /// Builds the client and authenticates with an API token or username/password.
    pub async fn connect(ctx: &CheckContext<'_>, product: Product) -> Result<Api, CheckResult> {
        let ip = resolve(ctx.address, ctx.ip_pref()).await.map_err(CheckResult::unknown)?;
        let port = match ctx.num("port").unwrap_or(0.0) as u16 {
            0 => product.default_port(),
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
        let client = builder.build().map_err(|e| CheckResult::unknown(format!("building HTTP client: {e}")))?;

        let token_id = ctx.str("token_id");
        let username = ctx.str("username");
        let auth = if !token_id.is_empty() {
            ("Authorization", product.token_header(&token_id, &ctx.str("token_secret")))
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
                Ok(r) => return Err(CheckResult::critical(format!("{base}: login as '{username}' failed: HTTP {}", r.status()))),
                Err(e) => return Err(CheckResult::critical(format!("{base}: {}", error_chain(&e)))),
            };
            let Some(ticket) = ticket else {
                return Err(CheckResult::critical(format!("{base}: login as '{username}' failed (no ticket returned)")));
            };
            ("Cookie", format!("{}={ticket}", product.cookie()))
        } else {
            return Err(CheckResult::unknown("configure an API token or username/password"));
        };
        Ok(Api { client, base, auth, product })
    }

    /// GETs an API path and returns the parsed JSON body, or the failed check result.
    pub async fn get(&self, path: &str) -> Result<Value, CheckResult> {
        let base = &self.base;
        let resp = self
            .client
            .get(format!("{base}{path}"))
            .header(self.auth.0, &self.auth.1)
            .send()
            .await
            .map_err(|e| CheckResult::critical(format!("{base}: {}", error_chain(&e))))?;
        let code = resp.status();
        if code.as_u16() == 401 {
            return Err(CheckResult::critical(format!("{base}: authentication failed (HTTP 401)")));
        }
        if code.as_u16() == 403 {
            return Err(CheckResult::critical(format!("{base}: permission denied - {}", self.product.privilege_hint())));
        }
        if !code.is_success() {
            let path = path.split('?').next().unwrap_or(path);
            return Err(CheckResult::critical(format!("{base}{path}: HTTP {code}")));
        }
        let body = resp.bytes().await.map_err(|e| CheckResult::unknown(format!("reading {path}: {e}")))?;
        serde_json::from_slice(&body).map_err(|e| CheckResult::unknown(format!("invalid API response from {path}: {e}")))
    }
}

/// Percent-encodes a single URL path segment.
pub fn encode_segment(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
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

/// Proxmox returns flags either as 0/1 or as booleans.
pub fn flag(v: &Value) -> bool {
    v.as_i64() == Some(1) || v.as_bool() == Some(true) || v.as_str() == Some("1")
}

/// Evaluates the /cluster/status and /cluster/ha/status/current responses.
fn evaluate(ctx: &CheckContext<'_>, body: &Value, ha: Option<&Value>, ms: f64) -> CheckResult {
    let entries = body["data"].as_array().cloned().unwrap_or_default();
    let cluster = entries.iter().find(|e| e["type"] == "cluster");
    let nodes: Vec<&Value> = entries.iter().filter(|e| e["type"] == "node").collect();
    if nodes.is_empty() {
        return CheckResult::unknown("API returned no node information");
    }
    let offline: Vec<String> = nodes.iter().filter(|n| !flag(&n["online"])).map(|n| n["name"].as_str().unwrap_or("?").to_string()).collect();
    let online_count = nodes.len() - offline.len();

    let mut status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));
    let mut parts = Vec::new();
    match cluster {
        Some(c) => {
            let name = c["name"].as_str().unwrap_or("?");
            if flag(&c["quorate"]) {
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

    // Maintenance mode of the checked node, from the HA local resource manager.
    let configured = ctx.str("node");
    let node = if configured.is_empty() {
        nodes.iter().find(|n| flag(&n["local"])).and_then(|n| n["name"].as_str()).map(str::to_string)
    } else {
        Some(configured)
    };
    let mut maintenance = 0.0;
    match (&node, ha) {
        (None, _) => {
            status = status.max(Status::Unknown);
            parts.push("cannot determine the local node name".into());
        }
        (Some(node), _) if !nodes.iter().any(|n| n["name"] == node.as_str()) => {
            status = status.max(Status::Unknown);
            parts.push(format!("node '{node}' is not part of the cluster"));
        }
        (Some(node), None) => {
            status = status.max(Status::Unknown);
            parts.push(format!("node '{node}': HA status unavailable"));
        }
        (Some(node), Some(ha)) => {
            let lrm = ha["data"].as_array().and_then(|a| a.iter().find(|e| e["type"] == "lrm" && e["node"] == node.as_str()));
            match lrm {
                Some(l) if flag(&l["maintenance-requested"]) => {
                    maintenance = 1.0;
                    status = status.max(Status::Warning);
                    parts.push(format!("node '{node}' is in MAINTENANCE mode"));
                }
                _ => parts.push(format!("node '{node}' not in maintenance")),
            }
        }
    }
    parts.push(format!("{ms:.0} ms"));
    CheckResult::new(status, parts.join(", "))
        .with_metric("nodes_online", online_count as f64, "")
        .with_metric("nodes_total", nodes.len() as f64, "")
        .with_metric("maintenance", maintenance, "")
        .with_metric("response", ms, "ms")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Map};

    fn cluster(quorate: i64, b_online: i64) -> Value {
        json!({"data": [
            {"type": "cluster", "name": "c1", "quorate": quorate, "nodes": 2},
            {"type": "node", "name": "a", "online": 1, "local": 1},
            {"type": "node", "name": "b", "online": b_online, "local": 0}]})
    }

    fn ha(a_maint: i64, b_maint: i64) -> Value {
        json!({"data": [
            {"type": "quorum", "id": "quorum", "quorate": 1},
            {"type": "lrm", "id": "lrm:a", "node": "a", "maintenance-requested": a_maint},
            {"type": "lrm", "id": "lrm:b", "node": "b", "maintenance-requested": b_maint}]})
    }

    fn run(body: Value, ha: Option<Value>, params: Value) -> CheckResult {
        let params: Map<String, Value> = params.as_object().cloned().unwrap_or_default();
        let ctx = CheckContext { host_name: "pve", address: "pve", params: &params, timeout: std::time::Duration::from_secs(5) };
        evaluate(&ctx, &body, ha.as_ref(), 10.0)
    }

    #[test]
    fn quorate_cluster() {
        let r = run(cluster(1, 1), Some(ha(0, 1)), json!({}));
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert!(r.message.contains("node 'a' not in maintenance"));
    }

    #[test]
    fn local_node_in_maintenance() {
        let r = run(cluster(1, 1), Some(ha(1, 0)), json!({}));
        assert_eq!(r.status, Status::Warning);
        assert!(r.message.contains("node 'a' is in MAINTENANCE"));
    }

    #[test]
    fn configured_node_in_maintenance() {
        let r = run(cluster(1, 1), Some(ha(0, 1)), json!({"node": "b"}));
        assert_eq!(r.status, Status::Warning);
        let r = run(cluster(1, 1), Some(ha(0, 1)), json!({"node": "x"}));
        assert_eq!(r.status, Status::Unknown);
    }

    #[test]
    fn no_ha_configured() {
        let r = run(cluster(1, 1), Some(json!({"data": [{"type": "quorum", "quorate": 1}]})), json!({}));
        assert_eq!(r.status, Status::Ok);
    }

    #[test]
    fn lost_quorum_and_offline_node() {
        let r = run(cluster(0, 0), Some(ha(0, 0)), json!({"offline_state": "warning"}));
        assert_eq!(r.status, Status::Critical);
        assert!(r.message.contains("NO QUORUM") && r.message.contains("offline: b"));
    }

    #[test]
    fn offline_warning_only() {
        let r = run(cluster(1, 0), Some(ha(0, 0)), json!({"offline_state": "warning"}));
        assert_eq!(r.status, Status::Warning);
    }

    #[test]
    fn expected_nodes() {
        let r = run(json!({"data": [{"type": "node", "name": "a", "online": 1, "local": 1}]}), Some(ha(0, 0)), json!({"expected_nodes": 3}));
        assert_eq!(r.status, Status::Critical);
    }
}
