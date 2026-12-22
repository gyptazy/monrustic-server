//! Passive check plugin system.
//!
//! Every check type implements [`CheckPlugin`]. A plugin describes its
//! parameters through a small schema ([`ParamSpec`]) which the web interface
//! uses to render the service form, so new plugins - built-in or script based
//! (see [`script`]) - show up in the UI without any frontend changes.

pub mod agent;
pub mod conn;
pub mod database;
pub mod dns;
pub mod dnszone;
pub mod forgejo;
pub mod icmp;
pub mod mail;
pub mod ntp;
pub mod pbs;
pub mod proxmox;
pub mod script;
pub mod ssh;
pub mod ssl;
pub mod synapse;
pub mod truenas;
pub mod web;
pub mod xenorchestra;
pub mod zsvirt;

use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Status {
    Ok,
    Warning,
    Unknown,
    Critical,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::Warning => "WARNING",
            Status::Critical => "CRITICAL",
            Status::Unknown => "UNKNOWN",
        }
    }

    /// Classify `value` against optional warning/critical upper thresholds.
    pub fn from_thresholds(value: f64, warn: Option<f64>, crit: Option<f64>) -> Status {
        if crit.is_some_and(|c| value >= c) {
            Status::Critical
        } else if warn.is_some_and(|w| value >= w) {
            Status::Warning
        } else {
            Status::Ok
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metric {
    pub label: String,
    pub value: f64,
    #[serde(default)]
    pub unit: String,
}

impl Metric {
    pub fn new(label: &str, value: f64, unit: &str) -> Self {
        Self { label: label.into(), value, unit: unit.into() }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub status: Status,
    pub message: String,
    pub metrics: Vec<Metric>,
}

impl CheckResult {
    pub fn new(status: Status, message: impl Into<String>) -> Self {
        Self { status, message: message.into(), metrics: Vec::new() }
    }

    pub fn with_metric(mut self, label: &str, value: f64, unit: &str) -> Self {
        self.metrics.push(Metric::new(label, value, unit));
        self
    }

    pub fn critical(message: impl Into<String>) -> Self {
        Self::new(Status::Critical, message)
    }

    pub fn unknown(message: impl Into<String>) -> Self {
        Self::new(Status::Unknown, message)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ParamKind {
    String,
    Number,
    Bool,
    Select,
    /// Secret string: masked in API responses, rendered as password field.
    Password,
}

/// Placeholder returned instead of stored secrets.
pub const SECRET_MASK: &str = "********";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamSpec {
    pub name: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: ParamKind,
    #[serde(default)]
    pub default: Value,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    #[serde(default)]
    pub help: String,
}

impl ParamSpec {
    pub fn string(name: &str, label: &str, default: &str, help: &str) -> Self {
        Self {
            name: name.into(),
            label: label.into(),
            kind: ParamKind::String,
            default: Value::String(default.into()),
            required: false,
            options: vec![],
            help: help.into(),
        }
    }

    pub fn password(name: &str, label: &str, help: &str) -> Self {
        Self { kind: ParamKind::Password, ..Self::string(name, label, "", help) }
    }

    pub fn number(name: &str, label: &str, default: f64, help: &str) -> Self {
        Self {
            name: name.into(),
            label: label.into(),
            kind: ParamKind::Number,
            default: serde_json::json!(default),
            required: false,
            options: vec![],
            help: help.into(),
        }
    }

    pub fn boolean(name: &str, label: &str, default: bool, help: &str) -> Self {
        Self {
            name: name.into(),
            label: label.into(),
            kind: ParamKind::Bool,
            default: Value::Bool(default),
            required: false,
            options: vec![],
            help: help.into(),
        }
    }

    pub fn select(name: &str, label: &str, options: &[&str], default: &str, help: &str) -> Self {
        Self {
            name: name.into(),
            label: label.into(),
            kind: ParamKind::Select,
            default: Value::String(default.into()),
            required: true,
            options: options.iter().map(|s| s.to_string()).collect(),
            help: help.into(),
        }
    }

    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    /// The common "IP version" selector used by most network checks.
    pub fn ip_version() -> Self {
        Self::select(
            "ip_version",
            "IP version",
            &["auto", "ipv4", "ipv6"],
            "auto",
            "Address family used to reach the host. 'auto' prefers whatever the address resolves to first.",
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kind: &'static str,
    pub params: Vec<ParamSpec>,
}

/// Everything a check needs to know about its target.
pub struct CheckContext<'a> {
    pub host_name: &'a str,
    pub address: &'a str,
    pub params: &'a Map<String, Value>,
    pub timeout: Duration,
}

impl CheckContext<'_> {
    pub fn str(&self, name: &str) -> String {
        match self.params.get(name) {
            Some(Value::String(s)) => s.trim().to_string(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            _ => String::new(),
        }
    }

    pub fn num(&self, name: &str) -> Option<f64> {
        match self.params.get(name) {
            Some(Value::Number(n)) => n.as_f64(),
            Some(Value::String(s)) => s.trim().parse().ok(),
            _ => None,
        }
    }

    /// Like [`num`](Self::num) but treats 0 / missing as "not set".
    pub fn threshold(&self, name: &str) -> Option<f64> {
        self.num(name).filter(|v| *v > 0.0)
    }

    pub fn bool(&self, name: &str) -> bool {
        match self.params.get(name) {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => matches!(s.as_str(), "true" | "1" | "yes"),
            _ => false,
        }
    }

    pub fn ip_pref(&self) -> IpPref {
        IpPref::parse(&self.str("ip_version"))
    }
}

#[async_trait]
pub trait CheckPlugin: Send + Sync {
    fn info(&self) -> PluginInfo;
    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpPref {
    Auto,
    V4,
    V6,
}

impl IpPref {
    pub fn parse(s: &str) -> Self {
        match s {
            "ipv4" | "v4" | "4" => IpPref::V4,
            "ipv6" | "v6" | "6" => IpPref::V6,
            _ => IpPref::Auto,
        }
    }

    fn matches(&self, ip: &IpAddr) -> bool {
        match self {
            IpPref::Auto => true,
            IpPref::V4 => ip.is_ipv4(),
            IpPref::V6 => ip.is_ipv6(),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            IpPref::Auto => "any",
            IpPref::V4 => "IPv4",
            IpPref::V6 => "IPv6",
        }
    }
}

/// Strip optional brackets around IPv6 literals ("[2001:db8::1]").
pub fn clean_address(address: &str) -> &str {
    address.trim().trim_start_matches('[').trim_end_matches(']')
}

/// Resolve a host address (IP literal or DNS name) to an IP of the wanted family.
pub async fn resolve(address: &str, pref: IpPref) -> Result<IpAddr, String> {
    let addr = clean_address(address);
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return if pref.matches(&ip) {
            Ok(ip)
        } else {
            Err(format!("address {ip} is not an {} address", pref.label()))
        };
    }
    let resolved = tokio::net::lookup_host((addr, 0))
        .await
        .map_err(|e| format!("cannot resolve {addr}: {e}"))?;
    resolved
        .map(|sa| sa.ip())
        .find(|ip| pref.matches(ip))
        .ok_or_else(|| format!("{addr} has no {} address", pref.label()))
}

/// Validate user supplied parameters against a plugin's schema, filling in
/// defaults. Unknown keys are dropped.
pub fn normalize_params(info: &PluginInfo, input: &Value) -> Result<Map<String, Value>, String> {
    let empty = Map::new();
    let input = input.as_object().unwrap_or(&empty);
    let mut out = Map::new();
    for spec in &info.params {
        let raw = input.get(&spec.name).cloned().unwrap_or(Value::Null);
        let is_empty = matches!(&raw, Value::Null) || matches!(&raw, Value::String(s) if s.trim().is_empty());
        let value = if is_empty { spec.default.clone() } else { raw };
        let value = match spec.kind {
            ParamKind::String | ParamKind::Password => match value {
                Value::Null => Value::String(String::new()),
                Value::String(s) => Value::String(s.trim().to_string()),
                other => Value::String(other.to_string()),
            },
            ParamKind::Number => match value {
                Value::Number(n) => Value::Number(n),
                Value::String(s) if !s.trim().is_empty() => {
                    let n: f64 = s.trim().parse().map_err(|_| format!("'{}' must be a number", spec.label))?;
                    serde_json::json!(n)
                }
                _ => Value::Null,
            },
            ParamKind::Bool => match value {
                Value::Bool(b) => Value::Bool(b),
                Value::String(s) => Value::Bool(matches!(s.as_str(), "true" | "1" | "yes" | "on")),
                _ => Value::Bool(false),
            },
            ParamKind::Select => {
                let s = match value {
                    Value::String(s) => s,
                    Value::Null => String::new(),
                    other => other.to_string(),
                };
                if !spec.options.is_empty() && !spec.options.contains(&s) {
                    return Err(format!("'{}' must be one of: {}", spec.label, spec.options.join(", ")));
                }
                Value::String(s)
            }
        };
        let missing = match &value {
            Value::Null => true,
            Value::String(s) => s.is_empty(),
            _ => false,
        };
        if spec.required && missing {
            return Err(format!("'{}' is required", spec.label));
        }
        out.insert(spec.name.clone(), value);
    }
    Ok(out)
}

/// Replaces secret parameter values with [`SECRET_MASK`] for API output.
pub fn mask_secrets(info: &PluginInfo, params: &mut Map<String, Value>) {
    for spec in info.params.iter().filter(|p| p.kind == ParamKind::Password) {
        if let Some(Value::String(v)) = params.get_mut(&spec.name) {
            if !v.is_empty() {
                *v = SECRET_MASK.to_string();
            }
        }
    }
}

/// Restores secrets the client sent back masked (i.e. left unchanged).
pub fn restore_secrets(info: &PluginInfo, input: &mut Value, stored: &Map<String, Value>) {
    let Some(obj) = input.as_object_mut() else { return };
    for spec in info.params.iter().filter(|p| p.kind == ParamKind::Password) {
        if obj.get(&spec.name).and_then(Value::as_str) == Some(SECRET_MASK) {
            obj.insert(spec.name.clone(), stored.get(&spec.name).cloned().unwrap_or(Value::Null));
        }
    }
}

/// Registry of all available check plugins.
pub struct Registry {
    plugins: BTreeMap<String, Arc<dyn CheckPlugin>>,
}

impl Registry {
    pub fn load(plugin_dir: &Path) -> Self {
        let mut plugins: BTreeMap<String, Arc<dyn CheckPlugin>> = BTreeMap::new();
        let builtins: Vec<Arc<dyn CheckPlugin>> = vec![
            Arc::new(icmp::Icmp::v4()),
            Arc::new(icmp::Icmp::v6()),
            Arc::new(dns::Dns),
            Arc::new(ntp::Ntp),
            Arc::new(web::Web),
            Arc::new(ssl::SslCertificate),
            Arc::new(mail::Smtp),
            Arc::new(mail::Imap),
            Arc::new(mail::Pop3),
            Arc::new(database::MySql),
            Arc::new(database::Postgres),
            Arc::new(ssh::Ssh),
            Arc::new(dnszone::DnsZone),
            Arc::new(proxmox::ProxmoxVe),
            Arc::new(pbs::ProxmoxBackup),
            Arc::new(forgejo::Forgejo),
            Arc::new(synapse::Synapse),
            Arc::new(truenas::TruenasAlerts),
            Arc::new(truenas::TruenasZpool),
            Arc::new(truenas::TruenasZpoolCapacity),
            Arc::new(truenas::TruenasDiskTemps),
            Arc::new(truenas::TruenasUpdate),
            Arc::new(xenorchestra::XenOrchestraHosts),
            Arc::new(xenorchestra::XenOrchestraSR),
            Arc::new(zsvirt::ZSvirtHosts),
            Arc::new(zsvirt::ZSvirtVMs),
            Arc::new(zsvirt::ZSvirtManagement),
            Arc::new(zsvirt::ZSvirtNetworks),
            Arc::new(zsvirt::ZSvirtClusters),
            Arc::new(agent::AgentCheck),
        ];
        for p in builtins {
            plugins.insert(p.info().id, p);
        }
        for p in script::load_dir(plugin_dir) {
            let id = p.info().id;
            if plugins.contains_key(&id) {
                tracing::warn!("script plugin '{id}' clashes with an existing plugin id, skipped");
                continue;
            }
            plugins.insert(id, Arc::new(p));
        }
        Self { plugins }
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn CheckPlugin>> {
        self.plugins.get(id).cloned()
    }

    pub fn list(&self) -> Vec<PluginInfo> {
        self.plugins.values().map(|p| p.info()).collect()
    }
}

/// Shared, hot-reloadable registry handle.
#[derive(Clone)]
pub struct Plugins {
    inner: Arc<RwLock<Arc<Registry>>>,
    dir: Arc<std::path::PathBuf>,
}

impl Plugins {
    pub fn new(dir: &Path) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(Registry::load(dir)))),
            dir: Arc::new(dir.to_path_buf()),
        }
    }

    pub fn current(&self) -> Arc<Registry> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn reload(&self) {
        let reg = Arc::new(Registry::load(&self.dir));
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = reg;
    }
}

/// Run a check with an overall timeout so a misbehaving plugin can never stall
/// the scheduler.
pub async fn execute(plugin: &dyn CheckPlugin, ctx: &CheckContext<'_>) -> (CheckResult, f64) {
    let started = std::time::Instant::now();
    let grace = ctx.timeout + Duration::from_secs(2);
    let result = match tokio::time::timeout(grace, plugin.run(ctx)).await {
        Ok(r) => r,
        Err(_) => CheckResult::critical(format!("check timed out after {}s", ctx.timeout.as_secs())),
    };
    (result, started.elapsed().as_secs_f64() * 1000.0)
}
