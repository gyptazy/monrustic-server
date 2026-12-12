//! Script based passive checks.
//!
//! Users can add their own check types without recompiling Monrustic by
//! dropping a YAML definition into the plugin directory:
//!
//! ```yaml
//! id: tcp_port
//! name: TCP Port
//! description: Checks whether a TCP port accepts connections.
//! command: /opt/monrustic/plugins/check_tcp.sh
//! args: ["{ip}", "{port}"]
//! params:
//!   - { name: port, label: Port, type: number, default: 22, required: true }
//!   - { name: ip_version, label: IP version, type: select, options: [auto, ipv4, ipv6], default: auto }
//! ```
//!
//! Placeholders in `args` / `env`: `{address}`, `{host}`, `{ip}` (resolved
//! address honouring an `ip_version` param), `{timeout}` and every parameter
//! name. Arguments are passed directly to the program (no shell), so values
//! cannot inject commands. Exit codes follow the Nagios convention
//! (0 OK, 1 WARNING, 2 CRITICAL, anything else UNKNOWN); the first line of
//! stdout is the status message. Optional performance data after a `|`
//! (`label=value[unit];...`) becomes metrics.

use std::{collections::BTreeMap, path::Path, process::Stdio};

use async_trait::async_trait;
use serde::Deserialize;
use tokio::process::Command;

use super::{resolve, CheckContext, CheckPlugin, CheckResult, Metric, ParamSpec, PluginInfo, Status};

#[derive(Debug, Clone, Deserialize)]
pub struct ScriptPlugin {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub params: Vec<ParamSpec>,
}

pub fn load_dir(dir: &Path) -> Vec<ScriptPlugin> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::info!("plugin directory {} not readable ({e}), no script plugins loaded", dir.display());
            return vec![];
        }
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !matches!(path.extension().and_then(|e| e.to_str()), Some("yaml" | "yml")) {
            continue;
        }
        let parsed = std::fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|s| serde_yaml::from_str::<ScriptPlugin>(&s).map_err(|e| e.to_string()));
        match parsed {
            Ok(mut p) => {
                let valid_id = !p.id.is_empty()
                    && p.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
                if !valid_id {
                    tracing::warn!("{}: invalid plugin id '{}'", path.display(), p.id);
                    continue;
                }
                // Relative commands are resolved against the plugin directory.
                if !Path::new(&p.command).is_absolute() {
                    p.command = dir.join(&p.command).to_string_lossy().into_owned();
                }
                tracing::info!("loaded script plugin '{}' from {}", p.id, path.display());
                out.push(p);
            }
            Err(e) => tracing::warn!("{}: {e}", path.display()),
        }
    }
    out
}

fn substitute(template: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = template.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

/// Parses Nagios style perfdata: `rtt=1.2ms;100;200 loss=0%`.
pub fn parse_perfdata(s: &str) -> Vec<Metric> {
    s.split_whitespace()
        .filter_map(|item| {
            let (label, rest) = item.split_once('=')?;
            let raw = rest.split(';').next()?;
            let idx = raw.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-')).unwrap_or(raw.len());
            let value: f64 = raw[..idx].parse().ok()?;
            Some(Metric::new(label.trim_matches('\''), value, &raw[idx..]))
        })
        .collect()
}

#[async_trait]
impl CheckPlugin for ScriptPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            kind: "script",
            params: self.params.clone(),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let mut vars = BTreeMap::new();
        for k in ctx.params.keys() {
            vars.insert(k.clone(), ctx.str(k));
        }
        vars.insert("address".into(), ctx.address.to_string());
        vars.insert("host".into(), ctx.host_name.to_string());
        vars.insert("timeout".into(), ctx.timeout.as_secs().to_string());
        if self.args.iter().chain(self.env.values()).any(|a| a.contains("{ip}")) {
            match resolve(ctx.address, ctx.ip_pref()).await {
                Ok(ip) => {
                    vars.insert("ip".into(), ip.to_string());
                }
                Err(e) => return CheckResult::unknown(e),
            }
        }

        let mut cmd = Command::new(&self.command);
        cmd.args(self.args.iter().map(|a| substitute(a, &vars)))
            .envs(self.env.iter().map(|(k, v)| (k.clone(), substitute(v, &vars))))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let output = match tokio::time::timeout(ctx.timeout, cmd.output()).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => return CheckResult::unknown(format!("cannot execute {}: {e}", self.command)),
            Err(_) => return CheckResult::critical(format!("plugin timed out after {}s", ctx.timeout.as_secs())),
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let first = stdout.lines().next().unwrap_or("").trim();
        let (text, perf) = first.split_once('|').unwrap_or((first, ""));
        let mut message = text.trim().to_string();
        if message.is_empty() {
            message = String::from_utf8_lossy(&output.stderr).lines().next().unwrap_or("").trim().to_string();
        }
        if message.is_empty() {
            message = "(no output)".into();
        }
        let status = match output.status.code() {
            Some(0) => Status::Ok,
            Some(1) => Status::Warning,
            Some(2) => Status::Critical,
            _ => Status::Unknown,
        };
        CheckResult { status, message, metrics: parse_perfdata(perf) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perfdata() {
        let m = parse_perfdata("rtt=1.5ms;100;200 loss=0% count=3");
        assert_eq!(m.len(), 3);
        assert_eq!(m[0].label, "rtt");
        assert_eq!(m[0].unit, "ms");
        assert!((m[0].value - 1.5).abs() < f64::EPSILON);
        assert_eq!(m[2].unit, "");
    }

    #[test]
    fn substitution() {
        let mut v = BTreeMap::new();
        v.insert("port".to_string(), "22".to_string());
        assert_eq!(substitute("{port}-{port}", &v), "22-22");
    }
}
