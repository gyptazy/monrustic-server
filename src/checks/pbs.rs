//! Proxmox Backup Server check via the REST API: datastore usage and failed backups.

use std::time::Instant;

use async_trait::async_trait;
use futures_util::future::join_all;
use serde_json::{json, Value};

use super::proxmox::{api_params, encode_segment, Api, Product};
use super::{CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

pub struct ProxmoxBackup;

#[async_trait]
impl CheckPlugin for ProxmoxBackup {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "proxmox_backup".into(),
            name: "Proxmox Backup Server".into(),
            description: "Connects to the Proxmox Backup Server API, checks the usage of every datastore and looks for failed backup tasks. Needs the Audit role on / (or Datastore.Audit on each datastore and Sys.Audit on /system/tasks).".into(),
            kind: "builtin",
            params: [
                api_params(Product::Pbs),
                vec![
                    ParamSpec::number("warn_pct", "Warning usage (%)", 75.0, "Datastore usage that raises a WARNING. 0 disables."),
                    ParamSpec::number("crit_pct", "Critical usage (%)", 85.0, "Datastore usage that raises a CRITICAL. 0 disables."),
                    ParamSpec::boolean("check_backups", "Check for failed backups", true, ""),
                    ParamSpec::number("backup_hours", "Failed backups period (hours)", 24.0, "How far back to look for failed backup tasks."),
                    ParamSpec::select("failed_state", "Failed backup state", &["critical", "warning"], "critical", "State when a backup failed in the period."),
                    ParamSpec::ip_version(),
                ],
            ]
            .concat(),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let started = Instant::now();
        let api = match Api::connect(ctx, Product::Pbs).await {
            Ok(api) => api,
            Err(r) => return r,
        };
        let now = chrono::Utc::now().timestamp();
        let since = now - (ctx.num("backup_hours").unwrap_or(24.0).max(1.0) * 3600.0) as i64;
        let tasks_path = format!("/nodes/localhost/tasks?since={since}&typefilter=backup&errors=1&limit=1000");
        let check_backups = ctx.bool("check_backups");
        let (usage, tasks) = tokio::join!(datastore_usage(&api), async {
            if check_backups {
                Some(api.get(&tasks_path).await)
            } else {
                None
            }
        });
        let usage = match usage {
            Ok(v) => v,
            Err(r) => return r,
        };
        let tasks = match tasks {
            Some(Ok(v)) => Some(v),
            Some(Err(r)) => return r,
            None => None,
        };
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        evaluate(ctx, &usage, tasks.as_ref(), since, ms)
    }
}

/// Lists the datastores and fetches the status of each one, in the shape
/// `{"data": [{"store", "total", "used"} | {"store", "error"}]}`.
async fn datastore_usage(api: &Api) -> Result<Value, CheckResult> {
    let list = api.get("/admin/datastore").await?;
    let names: Vec<String> = list["data"]
        .as_array()
        .map(|a| a.iter().filter_map(|d| d["store"].as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let paths: Vec<String> = names.iter().map(|n| format!("/admin/datastore/{}/status", encode_segment(n))).collect();
    let statuses = join_all(paths.iter().map(|p| api.get(p))).await;
    let data = names
        .iter()
        .zip(statuses)
        .map(|(name, status)| match status {
            Ok(v) => json!({ "store": name, "total": v["data"]["total"], "used": v["data"]["used"] }),
            Err(r) => json!({ "store": name, "error": r.message }),
        })
        .collect::<Vec<_>>();
    Ok(json!({ "data": data }))
}

/// Formats a byte count with binary units.
fn bytes(n: f64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", UNITS[i])
}

/// Evaluates the /status/datastore-usage and task list responses.
fn evaluate(ctx: &CheckContext<'_>, usage: &Value, tasks: Option<&Value>, since: i64, ms: f64) -> CheckResult {
    let stores = usage["data"].as_array().cloned().unwrap_or_default();
    if stores.is_empty() {
        let token = ctx.str("token_id");
        return CheckResult::unknown(if token.is_empty() {
            "no datastores visible - the user needs Datastore.Audit, e.g. the DatastoreAudit role on /datastore".to_string()
        } else {
            format!(
                "no datastores visible to token '{token}' - with privilege separation the token needs its own ACL, \
                 e.g. the DatastoreAudit role on /datastore for '{token}'"
            )
        });
    }
    let (warn, crit) = (ctx.threshold("warn_pct"), ctx.threshold("crit_pct"));
    let mut status = Status::Ok;
    let mut problems = Vec::new();
    let mut fine = Vec::new();
    let mut metrics = Vec::new();
    for s in &stores {
        let name = s["store"].as_str().unwrap_or("?");
        if let Some(err) = s["error"].as_str() {
            status = Status::Critical;
            problems.push(format!("{name}: {err}"));
            continue;
        }
        let (total, used) = (s["total"].as_f64().unwrap_or(0.0), s["used"].as_f64().unwrap_or(0.0));
        if total <= 0.0 {
            status = status.max(Status::Unknown);
            problems.push(format!("{name}: no usage information"));
            continue;
        }
        let pct = used / total * 100.0;
        let st = Status::from_thresholds(pct, warn, crit);
        let text = format!("{name} {pct:.1}% ({} of {})", bytes(used), bytes(total));
        if st == Status::Ok {
            fine.push(text);
        } else {
            status = status.max(st);
            problems.push(format!("{text} {}", st.as_str()));
        }
        metrics.push((format!("{name}_usage"), pct, "%"));
    }

    let mut parts = Vec::new();
    if !problems.is_empty() {
        parts.push(problems.join(", "));
    }
    if !fine.is_empty() {
        parts.push(fine.join(", "));
    }

    let mut failed_count = None;
    if let Some(tasks) = tasks {
        // Running tasks have no status yet; "WARNINGS: n" finished successfully with warnings.
        let failed: Vec<&Value> = tasks["data"]
            .as_array()
            .map(|a| a.iter().collect::<Vec<_>>())
            .unwrap_or_default()
            .into_iter()
            .filter(|t| t["worker_type"] == "backup" && t["starttime"].as_i64().unwrap_or(0) >= since)
            .filter(|t| t["status"].as_str().is_some_and(|st| st != "OK" && !st.starts_with("WARNINGS")))
            .collect();
        let hours = (chrono::Utc::now().timestamp() - since + 1800) / 3600;
        if failed.is_empty() {
            parts.push(format!("no failed backups in the last {hours}h"));
        } else {
            status = status.max(if ctx.str("failed_state") == "warning" { Status::Warning } else { Status::Critical });
            let mut names: Vec<String> = failed
                .iter()
                .take(5)
                .map(|t| {
                    let id = t["worker_id"].as_str().unwrap_or("?");
                    let err = t["status"].as_str().unwrap_or("").chars().take(80).collect::<String>();
                    format!("{id} ({err})")
                })
                .collect();
            if failed.len() > 5 {
                names.push(format!("and {} more", failed.len() - 5));
            }
            parts.insert(0, format!("{} FAILED backup(s) in the last {hours}h: {}", failed.len(), names.join(", ")));
        }
        failed_count = Some(failed.len());
    }
    parts.push(format!("{ms:.0} ms"));

    let mut result = CheckResult::new(status, parts.join("; "));
    for (name, value, unit) in metrics {
        result = result.with_metric(&name, value, unit);
    }
    if let Some(n) = failed_count {
        result = result.with_metric("failed_backups", n as f64, "");
    }
    result.with_metric("response", ms, "ms")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Map;

    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    fn run(usage: Value, tasks: Option<Value>, params: Value) -> CheckResult {
        let params: Map<String, Value> = params.as_object().cloned().unwrap_or_default();
        let ctx = CheckContext { host_name: "pbs", address: "pbs", params: &params, timeout: std::time::Duration::from_secs(5) };
        evaluate(&ctx, &usage, tasks.as_ref(), 1000, 10.0)
    }

    fn stores(a: f64, b: f64) -> Value {
        json!({"data": [
            {"store": "fast", "total": 10.0 * TIB, "used": a * TIB, "avail": (10.0 - a) * TIB},
            {"store": "slow", "total": 10.0 * TIB, "used": b * TIB, "avail": (10.0 - b) * TIB}]})
    }

    fn defaults() -> Value {
        json!({"warn_pct": 75, "crit_pct": 85})
    }

    #[test]
    fn usage_thresholds() {
        assert_eq!(run(stores(1.0, 7.4), None, defaults()).status, Status::Ok);
        let r = run(stores(1.0, 7.6), None, defaults());
        assert_eq!(r.status, Status::Warning);
        assert!(r.message.starts_with("slow 76.0%"), "{}", r.message);
        assert_eq!(run(stores(8.6, 7.6), None, defaults()).status, Status::Critical);
        assert_eq!(run(stores(8.6, 1.0), None, json!({"warn_pct": 90, "crit_pct": 95})).status, Status::Ok);
    }

    #[test]
    fn unavailable_datastore() {
        let r = run(json!({"data": [{"store": "usb", "error": "datastore is not mounted"}]}), None, defaults());
        assert_eq!(r.status, Status::Critical);
    }

    #[test]
    fn failed_backups() {
        let tasks = json!({"data": [
            {"worker_type": "backup", "worker_id": "fast:vm/100", "starttime": 2000, "status": "connection error: broken pipe"},
            {"worker_type": "backup", "worker_id": "fast:vm/101", "starttime": 2000, "status": "WARNINGS: 1"},
            {"worker_type": "backup", "worker_id": "fast:vm/102", "starttime": 2000},
            {"worker_type": "backup", "worker_id": "fast:vm/103", "starttime": 10, "status": "old error"},
            {"worker_type": "verify", "worker_id": "fast", "starttime": 2000, "status": "verification failed"}]});
        let r = run(stores(1.0, 1.0), Some(tasks.clone()), defaults());
        assert_eq!(r.status, Status::Critical);
        assert!(r.message.starts_with("1 FAILED backup(s)") && r.message.contains("fast:vm/100"), "{}", r.message);
        let r = run(stores(1.0, 1.0), Some(tasks), json!({"failed_state": "warning"}));
        assert_eq!(r.status, Status::Warning);
        let r = run(stores(1.0, 1.0), Some(json!({"data": []})), defaults());
        assert_eq!(r.status, Status::Ok);
        assert!(r.message.contains("no failed backups"));
    }
}
