use std::{net::SocketAddr, str::FromStr, time::Instant};

use async_trait::async_trait;
use hickory_resolver::{
    config::{NameServerConfig, NameServerConfigGroup, Protocol, ResolverConfig, ResolverOpts},
    error::ResolveErrorKind,
    proto::rr::RecordType,
    TokioAsyncResolver,
};

use super::{resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

/// Queries the monitored host (acting as DNS server) for a record.
pub struct Dns;

#[async_trait]
impl CheckPlugin for Dns {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "dns".into(),
            name: "DNS".into(),
            description: "Queries the host as a DNS server and validates the answer.".into(),
            kind: "builtin",
            params: vec![
                ParamSpec::string("query", "Query name", "", "Name to resolve, e.g. example.com.").required(),
                ParamSpec::select(
                    "record_type",
                    "Record type",
                    &["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "CAA"],
                    "A",
                    "",
                ),
                ParamSpec::string("expect", "Expected answer", "", "Optional. Comma separated values; at least one must appear in the answer."),
                ParamSpec::number("port", "Port", 53.0, ""),
                ParamSpec::select("protocol", "Protocol", &["udp", "tcp"], "udp", ""),
                ParamSpec::ip_version(),
                ParamSpec::number("warn_ms", "Warning response (ms)", 200.0, "0 disables."),
                ParamSpec::number("crit_ms", "Critical response (ms)", 1000.0, "0 disables."),
            ],
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let ip = match resolve(ctx.address, ctx.ip_pref()).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };
        let port = ctx.num("port").unwrap_or(53.0) as u16;
        let protocol = if ctx.str("protocol") == "tcp" { Protocol::Tcp } else { Protocol::Udp };
        let record_type = match RecordType::from_str(&ctx.str("record_type").to_uppercase()) {
            Ok(rt) => rt,
            Err(_) => return CheckResult::unknown("invalid record type"),
        };
        let query = ctx.str("query");
        if query.is_empty() {
            return CheckResult::unknown("no query name configured");
        }

        let server = NameServerConfig::new(SocketAddr::new(ip, port), protocol);
        let config = ResolverConfig::from_parts(None, vec![], NameServerConfigGroup::from(vec![server]));
        let mut opts = ResolverOpts::default();
        opts.timeout = ctx.timeout;
        opts.attempts = 1;
        opts.cache_size = 0;
        opts.use_hosts_file = false;
        opts.ndots = 0;
        let resolver = TokioAsyncResolver::tokio(config, opts);

        let started = Instant::now();
        let lookup = resolver.lookup(query.as_str(), record_type).await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        let answers: Vec<String> = match lookup {
            Ok(l) => l.iter().map(|r| r.to_string()).collect(),
            Err(e) => {
                let msg = match e.kind() {
                    ResolveErrorKind::NoRecordsFound { response_code, .. } => {
                        format!("no {record_type} record for {query} ({response_code})")
                    }
                    _ => format!("query {query} {record_type} @{ip}: {e}"),
                };
                return CheckResult::critical(msg).with_metric("response", ms, "ms");
            }
        };

        let expect: Vec<String> = ctx
            .str("expect")
            .split(',')
            .map(|s| s.trim().trim_end_matches('.').to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let joined = answers.join(", ");
        if !expect.is_empty() {
            let lower = joined.to_lowercase();
            if !expect.iter().any(|e| lower.contains(e.as_str())) {
                return CheckResult::critical(format!(
                    "{query} {record_type} returned '{joined}', expected one of '{}'",
                    expect.join(", ")
                ))
                .with_metric("response", ms, "ms");
            }
        }

        let status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));
        CheckResult::new(status, format!("{query} {record_type} @{ip} → {joined} in {ms:.1} ms"))
            .with_metric("response", ms, "ms")
    }
}
