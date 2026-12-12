//! DNS zone consistency: looks up the NS set of a zone and queries the SOA
//! record directly at every nameserver (non-recursive). All servers must
//! answer authoritatively and (by default) serve the same serial.

use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    str::FromStr,
    time::Instant,
};

use async_trait::async_trait;
use hickory_resolver::{
    config::{NameServerConfig, NameServerConfigGroup, Protocol, ResolverConfig, ResolverOpts},
    proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RData, RecordType},
        serialize::binary::BinEncodable,
    },
    TokioAsyncResolver,
};
use tokio::net::UdpSocket;

use super::{clean_address, resolve, CheckContext, CheckPlugin, CheckResult, IpPref, ParamSpec, PluginInfo, Status};

pub struct DnsZone;

struct NsAnswer {
    ns: String,
    ip: IpAddr,
    result: Result<(u32, f64), String>,
}

/// Sends a single non-recursive SOA query to `ip` and returns (serial, ms).
async fn query_soa(zone: &Name, ip: IpAddr, timeout: std::time::Duration) -> Result<(u32, f64), String> {
    let mut msg = Message::new();
    msg.set_id(rand::random())
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(false)
        .add_query(Query::query(zone.clone(), RecordType::SOA));
    let bytes = msg.to_bytes().map_err(|e| e.to_string())?;

    let bind: SocketAddr = if ip.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let sock = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    sock.connect(SocketAddr::new(ip, 53)).await.map_err(|e| e.to_string())?;
    let started = Instant::now();
    sock.send(&bytes).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let n = loop {
        let n = match tokio::time::timeout(timeout, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("timeout".into()),
        };
        // Ignore stray datagrams that do not belong to our query.
        if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == msg.id() {
            break n;
        }
    };
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    let resp = Message::from_vec(&buf[..n]).map_err(|e| format!("invalid response: {e}"))?;
    if resp.response_code() != ResponseCode::NoError {
        return Err(format!("{}", resp.response_code()));
    }
    if !resp.authoritative() {
        return Err("answer not authoritative (lame delegation)".into());
    }
    resp.answers()
        .iter()
        .find_map(|r| match r.data() {
            Some(RData::SOA(soa)) => Some(soa.serial()),
            _ => None,
        })
        .map(|serial| (serial, ms))
        .ok_or_else(|| "no SOA record in answer".into())
}

#[async_trait]
impl CheckPlugin for DnsZone {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "dns_zone".into(),
            name: "DNS Zone".into(),
            description: "Queries the SOA record of a zone at all of its nameservers and checks that every server answers authoritatively with the same serial.".into(),
            kind: "builtin",
            params: vec![
                ParamSpec::string("zone", "Zone", "", "Zone to check, e.g. example.com. Defaults to the host address."),
                ParamSpec::select(
                    "ns_source",
                    "NS lookup via",
                    &["system", "host"],
                    "system",
                    "Resolver used to find the NS records: the system resolver, or the monitored host itself.",
                ),
                ParamSpec::string("nameservers", "Nameservers", "", "Optional comma separated list overriding the NS lookup."),
                ParamSpec::select(
                    "ip_version",
                    "IP version",
                    &["auto", "ipv4", "ipv6", "both"],
                    "auto",
                    "auto = first available address per nameserver, both = query every IPv4 and IPv6 address.",
                ),
                ParamSpec::select("serial_mismatch", "Serial mismatch", &["warning", "critical"], "warning", "State when nameservers serve different serials."),
                ParamSpec::number("min_ns", "Minimum nameservers", 2.0, "Fewer nameservers than this is a WARNING. 0 disables."),
            ],
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let zone_str = match ctx.str("zone") {
            z if z.is_empty() => clean_address(ctx.address).to_string(),
            z => z,
        };
        if zone_str.parse::<IpAddr>().is_ok() {
            return CheckResult::unknown("no zone configured (the host address is an IP address)");
        }
        let zone = match Name::from_str(&format!("{}.", zone_str.trim_end_matches('.'))) {
            Ok(n) => n,
            Err(e) => return CheckResult::unknown(format!("invalid zone '{zone_str}': {e}")),
        };

        let mut opts = ResolverOpts::default();
        opts.timeout = ctx.timeout;
        opts.attempts = 2;
        let resolver = if ctx.str("ns_source") == "host" {
            let ip = match resolve(ctx.address, IpPref::Auto).await {
                Ok(ip) => ip,
                Err(e) => return CheckResult::unknown(e),
            };
            let ns = NameServerConfig::new(SocketAddr::new(ip, 53), Protocol::Udp);
            TokioAsyncResolver::tokio(ResolverConfig::from_parts(None, vec![], NameServerConfigGroup::from(vec![ns])), opts)
        } else {
            match TokioAsyncResolver::tokio_from_system_conf() {
                Ok(r) => r,
                Err(e) => return CheckResult::unknown(format!("cannot load system resolver: {e}")),
            }
        };

        // 1. nameserver names
        let mut ns_names: BTreeSet<String> = ctx
            .str("nameservers")
            .split(',')
            .map(|s| s.trim().trim_end_matches('.').to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if ns_names.is_empty() {
            match resolver.lookup(zone.clone(), RecordType::NS).await {
                Ok(l) => {
                    ns_names = l.iter().map(|r| r.to_string().trim_end_matches('.').to_lowercase()).collect();
                }
                Err(e) => return CheckResult::critical(format!("NS lookup for {zone_str} failed: {e}")),
            }
        }
        if ns_names.is_empty() {
            return CheckResult::critical(format!("{zone_str} has no NS records"));
        }

        // 2. addresses
        let mode = ctx.str("ip_version");
        let mut targets: Vec<(String, IpAddr)> = Vec::new();
        let mut answers: Vec<NsAnswer> = Vec::new();
        for ns in &ns_names {
            let ips: Vec<IpAddr> = match ns.parse::<IpAddr>() {
                Ok(ip) => vec![ip],
                Err(_) => match resolver.lookup_ip(format!("{ns}.")).await {
                    Ok(l) => l.iter().collect(),
                    Err(e) => {
                        answers.push(NsAnswer {
                            ns: ns.clone(),
                            ip: IpAddr::from([0, 0, 0, 0]),
                            result: Err(format!("cannot resolve: {e}")),
                        });
                        continue;
                    }
                },
            };
            let selected: Vec<IpAddr> = match mode.as_str() {
                "ipv4" => ips.iter().filter(|i| i.is_ipv4()).take(1).cloned().collect(),
                "ipv6" => ips.iter().filter(|i| i.is_ipv6()).take(1).cloned().collect(),
                "both" => ips.clone(),
                _ => ips.iter().find(|i| i.is_ipv4()).or(ips.first()).cloned().into_iter().collect(),
            };
            if selected.is_empty() {
                answers.push(NsAnswer {
                    ns: ns.clone(),
                    ip: IpAddr::from([0, 0, 0, 0]),
                    result: Err(format!("no {mode} address")),
                });
            }
            targets.extend(selected.into_iter().map(|ip| (ns.clone(), ip)));
        }

        // 3. query all nameservers in parallel
        let queries = targets.into_iter().map(|(ns, ip)| {
            let zone = zone.clone();
            async move { NsAnswer { result: query_soa(&zone, ip, ctx.timeout).await, ns, ip } }
        });
        answers.extend(futures_util::future::join_all(queries).await);

        let failures: Vec<String> = answers
            .iter()
            .filter_map(|a| a.result.as_ref().err().map(|e| {
                if a.ip.is_unspecified() { format!("{}: {e}", a.ns) } else { format!("{} ({}): {e}", a.ns, a.ip) }
            }))
            .collect();
        let serials: BTreeSet<u32> = answers.iter().filter_map(|a| a.result.as_ref().ok().map(|(s, _)| *s)).collect();
        let max_ms = answers.iter().filter_map(|a| a.result.as_ref().ok().map(|(_, ms)| *ms)).fold(0.0, f64::max);
        let ok_count = answers.iter().filter(|a| a.result.is_ok()).count();

        let mut status = Status::Ok;
        let mut problems = Vec::new();
        if !failures.is_empty() {
            status = Status::Critical;
            problems.push(failures.join("; "));
        }
        if serials.len() > 1 {
            let detail: Vec<String> = answers
                .iter()
                .filter_map(|a| a.result.as_ref().ok().map(|(s, _)| format!("{}={s}", a.ns)))
                .collect();
            status = status.max(if ctx.str("serial_mismatch") == "critical" { Status::Critical } else { Status::Warning });
            problems.push(format!("serial mismatch: {}", detail.join(", ")));
        }
        let min_ns = ctx.num("min_ns").unwrap_or(2.0) as usize;
        if min_ns > 0 && ns_names.len() < min_ns {
            status = status.max(Status::Warning);
            problems.push(format!("only {} nameserver(s), expected at least {min_ns}", ns_names.len()));
        }

        let serial_txt = match serials.len() {
            0 => "no serial".to_string(),
            1 => format!("serial {}", serials.iter().next().unwrap()),
            _ => format!("{} different serials", serials.len()),
        };
        let mut msg = format!(
            "zone {zone_str}: {ok_count}/{} nameserver answers OK ({}), {serial_txt}",
            answers.len(),
            ns_names.iter().cloned().collect::<Vec<_>>().join(", ")
        );
        if !problems.is_empty() {
            msg.push_str(" - ");
            msg.push_str(&problems.join(" - "));
        }
        CheckResult::new(status, msg)
            .with_metric("response", max_ms, "ms")
            .with_metric("nameservers", ns_names.len() as f64, "")
    }
}
