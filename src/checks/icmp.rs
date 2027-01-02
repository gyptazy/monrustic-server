use std::{net::IpAddr, time::Duration};

use async_trait::async_trait;
use surge_ping::{Client, Config, PingIdentifier, PingSequence, ICMP};

use super::{resolve, CheckContext, CheckPlugin, CheckResult, IpPref, ParamSpec, PluginInfo, Status};

pub struct Icmp {
    v6: bool,
}

impl Icmp {
    pub fn v4() -> Self {
        Self { v6: false }
    }

    pub fn v6() -> Self {
        Self { v6: true }
    }
}

// ---------------------------------------------------------------------------
// System ping fallback (used when raw ICMP sockets are not permitted)
// ---------------------------------------------------------------------------

/// Build the command and arguments for the system ping binary.
///
/// FreeBSD: `-W` is in **milliseconds**; FreeBSD 14+ `ping` handles IPv6 addresses.
/// Linux:   `-W` is in **seconds** (integer); `ping` handles both IPv4 and IPv6.
#[cfg(target_os = "freebsd")]
fn ping_cmd_args(ip: &str, count: u16, timeout_ms: u64) -> (String, Vec<String>) {
    (
        "ping".to_string(),
        vec!["-c".into(), count.to_string(), "-W".into(), timeout_ms.to_string(), "-q".into(), ip.into()],
    )
}

#[cfg(not(target_os = "freebsd"))]
fn ping_cmd_args(ip: &str, count: u16, timeout_ms: u64) -> (String, Vec<String>) {
    let timeout_s = (timeout_ms / 1000).max(1).to_string();
    (
        "ping".to_string(),
        vec!["-c".into(), count.to_string(), "-W".into(), timeout_s, "-q".into(), ip.into()],
    )
}

/// Parse `ping -q` output into `(loss_pct, min_ms, avg_ms, max_ms)`.
///
/// When 100 % of packets are lost there is no RTT line; min/avg/max default to 0.
fn parse_ping_output(output: &str) -> Option<(f64, f64, f64, f64)> {
    let mut loss: Option<f64> = None;
    let mut min = 0.0_f64;
    let mut avg = 0.0_f64;
    let mut max = 0.0_f64;

    for line in output.lines() {
        if line.contains("packet loss") {
            // "3 packets transmitted, 0 packets received, 100.0% packet loss"
            if let Some(pct) = line.split('%').next().and_then(|s| s.split_whitespace().last()) {
                loss = pct.parse().ok();
            }
        }
        if line.contains("min/avg/max") {
            // "round-trip min/avg/max/stddev = 0.244/0.355/0.527/0.116 ms"
            if let Some(vals) = line.split('=').nth(1) {
                let parts: Vec<f64> = vals
                    .trim()
                    .split('/')
                    .filter_map(|s| s.trim().split_whitespace().next()?.parse().ok())
                    .collect();
                if parts.len() >= 3 {
                    min = parts[0];
                    avg = parts[1];
                    max = parts[2];
                }
            }
        }
    }

    Some((loss?, min, avg, max))
}

/// Run the system `ping` binary and return `(loss_pct, min_ms, avg_ms, max_ms)`.
async fn ping_via_binary(ip: IpAddr, count: u16, timeout_ms: u64) -> Result<(f64, f64, f64, f64), String> {
    let (cmd, args) = ping_cmd_args(&ip.to_string(), count, timeout_ms);
    let out = tokio::process::Command::new(&cmd)
        .args(&args)
        .output()
        .await
        .map_err(|e| format!("failed to run {cmd}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}{stderr}");
    parse_ping_output(&combined).ok_or_else(|| format!("could not parse ping output: {combined}"))
}

// ---------------------------------------------------------------------------
// CheckPlugin implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl CheckPlugin for Icmp {
    fn info(&self) -> PluginInfo {
        let (id, name) = if self.v6 { ("icmpv6", "ICMPv6") } else { ("icmpv4", "ICMPv4") };
        PluginInfo {
            id: id.into(),
            name: name.into(),
            description: format!(
                "Sends ICMP echo requests over {} and evaluates round trip time and packet loss.",
                if self.v6 { "IPv6" } else { "IPv4" }
            ),
            kind: "builtin",
            params: vec![
                ParamSpec::number("count", "Packets", 3.0, "Number of echo requests to send."),
                ParamSpec::number("packet_timeout_ms", "Packet timeout (ms)", 1000.0, "Timeout per echo request."),
                ParamSpec::number("warn_rtt_ms", "Warning RTT (ms)", 100.0, "Average RTT for WARNING. 0 disables."),
                ParamSpec::number("crit_rtt_ms", "Critical RTT (ms)", 500.0, "Average RTT for CRITICAL. 0 disables."),
                ParamSpec::number("warn_loss", "Warning loss (%)", 20.0, "Packet loss for WARNING."),
                ParamSpec::number("crit_loss", "Critical loss (%)", 60.0, "Packet loss for CRITICAL."),
            ],
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let pref = if self.v6 { IpPref::V6 } else { IpPref::V4 };
        let ip = match resolve(ctx.address, pref).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };
        let count = ctx.num("count").unwrap_or(3.0).clamp(1.0, 20.0) as u16;
        let timeout_ms = ctx.num("packet_timeout_ms").unwrap_or(1000.0).clamp(50.0, 10000.0) as u64;
        let packet_timeout = Duration::from_millis(timeout_ms);

        let config = Config::builder().kind(if self.v6 { ICMP::V6 } else { ICMP::V4 }).build();

        // Try native raw ICMP socket first. On FreeBSD without
        // security.bsd.unprivileged_raw_sockets=1, this fails with EPERM and
        // we fall through to the system ping binary (which is setuid root).
        let (avg, min, max, loss) = match Client::new(&config) {
            Ok(client) => {
                let mut pinger = client.pinger(ip, PingIdentifier(rand::random())).await;
                pinger.timeout(packet_timeout);
                let payload = [0u8; 56];

                let mut rtts = Vec::with_capacity(count as usize);
                let mut last_err = None;
                for seq in 0..count {
                    match pinger.ping(PingSequence(seq), &payload).await {
                        Ok((_, rtt)) => rtts.push(rtt.as_secs_f64() * 1000.0),
                        Err(e) => last_err = Some(e.to_string()),
                    }
                    if seq + 1 < count {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }

                let loss = 100.0 * (count as f64 - rtts.len() as f64) / count as f64;
                if rtts.is_empty() {
                    return CheckResult::critical(format!(
                        "{ip} unreachable: 100% packet loss ({})",
                        last_err.unwrap_or_else(|| "no reply".into())
                    ))
                    .with_metric("loss", 100.0, "%");
                }
                let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
                let min = rtts.iter().cloned().fold(f64::MAX, f64::min);
                let max = rtts.iter().cloned().fold(0.0, f64::max);
                (avg, min, max, loss)
            }
            Err(_) => {
                // Raw socket not permitted — fall back to the system ping binary.
                match ping_via_binary(ip, count, timeout_ms).await {
                    Ok((loss, min, avg, max)) => (avg, min, max, loss),
                    Err(e) => return CheckResult::unknown(e),
                }
            }
        };

        if loss >= 100.0 {
            return CheckResult::critical(format!("{ip} unreachable: 100% packet loss"))
                .with_metric("loss", 100.0, "%");
        }

        let st_rtt = Status::from_thresholds(avg, ctx.threshold("warn_rtt_ms"), ctx.threshold("crit_rtt_ms"));
        let st_loss = Status::from_thresholds(loss, ctx.threshold("warn_loss"), ctx.threshold("crit_loss"));
        let status = st_rtt.max(st_loss);

        CheckResult::new(
            status,
            format!("{ip}: rtt avg {avg:.2} ms (min {min:.2} / max {max:.2}), loss {loss:.0}%"),
        )
        .with_metric("rtt", avg, "ms")
        .with_metric("loss", loss, "%")
    }
}
