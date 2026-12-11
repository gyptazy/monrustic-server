use std::time::Duration;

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
        let packet_timeout = Duration::from_millis(ctx.num("packet_timeout_ms").unwrap_or(1000.0).clamp(50.0, 10000.0) as u64);

        let config = Config::builder().kind(if self.v6 { ICMP::V6 } else { ICMP::V4 }).build();
        let client = match Client::new(&config) {
            Ok(c) => c,
            Err(e) => return CheckResult::unknown(format!("cannot open ICMP socket: {e} (needs root or CAP_NET_RAW)")),
        };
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
