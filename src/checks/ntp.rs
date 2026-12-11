use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use tokio::net::UdpSocket;

use super::{resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

const NTP_UNIX_OFFSET: f64 = 2_208_988_800.0;

/// Minimal SNTP (RFC 4330) client measuring clock offset and delay.
pub struct Ntp;

fn now_ntp() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_secs_f64() + NTP_UNIX_OFFSET
}

fn encode_ts(ts: f64) -> [u8; 8] {
    let secs = ts.trunc() as u32;
    let frac = (ts.fract() * 4_294_967_296.0) as u32;
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&secs.to_be_bytes());
    out[4..].copy_from_slice(&frac.to_be_bytes());
    out
}

fn decode_ts(b: &[u8]) -> f64 {
    let secs = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as f64;
    let frac = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as f64;
    secs + frac / 4_294_967_296.0
}

#[async_trait]
impl CheckPlugin for Ntp {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "ntp".into(),
            name: "NTP".into(),
            description: "Queries the host as an NTP server and checks stratum, clock offset and delay.".into(),
            kind: "builtin",
            params: vec![
                ParamSpec::number("port", "Port", 123.0, ""),
                ParamSpec::ip_version(),
                ParamSpec::number("warn_offset_ms", "Warning offset (ms)", 500.0, "Absolute offset to the local clock. 0 disables."),
                ParamSpec::number("crit_offset_ms", "Critical offset (ms)", 1000.0, "0 disables."),
                ParamSpec::number("max_stratum", "Maximum stratum", 15.0, "Stratum above this value is CRITICAL."),
            ],
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let ip = match resolve(ctx.address, ctx.ip_pref()).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };
        let port = ctx.num("port").unwrap_or(123.0) as u16;
        let bind: SocketAddr = match ip {
            IpAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
            IpAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let sock = match UdpSocket::bind(bind).await {
            Ok(s) => s,
            Err(e) => return CheckResult::unknown(format!("cannot open UDP socket: {e}")),
        };
        if let Err(e) = sock.connect(SocketAddr::new(ip, port)).await {
            return CheckResult::critical(format!("cannot connect to {ip}:{port}: {e}"));
        }

        let mut req = [0u8; 48];
        req[0] = 0x23; // LI=0, VN=4, Mode=3 (client)
        let t1 = now_ntp();
        let t1_raw = encode_ts(t1);
        req[40..48].copy_from_slice(&t1_raw);
        if let Err(e) = sock.send(&req).await {
            return CheckResult::critical(format!("sending NTP request to {ip}: {e}"));
        }

        let mut buf = [0u8; 512];
        let n = match tokio::time::timeout(ctx.timeout, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return CheckResult::critical(format!("no NTP response from {ip}: {e}")),
            Err(_) => return CheckResult::critical(format!("no NTP response from {ip} within {}s", ctx.timeout.as_secs())),
        };
        let t4 = now_ntp();
        if n < 48 {
            return CheckResult::critical(format!("short NTP response ({n} bytes)"));
        }
        if buf[24..32] != t1_raw {
            return CheckResult::critical("NTP response does not match request (origin timestamp mismatch)");
        }

        let leap = buf[0] >> 6;
        let mode = buf[0] & 0x07;
        let stratum = buf[1];
        if mode != 4 {
            return CheckResult::critical(format!("unexpected NTP mode {mode} in response"));
        }
        if stratum == 0 {
            let kod = String::from_utf8_lossy(&buf[12..16]).trim_matches('\0').to_string();
            return CheckResult::critical(format!("server sent Kiss-o'-Death '{kod}'"));
        }
        let t2 = decode_ts(&buf[32..40]);
        let t3 = decode_ts(&buf[40..48]);
        let offset_ms = ((t2 - t1) + (t3 - t4)) / 2.0 * 1000.0;
        let delay_ms = ((t4 - t1) - (t3 - t2)) * 1000.0;

        let max_stratum = ctx.num("max_stratum").unwrap_or(15.0) as u8;
        let mut status = Status::from_thresholds(offset_ms.abs(), ctx.threshold("warn_offset_ms"), ctx.threshold("crit_offset_ms"));
        let mut notes = Vec::new();
        if leap == 3 {
            status = Status::Critical;
            notes.push("server clock unsynchronized");
        }
        if stratum > max_stratum {
            status = Status::Critical;
            notes.push("stratum too high");
        }
        let extra = if notes.is_empty() { String::new() } else { format!(" - {}", notes.join(", ")) };
        CheckResult::new(
            status,
            format!("{ip}: stratum {stratum}, offset {offset_ms:+.3} ms, delay {delay_ms:.3} ms{extra}"),
        )
        .with_metric("offset", offset_ms, "ms")
        .with_metric("delay", delay_ms, "ms")
        .with_metric("stratum", stratum as f64, "")
    }
}
