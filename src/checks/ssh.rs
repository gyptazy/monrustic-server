use std::time::Instant;

use async_trait::async_trait;

use super::{
    conn::{self, Conn},
    resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status,
};

/// Checks that an SSH server answers with a protocol banner - or, in invert
/// mode, that SSH is *not* reachable (e.g. to verify firewalling).
pub struct Ssh;

async fn banner(ctx: &CheckContext<'_>, ip: std::net::IpAddr, port: u16) -> Result<String, String> {
    let mut c = Conn::connect(ip, port, ctx.timeout).await?;
    // RFC 4253 allows other lines before the identification string.
    for _ in 0..20 {
        let line = c.read_line().await?;
        if line.starts_with("SSH-") {
            return Ok(line);
        }
    }
    Err("no SSH identification string received".into())
}

#[async_trait]
impl CheckPlugin for Ssh {
    fn info(&self) -> PluginInfo {
        let mut params = vec![
            ParamSpec::number("port", "Port", 22.0, ""),
            ParamSpec::string("expect_banner", "Expected banner", "", "Optional text that must appear in the server banner, e.g. OpenSSH."),
            ParamSpec::boolean(
                "invert",
                "Invert (must NOT be reachable)",
                false,
                "OK when SSH is not reachable, CRITICAL when it answers. Useful to verify firewall rules.",
            ),
            ParamSpec::ip_version(),
        ];
        params.extend(conn::response_params(1000.0, 5000.0));
        PluginInfo {
            id: "ssh".into(),
            name: "SSH".into(),
            description: "Checks that an SSH server answers with a valid banner, or with invert mode that it is not reachable.".into(),
            kind: "builtin",
            params,
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let ip = match resolve(ctx.address, ctx.ip_pref()).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };
        let port = conn::port_or(ctx, 22);
        let invert = ctx.bool("invert");
        let started = Instant::now();
        let result = banner(ctx, ip, port).await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        match (result, invert) {
            (Ok(b), true) => CheckResult::critical(format!("{ip}:{port}: SSH is reachable but must not be ({b})")),
            (Err(e), true) => CheckResult::new(Status::Ok, format!("{ip}:{port}: SSH not reachable as expected ({e})")),
            (Err(e), false) => CheckResult::critical(format!("{ip}:{port}: {e}")),
            (Ok(b), false) => {
                let expect = ctx.str("expect_banner");
                if !expect.is_empty() && !b.contains(&expect) {
                    return CheckResult::critical(format!("{ip}:{port}: banner '{b}' does not contain '{expect}'"))
                        .with_metric("response", ms, "ms");
                }
                let status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));
                CheckResult::new(status, format!("{ip}:{port}: {b} in {ms:.0} ms")).with_metric("response", ms, "ms")
            }
        }
    }
}
