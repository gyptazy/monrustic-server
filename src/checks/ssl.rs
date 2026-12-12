use async_trait::async_trait;

use super::{
    conn::{self, tcp_connect, tls_handshake},
    resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status,
};

/// Validates the lifetime (and optionally the trust chain) of a TLS certificate.
pub struct SslCertificate;

/// First CN of a distinguished name; falls back to the raw value for string
/// types `as_str` does not handle (e.g. T61String) and to the full DN.
fn common_name(name: &x509_parser::x509::X509Name) -> String {
    name.iter_common_name()
        .next()
        .map(|cn| cn.as_str().map(str::to_string).unwrap_or_else(|_| String::from_utf8_lossy(cn.attr_value().data).into_owned()))
        .unwrap_or_else(|| name.to_string())
}

#[async_trait]
impl CheckPlugin for SslCertificate {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "ssl_certificate".into(),
            name: "SSL Certificate".into(),
            description: "Connects via TLS and validates the remaining lifetime of the server certificate.".into(),
            kind: "builtin",
            params: vec![
                ParamSpec::number("port", "Port", 443.0, ""),
                ParamSpec::string("sni", "Server name (SNI)", "", "Optional. Defaults to the host address."),
                ParamSpec::number("warn_days", "Warning (days left)", 30.0, ""),
                ParamSpec::number("crit_days", "Critical (days left)", 14.0, ""),
                ParamSpec::boolean("verify_chain", "Verify chain & hostname", true, "Untrusted chains or name mismatches become CRITICAL."),
                ParamSpec::ip_version(),
            ],
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let ip = match resolve(ctx.address, ctx.ip_pref()).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };
        let port = ctx.num("port").unwrap_or(443.0) as u16;
        let sni = conn::sni_for(ctx);
        let tcp = match tcp_connect(ip, port, ctx.timeout).await {
            Ok(s) => s,
            Err(e) => return CheckResult::critical(e),
        };
        let (_tls, info) = match tls_handshake(Box::new(tcp), &sni, ctx.timeout).await {
            Ok(t) => t,
            Err(e) => return CheckResult::critical(format!("{ip}:{port}: {e}")),
        };
        let Some(der) = info.cert_der.as_ref() else {
            return CheckResult::critical("server presented no certificate");
        };
        let (_, cert) = match x509_parser::parse_x509_certificate(der) {
            Ok(c) => c,
            Err(e) => return CheckResult::unknown(format!("cannot parse certificate: {e}")),
        };

        let now = chrono::Utc::now().timestamp();
        let not_after = cert.validity().not_after.timestamp();
        let not_before = cert.validity().not_before.timestamp();
        let days_left = (not_after - now) as f64 / 86400.0;
        let expires = chrono::DateTime::from_timestamp(not_after, 0)
            .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_default();
        let subject = common_name(cert.subject());
        let issuer = common_name(cert.issuer());

        let warn = ctx.num("warn_days").unwrap_or(30.0);
        let crit = ctx.num("crit_days").unwrap_or(14.0);
        let (mut status, mut msg) = if days_left < 0.0 {
            (Status::Critical, format!("certificate '{subject}' EXPIRED {:.0} days ago ({expires})", -days_left))
        } else if not_before > now {
            (Status::Critical, format!("certificate '{subject}' not valid before {}", cert.validity().not_before))
        } else {
            let st = if days_left < crit {
                Status::Critical
            } else if days_left < warn {
                Status::Warning
            } else {
                Status::Ok
            };
            (st, format!("certificate '{subject}' valid for {days_left:.0} more days (until {expires})"))
        };
        msg.push_str(&format!(", issuer '{issuer}'"));

        if let Some(err) = &info.verify_error {
            // Expiry is already reported above, avoid a duplicate verdict.
            if !err.to_lowercase().contains("expired") {
                msg.push_str(&format!(" - verification failed: {err}"));
                if ctx.bool("verify_chain") {
                    status = Status::Critical;
                }
            }
        }

        CheckResult::new(status, msg).with_metric("days_left", days_left, "d")
    }
}
