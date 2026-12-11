use std::{
    net::{IpAddr, SocketAddr},
    time::Instant,
};

use async_trait::async_trait;

use super::{clean_address, resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

const MAX_BODY: usize = 2 * 1024 * 1024;

/// HTTP / HTTPS check.
pub struct Web;

/// Parses "200-399", "200,301,302" or combinations thereof.
fn status_matches(spec: &str, code: u16) -> bool {
    let spec = spec.trim();
    if spec.is_empty() {
        return (200..400).contains(&code);
    }
    spec.split(',').map(str::trim).filter(|p| !p.is_empty()).any(|part| match part.split_once('-') {
        Some((a, b)) => match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
            (Ok(a), Ok(b)) => (a..=b).contains(&code),
            _ => false,
        },
        None => part.parse::<u16>().map(|c| c == code).unwrap_or(false),
    })
}

#[async_trait]
impl CheckPlugin for Web {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "web".into(),
            name: "Web".into(),
            description: "Performs an HTTP or HTTPS request and validates status code, content and response time.".into(),
            kind: "builtin",
            params: vec![
                ParamSpec::select("scheme", "Protocol", &["https", "http"], "https", ""),
                ParamSpec::number("port", "Port", 0.0, "0 = default port of the protocol."),
                ParamSpec::string("path", "Path", "/", "Request path including query string."),
                ParamSpec::string("vhost", "Virtual host", "", "Optional Host header / SNI name. The request is still sent to the host's address."),
                ParamSpec::select("method", "Method", &["GET", "HEAD"], "GET", ""),
                ParamSpec::string("expect_status", "Expected status", "200-399", "e.g. 200, 200-299 or 200,301,302"),
                ParamSpec::string("expect_content", "Expected content", "", "Optional text that must appear in the response body."),
                ParamSpec::boolean("verify_tls", "Verify TLS certificate", true, ""),
                ParamSpec::boolean("follow_redirects", "Follow redirects", true, ""),
                ParamSpec::ip_version(),
                ParamSpec::number("warn_ms", "Warning response (ms)", 1000.0, "0 disables."),
                ParamSpec::number("crit_ms", "Critical response (ms)", 5000.0, "0 disables."),
            ],
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let scheme = if ctx.str("scheme") == "http" { "http" } else { "https" };
        let default_port = if scheme == "https" { 443 } else { 80 };
        let port = match ctx.num("port").unwrap_or(0.0) as u16 {
            0 => default_port,
            p => p,
        };
        let address = clean_address(ctx.address);
        let vhost = ctx.str("vhost");
        let ip = match resolve(address, ctx.ip_pref()).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };

        // Name that goes into the URL (Host header / SNI). If it is a DNS name we
        // pin it to the resolved IP so the selected IP version is honoured.
        let url_host = if vhost.is_empty() { address.to_string() } else { vhost.clone() };
        let url_host_fmt = match url_host.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            _ => url_host.clone(),
        };
        let mut path = ctx.str("path");
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        let port_part = if port == default_port { String::new() } else { format!(":{port}") };
        let url = format!("{scheme}://{url_host_fmt}{port_part}{path}");

        let mut builder = reqwest::Client::builder()
            .timeout(ctx.timeout)
            .user_agent(concat!("Monrustic/", env!("CARGO_PKG_VERSION")))
            .danger_accept_invalid_certs(!ctx.bool("verify_tls"))
            .redirect(if ctx.bool("follow_redirects") {
                reqwest::redirect::Policy::limited(10)
            } else {
                reqwest::redirect::Policy::none()
            });
        if url_host.parse::<IpAddr>().is_err() {
            builder = builder.resolve(&url_host, SocketAddr::new(ip, port));
        }
        let client = match builder.build() {
            Ok(c) => c,
            Err(e) => return CheckResult::unknown(format!("building HTTP client: {e}")),
        };

        let method = if ctx.str("method") == "HEAD" { reqwest::Method::HEAD } else { reqwest::Method::GET };
        let started = Instant::now();
        let resp = match client.request(method, &url).send().await {
            Ok(r) => r,
            Err(e) => {
                let mut msg = e.to_string();
                let mut src = std::error::Error::source(&e);
                while let Some(s) = src {
                    msg.push_str(": ");
                    msg.push_str(&s.to_string());
                    src = s.source();
                }
                return CheckResult::critical(format!("{url} ({ip}): {msg}"));
            }
        };
        let code = resp.status().as_u16();

        let expect_content = ctx.str("expect_content");
        let mut body_len = 0usize;
        let mut content_ok = true;
        if !expect_content.is_empty() {
            let mut body = Vec::new();
            let mut resp = resp;
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        body.extend_from_slice(&chunk);
                        if body.len() >= MAX_BODY {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => return CheckResult::critical(format!("{url}: error reading body: {e}")),
                }
            }
            body_len = body.len();
            content_ok = String::from_utf8_lossy(&body).contains(&expect_content);
        }
        let ms = started.elapsed().as_secs_f64() * 1000.0;

        let mut status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));
        let mut problems = Vec::new();
        if !status_matches(&ctx.str("expect_status"), code) {
            status = Status::Critical;
            problems.push(format!("unexpected status (expected {})", ctx.str("expect_status")));
        }
        if !content_ok {
            status = Status::Critical;
            problems.push(format!("content '{expect_content}' not found"));
        }
        let mut msg = format!("{url} ({ip}): HTTP {code} in {ms:.0} ms");
        if body_len > 0 {
            msg.push_str(&format!(", {body_len} bytes"));
        }
        if !problems.is_empty() {
            msg.push_str(" - ");
            msg.push_str(&problems.join(", "));
        }
        CheckResult::new(status, msg).with_metric("response", ms, "ms").with_metric("status_code", code as f64, "")
    }
}

#[cfg(test)]
mod tests {
    use super::status_matches;

    #[test]
    fn status_spec() {
        assert!(status_matches("200-399", 302));
        assert!(!status_matches("200-299", 302));
        assert!(status_matches("200,301, 302", 301));
        assert!(status_matches("", 204));
        assert!(!status_matches("", 404));
        assert!(status_matches("404", 404));
    }
}
