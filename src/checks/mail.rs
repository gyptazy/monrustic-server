//! SMTP, IMAP and POP3 checks (plain, STARTTLS or implicit TLS).

use std::{net::IpAddr, time::Instant};

use async_trait::async_trait;

use super::{
    conn::{self, Conn},
    resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum TlsMode {
    None,
    StartTls,
    Implicit,
}

fn tls_mode(ctx: &CheckContext<'_>) -> TlsMode {
    match ctx.str("tls").as_str() {
        "none" => TlsMode::None,
        "tls" => TlsMode::Implicit,
        _ => TlsMode::StartTls,
    }
}

async fn open(ctx: &CheckContext<'_>, plain_port: u16, tls_port: u16) -> Result<(Conn, IpAddr, u16), CheckResult> {
    let ip = resolve(ctx.address, ctx.ip_pref()).await.map_err(CheckResult::unknown)?;
    let mode = tls_mode(ctx);
    let port = conn::port_or(ctx, if mode == TlsMode::Implicit { tls_port } else { plain_port });
    let c = if mode == TlsMode::Implicit {
        Conn::connect_tls(ip, port, &conn::sni_for(ctx), ctx.timeout).await
    } else {
        Conn::connect(ip, port, ctx.timeout).await
    };
    c.map(|c| (c, ip, port)).map_err(CheckResult::critical)
}

fn mail_params(credentials: bool) -> Vec<ParamSpec> {
    let mut p = vec![
        conn::tls_mode_param(),
        ParamSpec::number("port", "Port", 0.0, "0 = protocol default for the selected TLS mode."),
        conn::verify_tls_param(),
        ParamSpec::string("sni", "Server name (SNI)", "", "Optional. Defaults to the host address."),
    ];
    if credentials {
        p.push(ParamSpec::string("username", "Username", "", "Optional. When set, a login is performed."));
        p.push(ParamSpec::password("password", "Password", ""));
    }
    p.push(ParamSpec::ip_version());
    p.extend(conn::response_params(1000.0, 5000.0));
    p
}

/// Builds the final result from the elapsed time, TLS state and a summary.
fn finish(ctx: &CheckContext<'_>, c: &Conn, started: Instant, summary: String) -> CheckResult {
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    let (status, note) = conn::evaluate(ctx, ms, c.tls.as_ref());
    let mut msg = summary;
    if let Some(t) = &c.tls {
        msg.push_str(&format!(" [{}]", t.summary()));
    }
    msg.push_str(&format!(" in {ms:.0} ms"));
    if let Some(n) = note {
        msg.push_str(&format!(" - {n}"));
    }
    let mut r = CheckResult::new(status, msg).with_metric("response", ms, "ms");
    if let Some(d) = c.tls.as_ref().and_then(|t| t.days_left()) {
        r = r.with_metric("cert_days", d, "d");
    }
    r
}

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return CheckResult::critical(e),
        }
    };
}

// ---------------------------------------------------------------------------
// SMTP
// ---------------------------------------------------------------------------

pub struct Smtp;

/// Reads a (possibly multi-line) SMTP reply and returns (code, lines).
async fn smtp_reply(c: &mut Conn) -> Result<(u16, Vec<String>), String> {
    let mut lines = Vec::new();
    loop {
        let line = c.read_line().await?;
        let code = line.get(..3).and_then(|s| s.parse::<u16>().ok()).ok_or_else(|| format!("invalid SMTP reply '{line}'"))?;
        let more = line.as_bytes().get(3) == Some(&b'-');
        lines.push(line.get(4..).unwrap_or("").to_string());
        if !more {
            return Ok((code, lines));
        }
    }
}

#[async_trait]
impl CheckPlugin for Smtp {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "smtp".into(),
            name: "SMTP".into(),
            description: "Connects to a mail server, checks the greeting, EHLO and optionally STARTTLS.".into(),
            kind: "builtin",
            params: {
                let mut p = mail_params(false);
                p.insert(4, ParamSpec::string("helo", "EHLO name", "monrustic.local", "Name announced in EHLO."));
                p
            },
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        if let Some(r) = reject_newlines(ctx) {
            return r;
        }
        let started = Instant::now();
        let (mut c, ip, port) = match open(ctx, 25, 465).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let (code, greeting) = tri!(smtp_reply(&mut c).await);
        if code != 220 {
            return CheckResult::critical(format!("{ip}:{port}: unexpected greeting {code} {}", greeting.join(" ")));
        }
        let helo = match ctx.str("helo") {
            h if h.is_empty() => "monrustic.local".to_string(),
            h => h,
        };
        tri!(c.write_line(&format!("EHLO {helo}")).await);
        let (code, caps) = tri!(smtp_reply(&mut c).await);
        if code != 250 {
            return CheckResult::critical(format!("EHLO rejected: {code} {}", caps.join(" ")));
        }
        if tls_mode(ctx) == TlsMode::StartTls {
            if !caps.iter().any(|l| l.to_uppercase().starts_with("STARTTLS")) {
                return CheckResult::critical(format!("{ip}:{port}: server does not offer STARTTLS"));
            }
            tri!(c.write_line("STARTTLS").await);
            let (code, text) = tri!(smtp_reply(&mut c).await);
            if code != 220 {
                return CheckResult::critical(format!("STARTTLS rejected: {code} {}", text.join(" ")));
            }
            c = tri!(c.start_tls(&conn::sni_for(ctx)).await);
            tri!(c.write_line(&format!("EHLO {helo}")).await);
            let (code, text) = tri!(smtp_reply(&mut c).await);
            if code != 250 {
                return CheckResult::critical(format!("EHLO after STARTTLS rejected: {code} {}", text.join(" ")));
            }
        }
        let _ = c.write_line("QUIT").await;
        finish(ctx, &c, started, format!("{ip}:{port}: 220 {}", greeting.first().cloned().unwrap_or_default()))
    }
}

// ---------------------------------------------------------------------------
// IMAP
// ---------------------------------------------------------------------------

pub struct Imap;

/// Reads lines until the tagged response for `tag` and returns its status line.
async fn imap_tagged(c: &mut Conn, tag: &str) -> Result<String, String> {
    for _ in 0..1000 {
        let line = c.read_line().await?;
        if let Some(rest) = line.strip_prefix(&format!("{tag} ")) {
            return Ok(rest.to_string());
        }
    }
    Err("too many untagged responses".into())
}

fn imap_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[async_trait]
impl CheckPlugin for Imap {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "imap".into(),
            name: "IMAP".into(),
            description: "Checks an IMAP server greeting, STARTTLS and optionally a login.".into(),
            kind: "builtin",
            params: mail_params(true),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        if let Some(r) = reject_newlines(ctx) {
            return r;
        }
        let started = Instant::now();
        let (mut c, ip, port) = match open(ctx, 143, 993).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let greeting = tri!(c.read_line().await);
        if !(greeting.starts_with("* OK") || greeting.starts_with("* PREAUTH")) {
            return CheckResult::critical(format!("{ip}:{port}: unexpected greeting '{greeting}'"));
        }
        if tls_mode(ctx) == TlsMode::StartTls {
            tri!(c.write_line("a1 STARTTLS").await);
            let resp = tri!(imap_tagged(&mut c, "a1").await);
            if !resp.starts_with("OK") {
                return CheckResult::critical(format!("{ip}:{port}: STARTTLS failed: {resp}"));
            }
            c = tri!(c.start_tls(&conn::sni_for(ctx)).await);
        }
        let user = ctx.str("username");
        let mut summary = format!("{ip}:{port}: {}", greeting.trim_start_matches("* "));
        if !user.is_empty() {
            tri!(c.write_line(&format!("a2 LOGIN {} {}", imap_quote(&user), imap_quote(&ctx.str("password")))).await);
            let resp = tri!(imap_tagged(&mut c, "a2").await);
            if !resp.starts_with("OK") {
                return CheckResult::critical(format!("{ip}:{port}: login as '{user}' failed: {resp}"));
            }
            summary.push_str(&format!(", login as '{user}' OK"));
        }
        let _ = c.write_line("a3 LOGOUT").await;
        finish(ctx, &c, started, summary)
    }
}

// ---------------------------------------------------------------------------
// POP3
// ---------------------------------------------------------------------------

pub struct Pop3;

async fn pop_cmd(c: &mut Conn, cmd: &str) -> Result<String, String> {
    c.write_line(cmd).await?;
    c.read_line().await
}

#[async_trait]
impl CheckPlugin for Pop3 {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "pop3".into(),
            name: "POP3".into(),
            description: "Checks a POP3 server greeting, STLS and optionally a login.".into(),
            kind: "builtin",
            params: mail_params(true),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        if let Some(r) = reject_newlines(ctx) {
            return r;
        }
        let started = Instant::now();
        let (mut c, ip, port) = match open(ctx, 110, 995).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let greeting = tri!(c.read_line().await);
        if !greeting.starts_with("+OK") {
            return CheckResult::critical(format!("{ip}:{port}: unexpected greeting '{greeting}'"));
        }
        if tls_mode(ctx) == TlsMode::StartTls {
            let resp = tri!(pop_cmd(&mut c, "STLS").await);
            if !resp.starts_with("+OK") {
                return CheckResult::critical(format!("{ip}:{port}: STLS failed: {resp}"));
            }
            c = tri!(c.start_tls(&conn::sni_for(ctx)).await);
        }
        let user = ctx.str("username");
        let mut summary = format!("{ip}:{port}: {greeting}");
        if !user.is_empty() {
            let resp = tri!(pop_cmd(&mut c, &format!("USER {user}")).await);
            let resp = if resp.starts_with("+OK") {
                tri!(pop_cmd(&mut c, &format!("PASS {}", ctx.str("password"))).await)
            } else {
                resp
            };
            if !resp.starts_with("+OK") {
                return CheckResult::critical(format!("{ip}:{port}: login as '{user}' failed: {resp}"));
            }
            summary.push_str(&format!(", login as '{user}' OK"));
        }
        let _ = c.write_line("QUIT").await;
        finish(ctx, &c, started, summary)
    }
}

/// Mail credentials must never contain line breaks (protocol injection).
fn reject_newlines(ctx: &CheckContext<'_>) -> Option<CheckResult> {
    ["username", "password", "helo"]
        .iter()
        .any(|k| ctx.str(k).contains(['\r', '\n']))
        .then(|| CheckResult::new(Status::Unknown, "parameters must not contain line breaks"))
}
