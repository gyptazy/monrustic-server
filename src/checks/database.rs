//! MySQL/MariaDB and PostgreSQL checks.
//!
//! Without credentials a protocol level probe is performed (server greeting /
//! startup handshake), which proves the database answers without needing an
//! account. With credentials a real login is done, the server version is read
//! and an optional query is executed.

use std::{net::IpAddr, time::Instant};

use async_trait::async_trait;
use sqlx::{pool::PoolOptions, ConnectOptions};

use super::{
    clean_address,
    conn::{self, Conn},
    resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status,
};

fn db_params(port: f64, ssl_modes: &[&str], default_ssl: &str, default_db: &str) -> Vec<ParamSpec> {
    let mut p = vec![
        ParamSpec::number("port", "Port", port, ""),
        ParamSpec::string("username", "Username", "", "Optional. Without credentials only the protocol handshake is checked."),
        ParamSpec::password("password", "Password", ""),
        ParamSpec::string("database", "Database", default_db, "Database to connect to when logging in."),
        ParamSpec::string("query", "Query", "", "Optional query that must succeed after login, e.g. SELECT 1."),
        ParamSpec::select("ssl_mode", "TLS mode", ssl_modes, default_ssl, "Only used when logging in. verify modes need the host address to be a DNS name."),
        ParamSpec::ip_version(),
    ];
    p.extend(conn::response_params(1000.0, 5000.0));
    p
}

fn timed(ctx: &CheckContext<'_>, started: Instant, msg: String) -> CheckResult {
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    let status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));
    CheckResult::new(status, format!("{msg} in {ms:.0} ms")).with_metric("response", ms, "ms")
}

/// Host passed to sqlx: the resolved IP (honours the IP version), or the DNS
/// name when the TLS mode verifies the server identity.
fn sqlx_host(ctx: &CheckContext<'_>, ip: IpAddr) -> String {
    if ctx.str("ssl_mode").starts_with("verify") {
        clean_address(ctx.address).to_string()
    } else {
        ip.to_string()
    }
}

/// Logs in, reads the server version and runs the optional query. A macro
/// because sqlx's executor bounds are impractical to express generically.
/// A single-connection pool is used since `&Pool` executors avoid a
/// higher-ranked lifetime issue of `&mut Connection` inside boxed futures.
macro_rules! login_check {
    ($ctx:expr, $connect:expr, $version_sql:expr, $target:expr, $started:expr) => {{
        let ctx = $ctx;
        let target = $target;
        let user = ctx.str("username");
        let c = match tokio::time::timeout(ctx.timeout, $connect).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return CheckResult::critical(format!("{target}: login as '{user}' failed: {e}")),
            Err(_) => return CheckResult::critical(format!("{target}: login timed out")),
        };
        let version: String = match sqlx::query_scalar($version_sql).fetch_one(&c).await {
            Ok(v) => v,
            Err(e) => return CheckResult::critical(format!("{target}: reading server version failed: {e}")),
        };
        let mut msg = format!("{target}: logged in as '{user}', version {version}");
        let query = ctx.str("query");
        if !query.is_empty() {
            match sqlx::raw_sql(&query).fetch_all(&c).await {
                Ok(rows) => msg.push_str(&format!(", query returned {} row(s)", rows.len())),
                Err(e) => return CheckResult::critical(format!("{target}: query failed: {e}")),
            }
        }
        c.close().await;
        timed(ctx, $started, msg)
    }};
}

// ---------------------------------------------------------------------------
// MySQL / MariaDB
// ---------------------------------------------------------------------------

pub struct MySql;

/// Reads the initial handshake packet: Ok(version) or Err((code, message)).
async fn mysql_greeting(c: &mut Conn) -> Result<Result<String, (u16, String)>, String> {
    let header = c.read_exact(4).await?;
    let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    if len == 0 || len > 64 * 1024 {
        return Err(format!("invalid handshake packet length {len}"));
    }
    let payload = c.read_exact(len).await?;
    match payload[0] {
        0xff if payload.len() >= 3 => {
            let code = u16::from_le_bytes([payload[1], payload[2]]);
            let mut msg = &payload[3..];
            if msg.first() == Some(&b'#') && msg.len() > 6 {
                msg = &msg[6..];
            }
            Ok(Err((code, String::from_utf8_lossy(msg).into_owned())))
        }
        10 => {
            let end = payload[1..].iter().position(|b| *b == 0).map(|p| p + 1).unwrap_or(payload.len());
            Ok(Ok(String::from_utf8_lossy(&payload[1..end]).into_owned()))
        }
        v => Err(format!("unsupported protocol version {v}")),
    }
}

#[async_trait]
impl CheckPlugin for MySql {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "mysql".into(),
            name: "MySQL / MariaDB".into(),
            description: "Checks a MySQL or MariaDB server: handshake without credentials, or login, version and an optional query.".into(),
            kind: "builtin",
            params: db_params(3306.0, &["preferred", "disabled", "required", "verify_ca", "verify_identity"], "preferred", ""),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let ip = match resolve(ctx.address, ctx.ip_pref()).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };
        let port = conn::port_or(ctx, 3306);
        let target = format!("{ip}:{port}");
        let started = Instant::now();
        let user = ctx.str("username");

        if user.is_empty() {
            let mut c = match Conn::connect(ip, port, ctx.timeout).await {
                Ok(c) => c,
                Err(e) => return CheckResult::critical(e),
            };
            return match mysql_greeting(&mut c).await {
                Ok(Ok(version)) => timed(ctx, started, format!("{target}: MySQL protocol handshake OK, version {version}")),
                // 1040 too many connections, 1129 host blocked, 1203 user limit
                Ok(Err((code @ (1040 | 1129 | 1203), msg))) => CheckResult::critical(format!("{target}: error {code}: {msg}")),
                Ok(Err((code, msg))) => {
                    let mut r = timed(ctx, started, format!("{target}: server answers but refuses this host (error {code}: {msg})"));
                    r.status = r.status.max(Status::Warning);
                    r
                }
                Err(e) => CheckResult::critical(format!("{target}: {e}")),
            };
        }

        use sqlx::mysql::{MySqlConnectOptions, MySqlSslMode};
        let ssl = match ctx.str("ssl_mode").as_str() {
            "disabled" => MySqlSslMode::Disabled,
            "required" => MySqlSslMode::Required,
            "verify_ca" => MySqlSslMode::VerifyCa,
            "verify_identity" => MySqlSslMode::VerifyIdentity,
            _ => MySqlSslMode::Preferred,
        };
        let mut opts = MySqlConnectOptions::new()
            .host(&sqlx_host(ctx, ip))
            .port(port)
            .username(&user)
            .ssl_mode(ssl)
            .disable_statement_logging();
        let password = ctx.str("password");
        if !password.is_empty() {
            opts = opts.password(&password);
        }
        let db = ctx.str("database");
        if !db.is_empty() {
            opts = opts.database(&db);
        }
        login_check!(ctx, PoolOptions::<sqlx::MySql>::new().max_connections(1).acquire_timeout(ctx.timeout).connect_with(opts), "SELECT VERSION()", target, started)
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL
// ---------------------------------------------------------------------------

pub struct Postgres;

/// Parses the fields of an ErrorResponse: (sqlstate, message).
fn pg_error(payload: &[u8]) -> (String, String) {
    let (mut code, mut msg) = (String::new(), String::new());
    let mut rest = payload;
    while let Some((&kind, tail)) = rest.split_first() {
        if kind == 0 {
            break;
        }
        let end = tail.iter().position(|b| *b == 0).unwrap_or(tail.len());
        let value = String::from_utf8_lossy(&tail[..end]).into_owned();
        match kind {
            b'C' => code = value,
            b'M' => msg = value,
            _ => {}
        }
        rest = tail.get(end + 1..).unwrap_or(&[]);
    }
    (code, msg)
}

/// Sends a startup message and interprets the first answer.
async fn pg_probe(c: &mut Conn) -> Result<Result<String, (String, String)>, String> {
    let mut body = vec![0u8, 3, 0, 0]; // protocol 3.0
    for (k, v) in [("user", "monrustic"), ("database", "monrustic"), ("application_name", "monrustic")] {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut msg = ((body.len() + 4) as u32).to_be_bytes().to_vec();
    msg.extend_from_slice(&body);
    c.write_all(&msg).await?;

    let head = c.read_exact(5).await?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if !(4..=64 * 1024).contains(&len) {
        return Err(format!("invalid response length {len}"));
    }
    let payload = c.read_exact(len - 4).await?;
    match head[0] {
        b'R' => {
            let method = payload.get(..4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(99);
            let name = match method {
                0 => "trust",
                3 => "password",
                5 => "md5",
                10 => "SCRAM",
                _ => "other",
            };
            Ok(Ok(format!("server requests {name} authentication")))
        }
        b'E' => Ok(Err(pg_error(&payload))),
        t => Err(format!("unexpected message type '{}'", t as char)),
    }
}

#[async_trait]
impl CheckPlugin for Postgres {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "postgresql".into(),
            name: "PostgreSQL".into(),
            description: "Checks a PostgreSQL server: startup handshake without credentials, or login, version and an optional query.".into(),
            kind: "builtin",
            params: db_params(5432.0, &["prefer", "disable", "require", "verify-ca", "verify-full"], "prefer", "postgres"),
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let ip = match resolve(ctx.address, ctx.ip_pref()).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };
        let port = conn::port_or(ctx, 5432);
        let target = format!("{ip}:{port}");
        let started = Instant::now();
        let user = ctx.str("username");

        if user.is_empty() {
            let mut c = match Conn::connect(ip, port, ctx.timeout).await {
                Ok(c) => c,
                Err(e) => return CheckResult::critical(e),
            };
            return match pg_probe(&mut c).await {
                Ok(Ok(info)) => timed(ctx, started, format!("{target}: PostgreSQL protocol handshake OK, {info}")),
                // starting up / shutting down / too many connections
                Ok(Err((code, msg))) if matches!(code.as_str(), "57P01" | "57P02" | "57P03" | "53300") => {
                    CheckResult::critical(format!("{target}: {msg} ({code})"))
                }
                // Any other error (unknown role, pg_hba) still proves the server works.
                Ok(Err((code, msg))) => timed(ctx, started, format!("{target}: PostgreSQL answers ({msg}, {code})")),
                Err(e) => CheckResult::critical(format!("{target}: {e}")),
            };
        }

        use sqlx::postgres::{PgConnectOptions, PgSslMode};
        let ssl = match ctx.str("ssl_mode").as_str() {
            "disable" => PgSslMode::Disable,
            "require" => PgSslMode::Require,
            "verify-ca" => PgSslMode::VerifyCa,
            "verify-full" => PgSslMode::VerifyFull,
            _ => PgSslMode::Prefer,
        };
        let mut opts = PgConnectOptions::new()
            .host(&sqlx_host(ctx, ip))
            .port(port)
            .username(&user)
            .ssl_mode(ssl)
            .application_name("monrustic")
            .disable_statement_logging();
        let password = ctx.str("password");
        if !password.is_empty() {
            opts = opts.password(&password);
        }
        let db = ctx.str("database");
        if !db.is_empty() {
            opts = opts.database(&db);
        }
        login_check!(ctx, PoolOptions::<sqlx::Postgres>::new().max_connections(1).acquire_timeout(ctx.timeout).connect_with(opts), "SHOW server_version", target, started)
    }
}

#[cfg(test)]
mod tests {
    use super::pg_error;

    #[test]
    fn parses_pg_error() {
        let p = b"SFATAL\0C28000\0Mno pg_hba.conf entry\0\0";
        assert_eq!(pg_error(p), ("28000".to_string(), "no pg_hba.conf entry".to_string()));
    }
}
