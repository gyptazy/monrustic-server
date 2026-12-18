//! Alerts for host and service state changes: email (local sendmail or an SMTP relay)
//! and webhooks (Slack, Discord, Microsoft Teams, generic JSON).

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use lettre::{
    message::{header::ContentType, Mailbox},
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
    },
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::{
    db::{now, Db},
    settings::{load_json, save_json},
};

const KEY: &str = "alerting";
pub const SECRET_MASK: &str = "********";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Events {
    /// Services turning CRITICAL or UNKNOWN.
    pub service_problems: bool,
    pub service_warnings: bool,
    pub service_recoveries: bool,
    pub host_down: bool,
    pub host_unreachable: bool,
    pub host_recoveries: bool,
    /// Tell the channels when someone acknowledges a problem.
    pub acknowledgements: bool,
    /// No service alerts while their host is DOWN or UNREACHABLE (the host alert covers it).
    pub suppress_services_of_down_hosts: bool,
    /// Minimum consecutive failed checks before the first notification is sent. Default: 3.
    #[serde(default = "default_notify_after_checks")]
    pub notify_after_checks: u32,
}

impl Default for Events {
    fn default() -> Self {
        Self {
            service_problems: true,
            service_warnings: true,
            service_recoveries: true,
            host_down: true,
            host_unreachable: false,
            host_recoveries: true,
            acknowledgements: true,
            suppress_services_of_down_hosts: true,
            notify_after_checks: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EmailSettings {
    pub enabled: bool,
    /// "sendmail" (local, default) or "smtp" (remote relay).
    pub transport: String,
    pub from: String,
    pub recipients: Vec<String>,
    /// Also send to every enabled user with an email address.
    pub notify_users: bool,
    pub smtp_host: String,
    pub smtp_port: u16,
    /// "starttls", "tls" or "none".
    pub smtp_security: String,
    pub smtp_username: String,
    pub smtp_password: String,
    pub smtp_verify_tls: bool,
}

impl Default for EmailSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            transport: "sendmail".into(),
            from: format!("monrustic@{}", local_hostname()),
            recipients: Vec::new(),
            notify_users: false,
            smtp_host: String::new(),
            smtp_port: 587,
            smtp_security: "starttls".into(),
            smtp_username: String::new(),
            smtp_password: String::new(),
            smtp_verify_tls: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Webhook {
    pub id: String,
    pub name: String,
    /// "slack", "discord", "teams" or "generic".
    pub kind: String,
    pub url: String,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

fn default_notify_after_checks() -> u32 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertSettings {
    pub enabled: bool,
    /// Base URL of the web interface for links in alerts, e.g. https://monitoring.example.com
    pub base_url: String,
    pub events: Events,
    pub email: EmailSettings,
    pub webhooks: Vec<Webhook>,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self { enabled: true, base_url: String::new(), events: Events::default(), email: EmailSettings::default(), webhooks: Vec::new() }
    }
}

fn local_hostname() -> String {
    std::fs::read_to_string("/etc/hostname").ok().map(|h| h.trim().to_string()).filter(|h| !h.is_empty()).unwrap_or_else(|| "localhost".into())
}

/// Webhook URLs contain their secret token, so only scheme and host are shown.
fn mask_url(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) => format!("{}://{}/{SECRET_MASK}", u.scheme(), u.host_str().unwrap_or("")),
        Err(_) => SECRET_MASK.into(),
    }
}

/// Accepts local@domain without requiring a dot, so local addresses like root@localhost work
/// with sendmail; header-breaking characters are rejected.
fn valid_mail_address(e: &str) -> bool {
    e.len() <= 254
        && !e.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | ';' | '"'))
        && e.rsplit_once('@').is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty() && !domain.contains('@'))
}

impl AlertSettings {
    pub fn masked(&self) -> AlertSettings {
        let mut s = self.clone();
        if !s.email.smtp_password.is_empty() {
            s.email.smtp_password = SECRET_MASK.into();
        }
        for w in &mut s.webhooks {
            w.url = mask_url(&w.url);
        }
        s
    }

    /// Puts back secrets the client sent masked.
    pub fn restore_secrets(&mut self, stored: &AlertSettings) {
        if self.email.smtp_password == SECRET_MASK {
            self.email.smtp_password = stored.email.smtp_password.clone();
        }
        for w in &mut self.webhooks {
            if let Some(old) = stored.webhooks.iter().find(|o| o.id == w.id) {
                if w.url == mask_url(&old.url) {
                    w.url = old.url.clone();
                }
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let valid_email = |e: &str| valid_mail_address(e);
        let e = &self.email;
        if !matches!(e.transport.as_str(), "sendmail" | "smtp") {
            return Err("the email transport must be sendmail or smtp".into());
        }
        if e.enabled {
            if !valid_email(&e.from) {
                return Err(format!("'{}' is not a valid sender address", e.from));
            }
            if let Some(bad) = e.recipients.iter().find(|r| !valid_email(r)) {
                return Err(format!("'{bad}' is not a valid email address"));
            }
            if e.transport == "smtp" {
                if e.smtp_host.trim().is_empty() {
                    return Err("the SMTP relay host is required".into());
                }
                if e.smtp_port == 0 {
                    return Err("the SMTP port must be between 1 and 65535".into());
                }
                if !matches!(e.smtp_security.as_str(), "starttls" | "tls" | "none") {
                    return Err("SMTP security must be starttls, tls or none".into());
                }
            }
        }
        if !self.base_url.is_empty() && !(self.base_url.starts_with("https://") || self.base_url.starts_with("http://")) {
            return Err("the link URL must start with http:// or https://".into());
        }
        for w in &self.webhooks {
            if w.name.trim().is_empty() || w.name.len() > 64 {
                return Err("every webhook needs a name (max. 64 characters)".into());
            }
            if !matches!(w.kind.as_str(), "slack" | "discord" | "teams" | "generic") {
                return Err(format!("webhook '{}': unknown type '{}'", w.name, w.kind));
            }
            let url = reqwest::Url::parse(&w.url).map_err(|_| format!("webhook '{}': invalid URL", w.name))?;
            if url.scheme() != "https" {
                return Err(format!("webhook '{}': the URL must use https://", w.name));
            }
        }
        Ok(())
    }
}

/* ---------------------------------------------------------------------------
 * Events
 * ------------------------------------------------------------------------- */

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    /// "host" or "service"
    pub kind: &'static str,
    pub host_id: i64,
    pub host_name: String,
    pub host_address: String,
    pub service_id: Option<i64>,
    pub service_name: String,
    pub state: String,
    pub previous: String,
    pub message: String,
    pub ts: i64,
    /// Set for acknowledgement notifications; `message` then holds the comment.
    pub acknowledged_by: Option<String>,
    #[serde(skip)]
    pub test: bool,
}

impl Event {
    fn is_recovery(&self) -> bool {
        matches!(self.state.as_str(), "OK" | "UP")
    }

    fn headline(&self) -> String {
        let prefix = if self.test {
            "TEST"
        } else if self.acknowledged_by.is_some() {
            "ACKNOWLEDGED"
        } else if self.is_recovery() {
            "RECOVERY"
        } else {
            "PROBLEM"
        };
        match self.kind {
            "host" => format!("{prefix}: host {} is {}", self.host_name, self.state),
            _ => format!("{prefix}: {} / {} is {}", self.host_name, self.service_name, self.state),
        }
    }

    fn color(&self) -> u32 {
        match self.state.as_str() {
            "OK" | "UP" => 0x3ccf7a,
            "WARNING" => 0xf4c542,
            "CRITICAL" | "DOWN" => 0xf0524f,
            "UNKNOWN" | "UNREACHABLE" => 0xb38cf6,
            _ => 0x7d818b,
        }
    }

    fn link(&self, base: &str) -> Option<String> {
        let base = base.trim().trim_end_matches('/');
        if base.is_empty() {
            return None;
        }
        Some(match self.service_id {
            Some(id) => format!("{base}/#/services/{id}"),
            None => format!("{base}/#/hosts/{}", self.host_id),
        })
    }

    fn time(&self) -> String {
        chrono::DateTime::from_timestamp(self.ts, 0).map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string()).unwrap_or_default()
    }

    fn facts(&self) -> Vec<(&'static str, String)> {
        let mut f = vec![("Host", format!("{} ({})", self.host_name, self.host_address))];
        if self.kind == "service" {
            f.push(("Service", self.service_name.clone()));
        }
        f.push(("State", if self.previous.is_empty() { self.state.clone() } else { format!("{} (was {})", self.state, self.previous) }));
        f.push(("Time", self.time()));
        if let Some(by) = &self.acknowledged_by {
            f.push(("Ack by", by.clone()));
        }
        f
    }

    fn email_body(&self, base: &str) -> String {
        let mut body = String::new();
        for (k, v) in self.facts() {
            body.push_str(&format!("{:<9}{v}\n", format!("{k}:")));
        }
        if !self.message.is_empty() {
            let label = if self.acknowledged_by.is_some() { "Comment:" } else { "Info:" };
            body.push_str(&format!("{label:<9}{}\n", self.message));
        }
        if let Some(link) = self.link(base) {
            body.push_str(&format!("Link:    {link}\n"));
        }
        body.push_str("\n-- \nMonrustic monitoring\n");
        body
    }
}

/// Whether a service state change is worth an alert.
fn service_event_wanted(ev: &Events, previous: &str, state: &str) -> bool {
    let problem = |s: &str| matches!(s, "WARNING" | "CRITICAL" | "UNKNOWN");
    match state {
        "OK" => ev.service_recoveries && problem(previous),
        "WARNING" => ev.service_warnings,
        "CRITICAL" | "UNKNOWN" => ev.service_problems,
        _ => false,
    }
}

fn host_event_wanted(ev: &Events, previous: &str, state: &str) -> bool {
    match state {
        "DOWN" => ev.host_down,
        "UNREACHABLE" => ev.host_unreachable,
        "UP" => ev.host_recoveries && matches!(previous, "DOWN" | "UNREACHABLE"),
        _ => false,
    }
}

/* ---------------------------------------------------------------------------
 * Alerter
 * ------------------------------------------------------------------------- */

pub struct Alerter {
    db: Db,
    sendmail_path: PathBuf,
    settings: RwLock<AlertSettings>,
    queue: mpsc::Sender<Event>,
}

impl Alerter {
    /// Loads the settings, records the current host states and starts the delivery worker.
    pub fn start(db: Db, sendmail_path: PathBuf) -> Result<Arc<Alerter>> {
        let settings: AlertSettings = load_json(&db, KEY)?.unwrap_or_default();
        // Remember the host states at start-up so a restart does not alert about old problems.
        {
            let conn = db.conn();
            let states = crate::api::hosts::all_host_states(&conn).map_err(|e| anyhow!("{e:?}"))?;
            for (id, st) in states {
                conn.execute(
                    "INSERT INTO host_alert_state (host_id, state, since) VALUES (?1, ?2, ?3) ON CONFLICT(host_id) DO NOTHING",
                    params![id, st, now()],
                )?;
            }
        }
        let (tx, mut rx) = mpsc::channel::<Event>(1000);
        let alerter = Arc::new(Alerter { db, sendmail_path, settings: RwLock::new(settings), queue: tx });
        let worker = alerter.clone();
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                let settings = worker.settings();
                worker.deliver(&settings, &event).await;
            }
        });
        Ok(alerter)
    }

    pub fn settings(&self) -> AlertSettings {
        self.settings.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn save(&self, s: AlertSettings) -> Result<()> {
        save_json(&self.db, KEY, &s)?;
        *self.settings.write().unwrap_or_else(|e| e.into_inner()) = s;
        Ok(())
    }

    fn enqueue(&self, event: Event) {
        if let Err(e) = self.queue.try_send(event) {
            tracing::warn!("alert queue full, dropping alert: {e}");
        }
    }

    /// Called after a service changed its state: queues host and service alerts.
    pub fn service_changed(&self, service_id: i64, previous: &str, state: &str, message: &str) {
        let settings = self.settings();
        if let Err(e) = self.detect(&settings, service_id, previous, state, message) {
            tracing::error!("alerting: {e:#}");
        }
    }

    fn detect(&self, settings: &AlertSettings, service_id: i64, previous: &str, state: &str, message: &str) -> Result<()> {
        let conn = self.db.conn();
        let ts = now();
        // Host states (UP/DOWN/UNREACHABLE) follow from the services; compare with the last known ones.
        let states = crate::api::hosts::all_host_states(&conn).map_err(|e| anyhow!("{e:?}"))?;
        let mut host_events = Vec::new();
        for (host_id, st) in &states {
            let old: Option<String> =
                conn.query_row("SELECT state FROM host_alert_state WHERE host_id = ?1", params![host_id], |r| r.get(0)).ok();
            if old.as_deref() == Some(*st) {
                continue;
            }
            conn.execute(
                "INSERT INTO host_alert_state (host_id, state, since) VALUES (?1, ?2, ?3)
                 ON CONFLICT(host_id) DO UPDATE SET state = excluded.state, since = excluded.since",
                params![host_id, st, ts],
            )?;
            crate::handling::clear_stale_host_ack(&conn, *host_id, st)?;
            let old = old.unwrap_or_else(|| "PENDING".into());
            if host_event_wanted(&settings.events, &old, st) && !crate::handling::host_in_downtime(&conn, *host_id)? {
                host_events.push((*host_id, old, st.to_string()));
            }
        }
        let host_of_service: Option<(i64, String, String, String, bool)> = conn
            .query_row(
                "SELECT h.id, h.name, h.address, s.name, h.enabled AND s.enabled FROM services s JOIN hosts h ON h.id = s.host_id WHERE s.id = ?1",
                params![service_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .ok();
        for (host_id, old, st) in host_events {
            let (name, address): (String, String) =
                conn.query_row("SELECT name, address FROM hosts WHERE id = ?1", params![host_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
            self.enqueue(Event {
                kind: "host",
                host_id,
                host_name: name,
                host_address: address,
                service_id: None,
                service_name: String::new(),
                state: st,
                previous: old,
                message: String::new(),
                ts,
                acknowledged_by: None,
                test: false,
            });
        }
        let Some((host_id, host_name, host_address, service_name, enabled)) = host_of_service else { return Ok(()) };
        if !enabled {
            return Ok(());
        }
        crate::handling::clear_stale_service_ack(&conn, service_id, state)?;

        // Current alert tracking: consecutive failure count and whether a notification was sent.
        let existing: Option<(String, i64, bool)> = conn
            .query_row(
                "SELECT state, consecutive_failures, alerted FROM service_alert_state WHERE service_id = ?1",
                params![service_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, bool>(2)?)),
            )
            .ok();
        let was_alerted = existing.as_ref().map(|(_, _, a)| *a).unwrap_or(false);

        if state == "OK" || state == "PENDING" {
            conn.execute("DELETE FROM service_alert_state WHERE service_id = ?1", params![service_id])?;
            // Send a recovery only when a notification was previously sent for this problem.
            if !was_alerted || !settings.events.service_recoveries || state == "PENDING" {
                return Ok(());
            }
        } else {
            if !service_event_wanted(&settings.events, previous, state) {
                return Ok(());
            }
            let host_state = states.get(&host_id).copied().unwrap_or("PENDING");
            if settings.events.suppress_services_of_down_hosts && matches!(host_state, "DOWN" | "UNREACHABLE") {
                return Ok(());
            }
            // Planned work: no alert, and therefore no recovery alert later either.
            if crate::handling::service_in_downtime(&conn, service_id, host_id)? {
                return Ok(());
            }

            // Count consecutive failures. Same-state repeats keep incrementing; a state change
            // while already in a problem resets the count (new problem instance).
            let new_failures = match &existing {
                Some((prev_state, count, _)) if prev_state == state => count + 1,
                _ => 1,
            };
            let threshold = settings.events.notify_after_checks.max(1) as i64;
            // Alert when the threshold is first reached, or immediately when the state changes
            // while a notification was already sent (escalation / severity change).
            let state_escalated = previous != state && was_alerted;
            let should_alert = state_escalated || (new_failures >= threshold && !was_alerted);

            conn.execute(
                "INSERT INTO service_alert_state (service_id, state, consecutive_failures, alerted)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(service_id) DO UPDATE
                     SET state               = excluded.state,
                         consecutive_failures = excluded.consecutive_failures,
                         alerted             = excluded.alerted",
                params![service_id, state, new_failures, should_alert || was_alerted],
            )?;

            if !should_alert {
                return Ok(());
            }
        }

        self.enqueue(Event {
            kind: "service",
            host_id,
            host_name,
            host_address,
            service_id: Some(service_id),
            service_name,
            state: state.into(),
            previous: previous.into(),
            message: message.into(),
            ts,
            acknowledged_by: None,
            test: false,
        });
        Ok(())
    }

    /// Queues an acknowledgement notification for a host (`service_id` None) or service.
    pub fn acknowledged(&self, host_id: i64, service_id: Option<i64>, state: &str, author: &str, comment: &str) {
        let settings = self.settings();
        if !settings.events.acknowledgements {
            return;
        }
        let row: Option<(String, String, String)> = {
            let conn = self.db.conn();
            conn.query_row(
                "SELECT h.name, h.address, COALESCE((SELECT name FROM services WHERE id = ?2), '') FROM hosts h WHERE h.id = ?1",
                params![host_id, service_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok()
        };
        let Some((host_name, host_address, service_name)) = row else { return };
        self.enqueue(Event {
            kind: if service_id.is_some() { "service" } else { "host" },
            host_id,
            host_name,
            host_address,
            service_id,
            service_name,
            state: state.into(),
            previous: String::new(),
            message: comment.into(),
            ts: now(),
            acknowledged_by: Some(author.into()),
            test: false,
        });
    }

    fn log(&self, subject: &str, channel: &str, result: &Result<()>) {
        let error = result.as_ref().err().map(|e| format!("{e:#}")).unwrap_or_default();
        if let Err(e) = &result {
            tracing::warn!("alert '{subject}' via {channel} failed: {e:#}");
        }
        let conn = self.db.conn();
        let _ = conn.execute(
            "INSERT INTO alert_log (ts, subject, channel, ok, error) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now(), subject, channel, result.is_ok(), error],
        );
        let _ = conn.execute("DELETE FROM alert_log WHERE id <= (SELECT MAX(id) - 500 FROM alert_log)", []);
    }

    /// Sends an event to every enabled channel.
    async fn deliver(&self, s: &AlertSettings, event: &Event) {
        if !s.enabled {
            return;
        }
        let subject = event.headline();
        if s.email.enabled {
            match self.recipients(&s.email) {
                Ok(to) if to.is_empty() => {}
                Ok(to) => {
                    let r = self.send_email(s, event, &to).await;
                    self.log(&subject, &format!("email ({})", s.email.transport), &r);
                }
                Err(e) => self.log(&subject, "email", &Err(e)),
            }
        }
        for w in s.webhooks.iter().filter(|w| w.enabled) {
            let r = send_webhook(w, event, &s.base_url).await;
            self.log(&subject, &format!("{} webhook '{}'", w.kind, w.name), &r);
        }
    }

    fn recipients(&self, e: &EmailSettings) -> Result<Vec<String>> {
        let mut to: Vec<String> = e.recipients.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        if e.notify_users {
            let conn = self.db.conn();
            let mut stmt = conn.prepare("SELECT email FROM users WHERE enabled = 1 AND email <> ''")?;
            for m in stmt.query_map([], |r| r.get::<_, String>(0))? {
                let m = m?;
                if !to.iter().any(|t| t.eq_ignore_ascii_case(&m)) {
                    to.push(m);
                }
            }
        }
        Ok(to)
    }

    async fn send_email(&self, s: &AlertSettings, event: &Event, to: &[String]) -> Result<()> {
        let e = &s.email;
        let from: Mailbox = format!("Monrustic <{}>", e.from).parse().context("invalid sender address")?;
        let mut builder = Message::builder().from(from).subject(format!("[Monrustic] {}", event.headline()));
        for r in to {
            builder = builder.to(r.parse::<Mailbox>().with_context(|| format!("invalid recipient '{r}'"))?);
        }
        let message = builder.header(ContentType::TEXT_PLAIN).body(event.email_body(&s.base_url)).context("building the message")?;
        match e.transport.as_str() {
            "smtp" => {
                let host = e.smtp_host.trim();
                let tls = || -> Result<TlsParameters> {
                    Ok(TlsParameters::builder(host.to_string())
                        .dangerous_accept_invalid_certs(!e.smtp_verify_tls)
                        .dangerous_accept_invalid_hostnames(!e.smtp_verify_tls)
                        .build_rustls()?)
                };
                let mut transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
                    .port(e.smtp_port)
                    .timeout(Some(Duration::from_secs(20)))
                    .tls(match e.smtp_security.as_str() {
                        "tls" => Tls::Wrapper(tls()?),
                        "none" => Tls::None,
                        _ => Tls::Required(tls()?),
                    });
                if !e.smtp_username.is_empty() {
                    transport = transport.credentials(Credentials::new(e.smtp_username.clone(), e.smtp_password.clone()));
                }
                transport.build().send(message).await.map(|_| ()).map_err(|err| anyhow!("SMTP relay {host}:{}: {err}", e.smtp_port))
            }
            _ => {
                if !self.sendmail_path.exists() {
                    bail!("{} does not exist; install a mail server or use an SMTP relay", self.sendmail_path.display());
                }
                sendmail(&self.sendmail_path, &e.from, to, &message).await
            }
        }
    }

    /// Sends a test alert through one channel ("email" or a webhook id) and reports the result.
    pub async fn test(&self, s: &AlertSettings, channel: &str) -> Result<String> {
        let event = Event {
            kind: "service",
            host_id: 0,
            host_name: "monrustic".into(),
            host_address: "localhost".into(),
            service_id: None,
            service_name: "Test alert".into(),
            state: "OK".into(),
            previous: String::new(),
            message: "This is a test alert sent from the Monrustic settings page.".into(),
            ts: now(),
            acknowledged_by: None,
            test: true,
        };
        let subject = event.headline();
        if channel == "email" {
            let to = self.recipients(&s.email)?;
            if to.is_empty() {
                bail!("there are no recipients");
            }
            let r = self.send_email(s, &event, &to).await;
            self.log(&subject, &format!("email ({})", s.email.transport), &r);
            r.map(|_| format!("Test email sent to {}.", to.join(", ")))
        } else {
            let w = s.webhooks.iter().find(|w| w.id == channel).ok_or_else(|| anyhow!("unknown webhook"))?;
            let r = send_webhook(w, &event, &s.base_url).await;
            self.log(&subject, &format!("{} webhook '{}'", w.kind, w.name), &r);
            r.map(|_| format!("Test message posted to '{}'.", w.name))
        }
    }
}

/// Hands the message to the local sendmail. Killed after 30 s: some MTAs retry forever
/// when their queue is not writable.
async fn sendmail(path: &Path, from: &str, to: &[String], message: &Message) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut child = tokio::process::Command::new(path)
        .args(["-i", "-f", from, "--"])
        .args(to)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting {}", path.display()))?;
    let data = message.formatted();
    let run = async move {
        let mut stdin = child.stdin.take().context("sendmail stdin")?;
        stdin.write_all(&data).await?;
        drop(stdin);
        Ok::<_, anyhow::Error>(child.wait_with_output().await?)
    };
    match tokio::time::timeout(Duration::from_secs(30), run).await {
        Err(_) => bail!(
            "{} did not finish within 30 s; check the mail server log (e.g. a mail queue that this service cannot write to)",
            path.display()
        ),
        Ok(Err(e)) => Err(e),
        Ok(Ok(out)) if out.status.success() => Ok(()),
        Ok(Ok(out)) => bail!("{} failed ({}): {}", path.display(), out.status, String::from_utf8_lossy(&out.stderr).trim()),
    }
}

/* ---------------------------------------------------------------------------
 * Webhooks
 * ------------------------------------------------------------------------- */

fn webhook_payload(kind: &str, ev: &Event, base: &str) -> Value {
    let title = ev.headline();
    let link = ev.link(base);
    let color = ev.color();
    let facts = ev.facts();
    match kind {
        "slack" => {
            let mut text = facts.iter().map(|(k, v)| format!("*{k}:* {v}")).collect::<Vec<_>>().join("\n");
            if !ev.message.is_empty() {
                text.push_str(&format!("\n*Info:* {}", ev.message));
            }
            let mut attachment = json!({ "color": format!("#{color:06x}"), "title": title, "text": text, "footer": "Monrustic", "ts": ev.ts });
            if let Some(l) = &link {
                attachment["title_link"] = json!(l);
            }
            json!({ "text": title, "attachments": [attachment] })
        }
        "discord" => {
            let mut embed = json!({
                "title": title,
                "description": ev.message,
                "color": color,
                "fields": facts.iter().map(|(k, v)| json!({ "name": k, "value": v, "inline": true })).collect::<Vec<_>>(),
                "footer": { "text": "Monrustic" },
                "timestamp": chrono::DateTime::from_timestamp(ev.ts, 0).map(|t| t.to_rfc3339()),
            });
            if let Some(l) = &link {
                embed["url"] = json!(l);
            }
            json!({ "username": "Monrustic", "embeds": [embed] })
        }
        "teams" => {
            // Adaptive card: accepted by Teams workflow webhooks and the older incoming webhooks.
            let mut body = vec![
                json!({ "type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": true, "text": title,
                        "color": match ev.state.as_str() { "OK" | "UP" => "Good", "WARNING" => "Warning", "CRITICAL" | "DOWN" => "Attention", _ => "Default" } }),
                json!({ "type": "FactSet", "facts": facts.iter().map(|(k, v)| json!({ "title": k, "value": v })).collect::<Vec<_>>() }),
            ];
            if !ev.message.is_empty() {
                body.push(json!({ "type": "TextBlock", "wrap": true, "text": ev.message }));
            }
            let mut card = json!({ "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body });
            if let Some(l) = &link {
                card["actions"] = json!([{ "type": "Action.OpenUrl", "title": "Open in Monrustic", "url": l }]);
            }
            json!({ "type": "message", "attachments": [{ "contentType": "application/vnd.microsoft.card.adaptive", "content": card }] })
        }
        _ => {
            let mut v = serde_json::to_value(ev).unwrap_or_default();
            v["title"] = json!(title);
            v["link"] = json!(link);
            v["test"] = json!(ev.test);
            v
        }
    }
}

async fn send_webhook(w: &Webhook, ev: &Event, base: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(concat!("Monrustic/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let body = serde_json::to_vec(&webhook_payload(&w.kind, ev, base))?;
    let resp = client.post(&w.url).header("Content-Type", "application/json").body(body).send().await.map_err(|e| anyhow!("{e}"))?;
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let text = resp.text().await.unwrap_or_default();
    bail!("HTTP {status}: {}", text.chars().take(200).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(state: &str, previous: &str) -> Event {
        Event {
            kind: "service",
            host_id: 1,
            host_name: "web01".into(),
            host_address: "192.0.2.10".into(),
            service_id: Some(7),
            service_name: "HTTPS".into(),
            state: state.into(),
            previous: previous.into(),
            message: "connection refused".into(),
            ts: 1_800_000_000,
            acknowledged_by: None,
            test: false,
        }
    }

    #[test]
    fn which_changes_alert() {
        let e = Events::default();
        assert!(service_event_wanted(&e, "OK", "CRITICAL"));
        assert!(service_event_wanted(&e, "CRITICAL", "OK"));
        assert!(!service_event_wanted(&e, "PENDING", "OK"));
        assert!(!service_event_wanted(&e, "OK", "PENDING"));
        assert!(service_event_wanted(&e, "WARNING", "CRITICAL"));
        let quiet = Events { service_warnings: false, ..Events::default() };
        assert!(!service_event_wanted(&quiet, "OK", "WARNING"));
        assert!(host_event_wanted(&e, "UP", "DOWN"));
        assert!(!host_event_wanted(&e, "DOWN", "UNREACHABLE"));
        assert!(host_event_wanted(&e, "DOWN", "UP"));
        assert!(!host_event_wanted(&e, "PENDING", "UP"));
    }

    #[test]
    fn messages() {
        let p = ev("CRITICAL", "OK");
        assert_eq!(p.headline(), "PROBLEM: web01 / HTTPS is CRITICAL");
        assert_eq!(ev("OK", "CRITICAL").headline(), "RECOVERY: web01 / HTTPS is OK");
        let body = p.email_body("https://mon.example.com/");
        assert!(body.contains("State:   CRITICAL (was OK)") && body.contains("Link:    https://mon.example.com/#/services/7"), "{body}");
        let slack = webhook_payload("slack", &p, "");
        assert_eq!(slack["attachments"][0]["color"], "#f0524f");
        let discord = webhook_payload("discord", &p, "https://x");
        assert_eq!(discord["embeds"][0]["url"], "https://x/#/services/7");
        let teams = webhook_payload("teams", &p, "");
        assert_eq!(teams["attachments"][0]["content"]["type"], "AdaptiveCard");
        let ack = Event { acknowledged_by: Some("alice".into()), message: "rebooting".into(), ..p.clone() };
        assert_eq!(ack.headline(), "ACKNOWLEDGED: web01 / HTTPS is CRITICAL");
        let body = ack.email_body("");
        assert!(body.contains("Ack by:  alice") && body.contains("Comment: rebooting"), "{body}");
    }

    #[test]
    fn mail_addresses() {
        assert!(valid_mail_address("root@localhost"));
        assert!(valid_mail_address("ops@example.com"));
        assert!(!valid_mail_address("a@b>\r\nBcc: x@y"));
        assert!(!valid_mail_address("no-at-sign"));
        assert!(!valid_mail_address("a@"));
    }

    #[test]
    fn secrets_are_masked_and_restored() {
        let mut s = AlertSettings::default();
        s.email.smtp_password = "pw".into();
        s.webhooks.push(Webhook { id: "a".into(), name: "ops".into(), kind: "slack".into(), url: "https://hooks.slack.com/services/T0/B0/xyz".into(), enabled: true });
        let m = s.masked();
        assert_eq!(m.webhooks[0].url, "https://hooks.slack.com/********");
        let mut back = m.clone();
        back.restore_secrets(&s);
        assert_eq!(back.webhooks[0].url, s.webhooks[0].url);
        assert_eq!(back.email.smtp_password, "pw");
    }
}
