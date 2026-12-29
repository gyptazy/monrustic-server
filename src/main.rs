mod agents;
mod alerting;
mod api;
mod auth;
mod checks;
mod config;
mod db;
mod db_postgres;
mod handling;
mod login_throttle;
mod rate_limiter;
mod realms;
mod scheduler;
mod settings;
mod web;

use std::{path::PathBuf, sync::Arc};

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::{
    checks::Plugins,
    config::Config,
    db::Db,
    settings::{Listeners, Settings, SharedSettings},
};

#[derive(Parser)]
#[command(name = "monrustic-server", version, about = "Monrustic monitoring server")]
struct Cli {
    /// Path to the YAML configuration file.
    #[arg(short, long, default_value = "/etc/monrustic/monrustic.yaml")]
    config: PathBuf,
    /// Remove the settings saved in the web interface (listeners, port, ...) so the
    /// config file applies again, then exit. Use this when the interface is unreachable.
    #[arg(long)]
    reset_settings: bool,
}

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub plugins: Plugins,
    pub config: Arc<Config>,
    pub settings: Arc<SharedSettings>,
    pub listeners: Arc<Listeners>,
    pub alerts: Arc<alerting::Alerter>,
    pub agents: Arc<agents::Hub>,
    pub throttle: Arc<login_throttle::LoginThrottle>,
    pub rate_limiter: Arc<rate_limiter::RateLimiter>,
    /// Absolute path to the YAML config file (needed to persist database settings).
    pub config_path: Arc<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;

    tracing_subscriber::fmt()
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&config.logging.level)))
        .init();

    let _ = checks::conn::crypto_provider().as_ref().clone().install_default();

    let db = Db::open(&config.database.path)?;
    if cli.reset_settings {
        if Settings::reset(&db)? {
            println!("Stored settings removed; the config file {} applies again.", cli.config.display());
        } else {
            println!("No stored settings found; the config file {} already applies.", cli.config.display());
        }
        return Ok(());
    }
    auth::ensure_default_admin(&db)?;
    let plugins = Plugins::new(&config.plugins.directory);
    tracing::info!(
        "available check types: {}",
        plugins.current().list().iter().map(|p| p.id.as_str()).collect::<Vec<_>>().join(", ")
    );

    let settings = Settings::load(&db, &config)?;
    let alerts = alerting::Alerter::start(db.clone(), config.alerting.sendmail_path.clone())?;
    let agent_hub = agents::Hub::load(&db)?;
    let state = AppState {
        db,
        plugins,
        settings: Arc::new(SharedSettings::new(settings.clone())),
        config: Arc::new(config),
        listeners: Arc::new(Listeners::default()),
        alerts,
        agents: agent_hub,
        throttle: Arc::new(login_throttle::LoginThrottle::new()),
        rate_limiter: Arc::new(rate_limiter::RateLimiter::new()),
        config_path: Arc::new(cli.config.clone()),
    };
    scheduler::spawn(state.clone());
    agents::start(state.clone());

    let api = api::router()
        .layer(axum::middleware::from_fn_with_state(state.clone(), api::rate_limit_middleware));
    let app = api.merge(web::router())
        .with_state(state.clone())
        .layer(axum::middleware::map_response(web::security_headers));
    state.listeners.set_app(app);
    if let Err(e) = state.listeners.start_all(&settings.socket_addrs()) {
        // Never lock the admin out: fall back to the listeners of the config file.
        let fallback = Settings::from_config(&state.config).socket_addrs();
        tracing::error!("{e} from the saved settings; falling back to the config file listeners");
        state.listeners.start_all(&fallback)?;
    }

    // The listeners run as background tasks; wait for a shutdown signal.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    tracing::info!("shutting down");
    Ok(())
}
