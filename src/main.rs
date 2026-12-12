mod api;
mod auth;
mod checks;
mod config;
mod db;
mod scheduler;
mod web;

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use clap::Parser;
use socket2::{Domain, Protocol, Socket, Type};
use tracing_subscriber::EnvFilter;

use crate::{checks::Plugins, config::Config, db::Db};

#[derive(Parser)]
#[command(name = "monrustic-server", version, about = "Monrustic monitoring server")]
struct Cli {
    /// Path to the YAML configuration file.
    #[arg(short, long, default_value = "/opt/monrustic/etc/monrustic.yaml")]
    config: PathBuf,
}

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub plugins: Plugins,
    pub config: Arc<Config>,
}

/// Creates a listener; IPv6 sockets are set to v6-only so "0.0.0.0" and "[::]"
/// can be bound side by side on the same port.
fn bind(addr: SocketAddr) -> Result<tokio::net::TcpListener> {
    let domain = if addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(tokio::net::TcpListener::from_std(socket.into())?)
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
    auth::ensure_default_admin(&db)?;
    let plugins = Plugins::new(&config.plugins.directory);
    tracing::info!(
        "available check types: {}",
        plugins.current().list().iter().map(|p| p.id.as_str()).collect::<Vec<_>>().join(", ")
    );

    let state = AppState { db, plugins, config: Arc::new(config) };
    scheduler::spawn(state.clone());

    let app = api::router().merge(web::router()).with_state(state.clone()).layer(axum::middleware::map_response(web::security_headers));

    let mut servers = Vec::new();
    for addr in &state.config.server.listen {
        let listener = bind(*addr).with_context(|| format!("binding {addr}"))?;
        tracing::info!("Monrustic web interface listening on http://{addr}");
        let app = app.clone();
        servers.push(tokio::spawn(async move { axum::serve(listener, app).await }));
    }
    for s in servers {
        s.await??;
    }
    Ok(())
}
