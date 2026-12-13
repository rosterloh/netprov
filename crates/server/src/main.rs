use clap::{Parser, Subcommand};
#[cfg(feature = "mock")]
use netprov_server::MockFacade;
#[cfg(feature = "live-ble")]
use netprov_server::NmrsFacade;
use netprov_server::keygen::{KeygenArgs, run_keygen};
use netprov_server::logging::{log_startup_banner, spawn_dev_key_warn_loop};
#[cfg(any(feature = "mock", feature = "live-ble"))]
use netprov_server::server_loop::run_tcp_server;
#[cfg(feature = "live-ble")]
use netprov_server::{ClockFacade, TimedateFacade};
use netprov_server::{LoadOptions, LoadedKey, RateLimiter, load_key};
#[cfg(feature = "live-ble")]
use netprov_server::{
    ble::{BleServerConfig, run_ble_server},
    notify::{notify_ready, notify_stopping},
};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "netprovd", about = "netprov daemon")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a PSK. Optionally install it.
    Keygen {
        #[arg(long)]
        install: bool,
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
    },
    /// (Dev only) Run the TCP lane against MockFacade.
    #[cfg(feature = "mock")]
    ServeTcp {
        #[arg(long, default_value = "127.0.0.1:9600")]
        listen: String,
    },
    /// (Production) Run the BLE GATT server against NmrsFacade.
    #[cfg(feature = "live-ble")]
    ServeBle {
        /// Which BLE controller to bind ("hci0", "hci1", …). Defaults to the
        /// adapter bluer picks.
        #[arg(long)]
        adapter: Option<String>,
        /// Model string exposed in the Info characteristic.
        #[arg(long, default_value = "netprov-dev")]
        model: String,
        /// Also serve the encrypted TCP lane on this address (e.g.
        /// "0.0.0.0:9600"): the same session as BLE, once the device is on
        /// the network. Off unless given.
        #[arg(long)]
        tcp_listen: Option<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    let cli = Cli::parse();
    match cli.command {
        Cmd::Keygen { install, out } => {
            run_keygen(
                KeygenArgs {
                    install,
                    install_path: out.unwrap_or_else(|| "/etc/netprov/key".into()),
                },
                &mut std::io::stdout(),
            )?;
        }
        #[cfg(feature = "mock")]
        Cmd::ServeTcp { listen } => {
            let key = load_prod_or_dev_key()?;
            log_startup_banner(&key.source);
            let _warn = spawn_dev_key_warn_loop(key.source.clone());
            run_tcp_server(
                &listen,
                key.psk,
                Arc::new(MockFacade::new()),
                Arc::new(RateLimiter::with_defaults()),
            )
            .await?;
        }
        #[cfg(feature = "live-ble")]
        Cmd::ServeBle {
            adapter,
            model,
            tcp_listen,
        } => {
            let key = load_prod_or_dev_key()?;
            log_startup_banner(&key.source);
            let _warn = spawn_dev_key_warn_loop(key.source.clone());
            let facade = Arc::new(NmrsFacade::new().await?);
            let clock: Arc<dyn ClockFacade> = Arc::new(TimedateFacade::new().await?);
            let rl = Arc::new(RateLimiter::with_defaults());
            let cfg = BleServerConfig {
                psk: key.psk,
                model,
                adapter_name: adapter,
            };
            let ble = run_ble_server(cfg, facade.clone(), clock, rl.clone(), notify_ready);
            let result = match tcp_listen {
                // Same facade and rate limiter as BLE: one lockout, one
                // serialized NetworkManager.
                Some(addr) => tokio::select! {
                    r = ble => r,
                    r = run_tcp_server(&addr, key.psk, facade, rl) => r,
                },
                None => ble.await,
            };
            notify_stopping();
            result?;
        }
    }
    Ok(())
}

/// Send structured tracing records to journald when the socket is present
/// (systemd host), otherwise fall back to stderr. Honors `RUST_LOG`.
fn init_tracing() {
    use tracing_subscriber::prelude::*;

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    if let Ok(journald) = tracing_journald::layer() {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(journald)
            .init();
        return;
    }
    tracing_subscriber::registry()
        .with(env_filter)
        .with(tracing_subscriber::fmt::layer())
        .init();
}

fn load_prod_or_dev_key() -> anyhow::Result<LoadedKey> {
    let production = std::env::var("NETPROV_PRODUCTION").ok().as_deref() == Some("1");
    let env_path = std::env::var_os("NETPROV_KEY_PATH").map(PathBuf::from);
    Ok(load_key(LoadOptions {
        env_path,
        default_path: "/etc/netprov/key".into(),
        production,
    })?)
}
