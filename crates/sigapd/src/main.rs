use std::path::PathBuf;

use anyhow::{bail, Context};
use sigap_core::{Config, LoggingConfig};
use sigapd::App;
use tokio_util::sync::CancellationToken;

fn main() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(real_main())
}

async fn real_main() -> anyhow::Result<()> {
    harden_umask();
    let mut config_path = PathBuf::from("config/sigap.toml");
    let mut check_only = false;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--config" | "-c" => {
                index += 1;
                let value = args
                    .get(index)
                    .context("--config membutuhkan sebuah path")?;
                config_path = PathBuf::from(value);
            }
            "--check" => check_only = true,
            "--version" | "-V" => {
                println!("sigapd {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                print_help();
                return Ok(());
            }
            other => bail!("argumen tidak dikenal: {other} (gunakan --help)"),
        }
        index += 1;
    }

    let cfg = Config::load(&config_path)
        .with_context(|| format!("gagal memuat config {}", config_path.display()))?;
    init_tracing(&cfg.logging)?;
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "sigapd mulai");

    if check_only {
        println!("config OK: {}", config_path.display());
        return Ok(());
    }

    let app = App::build(cfg).await?;
    let cancel = CancellationToken::new();
    let signal_cancel = cancel.clone();
    tokio::spawn(async move {
        wait_for_signal().await;
        tracing::info!("sinyal berhenti diterima");
        signal_cancel.cancel();
    });

    app.run(cancel).await
}

#[cfg(unix)]
fn harden_umask() {
    // Keep the database, key and any generated file private even when the
    // daemon is started manually instead of through systemd.
    unsafe {
        libc::umask(0o077);
    }
}

#[cfg(not(unix))]
fn harden_umask() {}

fn init_tracing(cfg: &LoggingConfig) -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_new(&cfg.level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if cfg.json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    Ok(())
}

fn print_help() {
    println!(
        "sigapd {} — lightweight host defense agent\n\n\
USAGE:\n  sigapd [--config <path>] [--check] [--version]\n\n\
OPTIONS:\n  -c, --config <path>  path ke config TOML (default: config/sigap.toml)\n\
      --check          validasi config lalu keluar\n\
  -V, --version        tampilkan versi\n\
  -h, --help           tampilkan bantuan\n\n\
ENV:\n  SIGAP_TG_TOKEN   token Telegram bot (wajib jika telegram.enabled=true)",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(sig) => sig,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
