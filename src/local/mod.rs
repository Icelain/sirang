use crate::common::TunnelType;
use crate::{cert, quic};
use config::LocalConfig;
use s2n_quic::Connection;
use std::error::Error;

pub mod config;
mod forward;
mod reverse;

pub async fn start_local(
    config: LocalConfig,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    match config.tunnel_type {
        TunnelType::Forward => forward::forward_local(config).await,
        TunnelType::Reverse => reverse::reverse_local(config).await,
    }
}

pub(crate) async fn ensure_tls_cert(
    config: &mut LocalConfig,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    if !config.tls_cert.is_empty() {
        return Ok(());
    }

    let cache_path = config.cert_cache_path.clone().unwrap_or_else(|| {
        cert::cert_cache_path(&config.remote_host, config.remote_quic_server_addr.port())
    });

    config.tls_cert = cert::load_or_fetch_cert(
        &config.remote_host,
        config.remote_quic_server_addr,
        &cache_path,
    )
    .await?;

    Ok(())
}

pub(crate) async fn setup_quic_connection(
    config: &LocalConfig,
) -> Result<Connection, Box<dyn Error + Send + Sync + 'static>> {
    let mut quic_conn = quic::new_quic_connection(
        config.remote_quic_server_addr,
        &config.tls_cert,
        &config.remote_host,
    )
    .await?;

    quic_conn.keep_alive(true)?;
    log::info!(
        "QUIC connection established with {} ({})",
        config.remote_host,
        config.remote_quic_server_addr
    );

    Ok(quic_conn)
}
