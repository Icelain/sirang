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

    if !config.insecure_fetch_cert {
        log::debug!("Using host system root CA store for TLS verification");
        return Ok(());
    }

    log::warn!(
        "Using insecure plaintext TCP certificate fetch from QUIC port + 1; prefer a public CA cert or --ca-cert in production"
    );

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
    let cert_opt = (!config.tls_cert.is_empty()).then_some(config.tls_cert.as_str());
    let mut quic_conn = tokio::time::timeout(
        config.connect_timeout,
        quic::new_quic_connection_with_limits(
            config.remote_quic_server_addr,
            cert_opt,
            &config.remote_host,
            &config.quic_limits,
        ),
    )
    .await
    .map_err(|_| {
        Box::new(crate::errors::GenericError(format!(
            "Timed out establishing QUIC connection to {} ({})",
            config.remote_host, config.remote_quic_server_addr
        ))) as Box<dyn Error + Send + Sync + 'static>
    })??;

    quic_conn.keep_alive(true)?;
    log::info!(
        "QUIC connection established with {} ({})",
        config.remote_host,
        config.remote_quic_server_addr
    );

    Ok(quic_conn)
}
