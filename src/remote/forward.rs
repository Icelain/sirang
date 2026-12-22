use super::config::RemoteConfig;
use crate::common::wait_for_shutdown;
use crate::errors::GenericError;
use crate::{cert, quic};
use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::watch;

const FORWARD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn forward_remote_with_shutdown(
    config: RemoteConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let tcp_forward_addr = config.tcp_forward_address.ok_or_else(|| {
        Box::new(GenericError(
            "TCP forward target address is required".to_string(),
        )) as Box<dyn Error + Send + Sync + 'static>
    })?;

    if config.insecure_cert_server {
        log::warn!(
            "Insecure plaintext certificate server enabled on {}; do not expose this port to untrusted networks",
            config.cert_listen_addr()
        );
        cert::serve_cert(config.cert_listen_addr(), config.tls_cert.clone()).await?;
    }
    let server = setup_quic_server(&config).await?;
    handle_incoming_connections(server, tcp_forward_addr, config.buffer_size, &mut shutdown_rx)
        .await
}

async fn setup_quic_server(
    config: &RemoteConfig,
) -> Result<s2n_quic::Server, Box<dyn Error + Send + Sync + 'static>> {
    let server = quic::new_quic_server_with_limits(
        config.quic_address,
        &config.tls_cert,
        &config.tls_key,
        &config.quic_limits,
    )
    .await?;

    log::info!(
        "QUIC server started at: {} with buffer size: {}",
        config.quic_address,
        config.buffer_size
    );

    Ok(server)
}

async fn handle_incoming_connections(
    mut server: s2n_quic::Server,
    tcp_forward_addr: SocketAddr,
    buffer_size: usize,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    // Each accepted QUIC connection is a distinct local client; handle them
    // concurrently so one remote instance serves many locals.
    loop {
        let connection = tokio::select! {
            res = server.accept() => match res {
                Some(conn) => conn,
                None => break,
            },
            _ = wait_for_shutdown(shutdown_rx) => {
                log::info!("Shutting down forward remote...");
                break;
            }
        };
        spawn_connection_handler(connection, tcp_forward_addr, buffer_size);
    }
    Ok(())
}

fn spawn_connection_handler(
    mut connection: s2n_quic::Connection,
    tcp_forward_addr: SocketAddr,
    buffer_size: usize,
) {
    tokio::spawn(async move {
        if let Ok(remote_addr) = connection.remote_addr() {
            log::info!("Local client connected from {remote_addr}");
        }

        while let Ok(Some(quic_stream)) = connection.accept_bidirectional_stream().await {
            let remote_addr = connection.remote_addr().ok();
            tokio::spawn(handle_stream(
                quic_stream,
                remote_addr,
                tcp_forward_addr,
                buffer_size,
            ));
        }

        if let Ok(remote_addr) = connection.remote_addr() {
            log::debug!("Local client disconnected: {remote_addr}");
        }
    });
}

async fn handle_stream(
    mut quic_stream: s2n_quic::stream::BidirectionalStream,
    remote_quic_addr: Option<SocketAddr>,
    tcp_forward_addr: SocketAddr,
    buffer_size: usize,
) {
    if let Some(addr) = remote_quic_addr {
        log::debug!("Stream received from {addr}");
    }

    let mut tcp_stream = match tokio::time::timeout(
        FORWARD_CONNECT_TIMEOUT,
        TcpStream::connect(tcp_forward_addr),
    )
    .await
    {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            stream
        }
        Ok(Err(e)) => {
            log::warn!("Error connecting to the remote TCP address {tcp_forward_addr}: {e}");
            return;
        }
        Err(_) => {
            log::warn!("Timed out connecting to the remote TCP address {tcp_forward_addr}");
            return;
        }
    };

    if let Err(e) = tokio::io::copy_bidirectional_with_sizes(
        &mut tcp_stream,
        &mut quic_stream,
        buffer_size,
        buffer_size,
    )
    .await
    {
        log::warn!("Error while bidirectional copy: {e}");
    }
}
