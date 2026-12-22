use super::{config, ensure_tls_cert, setup_quic_connection};
use crate::common::{spawn_shutdown_watcher, wait_for_shutdown};
use s2n_quic::stream::BidirectionalStream;
use s2n_quic::Connection;
use std::error::Error;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::watch;

pub async fn forward_local(
    mut local_config: config::LocalConfig,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    ensure_tls_cert(&mut local_config).await?;
    let tcp_listener = setup_tcp_listener(&local_config).await?;
    let mut shutdown_rx = spawn_shutdown_watcher();

    let mut quic_conn = connect_with_backoff(&local_config, &mut shutdown_rx).await?;
    let Some(mut quic_conn) = quic_conn.take() else {
        return Ok(());
    };

    handle_incoming_connections(tcp_listener, &mut quic_conn, &local_config, &mut shutdown_rx).await
}

async fn connect_with_backoff(
    local_config: &config::LocalConfig,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<Option<Connection>, Box<dyn Error + Send + Sync + 'static>> {
    let mut backoff = local_config.reconnect_initial_delay;
    loop {
        if *shutdown_rx.borrow() {
            return Ok(None);
        }
        match setup_quic_connection(local_config).await {
            Ok(conn) => return Ok(Some(conn)),
            Err(e) => {
                if !local_config.reconnect {
                    return Err(e);
                }
                log::warn!(
                    "Forward QUIC connect failed ({e}); retrying in {:.2}s...",
                    backoff.as_secs_f64()
                );
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = wait_for_shutdown(shutdown_rx) => return Ok(None),
                }
                backoff = (backoff * 2).min(local_config.reconnect_max_delay);
            }
        }
    }
}

async fn setup_tcp_listener(
    local_config: &config::LocalConfig,
) -> Result<TcpListener, Box<dyn Error + Send + Sync + 'static>> {
    let local_tcp_server_addr = local_config.local_tcp_server_addr;
    let tcp_listener = TcpListener::bind(local_tcp_server_addr).await?;
    log::info!(
        "Tunneled TCP server accessible at: {local_tcp_server_addr} (buffer size: {})",
        local_config.buffer_size
    );

    Ok(tcp_listener)
}

async fn handle_incoming_connections(
    tcp_listener: TcpListener,
    quic_conn: &mut Connection,
    local_config: &config::LocalConfig,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let mut last_connected = Instant::now();
    loop {
        let (tcp_stream, _tcp_addr) = tokio::select! {
            res = tcp_listener.accept() => res?,
            _ = wait_for_shutdown(shutdown_rx) => {
                log::info!("Shutting down forward local...");
                break;
            }
        };
        let _ = tcp_stream.set_nodelay(true);
        match quic_conn.open_bidirectional_stream().await {
            Ok(quic_bidirectional_stream) => {
                spawn_connection_handler(
                    tcp_stream,
                    quic_bidirectional_stream,
                    local_config.buffer_size,
                );
            }
            Err(e) => {
                if !local_config.reconnect {
                    return Err(Box::new(e));
                }
                log::warn!(
                    "Forward QUIC stream open failed ({e}); re-establishing QUIC connection..."
                );
                if last_connected.elapsed() < Duration::from_secs(1) {
                    tokio::time::sleep(local_config.reconnect_initial_delay).await;
                }
                let Some(new_conn) = connect_with_backoff(local_config, shutdown_rx).await? else {
                    break;
                };
                *quic_conn = new_conn;
                last_connected = Instant::now();
                if let Ok(stream) = quic_conn.open_bidirectional_stream().await {
                    spawn_connection_handler(tcp_stream, stream, local_config.buffer_size);
                }
            }
        }
    }

    Ok(())
}

fn spawn_connection_handler(
    tcp_stream: TcpStream,
    quic_bidirectional_stream: BidirectionalStream,
    buffer_size: usize,
) {
    tokio::spawn(async move {
        if let Err(e) =
            handle_single_connection(tcp_stream, quic_bidirectional_stream, buffer_size).await
        {
            log::warn!("Error occurred during bidirectional copy: {e}");
        }
    });
}

async fn handle_single_connection(
    mut tcp_stream: TcpStream,
    mut quic_bidirectional_stream: BidirectionalStream,
    buffer_size: usize,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    tokio::io::copy_bidirectional_with_sizes(
        &mut quic_bidirectional_stream,
        &mut tcp_stream,
        buffer_size,
        buffer_size,
    )
    .await?;

    Ok(())
}
