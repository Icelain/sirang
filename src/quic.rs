use s2n_quic::provider::{io, limits, tls};
use s2n_quic::{client::Connect, Client, Connection, Server};
use std::{error::Error, net::SocketAddr, time::Duration};
use tokio::net::lookup_host;

use crate::errors::GenericError;

/// Configurable QUIC transport limits (tuned for high throughput with safe multi-tenant caps).
#[derive(Debug, Clone)]
pub struct QuicLimits {
    pub max_open_streams: u64,
    pub data_window: u64,
    pub stream_window: u64,
    pub max_idle_timeout: Duration,
}

impl Default for QuicLimits {
    fn default() -> Self {
        Self {
            max_open_streams: 1024,
            data_window: 16 * 1024 * 1024,
            stream_window: 8 * 1024 * 1024,
            max_idle_timeout: Duration::from_secs(60),
        }
    }
}

fn tuned_limits(
    cfg: &QuicLimits,
) -> Result<limits::Limits, Box<dyn Error + Send + Sync + 'static>> {
    let lim = limits::Limits::new()
        .with_max_open_local_bidirectional_streams(cfg.max_open_streams)?
        .with_max_open_remote_bidirectional_streams(cfg.max_open_streams)?
        .with_data_window(cfg.data_window)?
        .with_bidirectional_local_data_window(cfg.stream_window)?
        .with_bidirectional_remote_data_window(cfg.stream_window)?
        .with_max_send_buffer_size(u32::try_from(cfg.stream_window).unwrap_or(u32::MAX))?
        .with_max_idle_timeout(cfg.max_idle_timeout)?
        .with_max_ack_delay(Duration::from_millis(5))?
        .with_initial_round_trip_time(Duration::from_millis(10))?;
    Ok(lim)
}

fn tuned_io(
    addr: SocketAddr,
    reuse_address: bool,
) -> Result<io::tokio::Provider, Box<dyn Error + Send + Sync + 'static>> {
    let mut builder = io::tokio::Builder::default()
        .with_receive_address(addr)?
        .with_send_buffer_size(4 * 1024 * 1024)?
        .with_recv_buffer_size(4 * 1024 * 1024)?
        .with_internal_send_buffer_size(1024 * 1024)?
        .with_internal_recv_buffer_size(1024 * 1024)?
        .with_max_mtu(9000)?;
    if reuse_address {
        builder = builder.with_reuse_address(true)?;
    }
    let provider = builder.build()?;
    Ok(provider)
}

pub async fn new_quic_server(
    server_address: SocketAddr,
    tls_cert: &str,
    tls_key: &str,
) -> Result<Server, Box<dyn Error + Send + Sync + 'static>> {
    new_quic_server_with_limits(server_address, tls_cert, tls_key, &QuicLimits::default()).await
}

pub async fn new_quic_server_with_limits(
    server_address: SocketAddr,
    tls_cert: &str,
    tls_key: &str,
    quic_limits: &QuicLimits,
) -> Result<Server, Box<dyn Error + Send + Sync + 'static>> {
    let server = Server::builder()
        .with_io(tuned_io(server_address, true)?)?
        .with_tls((tls_cert, tls_key))?
        .with_limits(tuned_limits(quic_limits)?)?
        .start()?;

    Ok(server)
}

fn build_tls_client(
    tls_cert: Option<&str>,
) -> Result<tls::default::Client, Box<dyn Error + Send + Sync + 'static>> {
    match tls_cert {
        Some(pem) => {
            #[cfg(unix)]
            let client = tls::default::Client::builder()
                .with_empty_trust_store()?
                .with_certificate(pem)?
                .build()?;
            #[cfg(not(unix))]
            let client = tls::default::Client::builder()
                .with_certificate(pem)?
                .build()?;
            Ok(client)
        }
        None => {
            #[cfg(unix)]
            {
                let client = tls::default::Client::builder().build()?;
                Ok(client)
            }
            #[cfg(not(unix))]
            {
                Err(Box::new(GenericError(
                    "System root CA trust is unavailable on this platform; specify --ca-cert <PATH>"
                        .into(),
                )))
            }
        }
    }
}

/// Establish a QUIC connection to `remote_addr`, using `server_name` for SNI
/// (typically the unresolved hostname so domain-backed remotes work).
/// Pass an empty `tls_cert` to verify against the host OS root CA store.
pub async fn new_quic_connection(
    remote_addr: SocketAddr,
    tls_cert: &str,
    server_name: &str,
) -> Result<Connection, Box<dyn Error + Send + Sync + 'static>> {
    let cert_opt = (!tls_cert.is_empty()).then_some(tls_cert);
    new_quic_connection_with_limits(remote_addr, cert_opt, server_name, &QuicLimits::default())
        .await
}

pub async fn new_quic_connection_with_limits(
    remote_addr: SocketAddr,
    tls_cert: Option<&str>,
    server_name: &str,
    quic_limits: &QuicLimits,
) -> Result<Connection, Box<dyn Error + Send + Sync + 'static>> {
    let bind_addr: SocketAddr = if remote_addr.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let tls_client = build_tls_client(tls_cert)?;
    let quic_client = Client::builder()
        .with_tls(tls_client)?
        .with_io(tuned_io(bind_addr, false)?)?
        .with_limits(tuned_limits(quic_limits)?)?
        .start()?;

    let connection = Connect::new(remote_addr).with_server_name(server_name);
    let conn = quic_client.connect(connection).await?;

    Ok(conn)
}

/// Resolve a `host:port` string to a socket address.
/// Prefers IPv4 when available.
pub async fn resolve_host_port(
    host_port: &str,
) -> Result<(String, u16, SocketAddr), Box<dyn Error + Send + Sync + 'static>> {
    let (host, port) = parse_host_port(host_port)?;
    let addrs: Vec<SocketAddr> = lookup_host((host.as_str(), port))
        .await
        .map_err(|e| {
            Box::new(GenericError(format!(
                "DNS resolution failed for {host_port}: {e}"
            ))) as Box<dyn Error + Send + Sync + 'static>
        })?
        .collect();

    // Prefer IPv4 for broader compatibility with test certs / local remotes
    if let Some(addr) = addrs.iter().find(|a| a.is_ipv4()).copied() {
        return Ok((host, port, addr));
    }
    if let Some(addr) = addrs.into_iter().next() {
        return Ok((host, port, addr));
    }

    Err(Box::new(GenericError(format!(
        "No addresses resolved for {host_port}"
    ))))
}

/// Parse `host:port` or `[ipv6]:port` into host and port.
pub fn parse_host_port(
    host_port: &str,
) -> Result<(String, u16), Box<dyn Error + Send + Sync + 'static>> {
    // IPv6 in brackets: [2001:db8::1]:4433
    if let Some(rest) = host_port.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:").ok_or_else(|| {
            Box::new(GenericError(format!(
                "Invalid address '{host_port}', expected [ipv6]:port"
            ))) as Box<dyn Error + Send + Sync + 'static>
        })?;
        let port: u16 = port_part.parse().map_err(|_| {
            Box::new(GenericError(format!(
                "Invalid port in address '{host_port}'"
            ))) as Box<dyn Error + Send + Sync + 'static>
        })?;
        return Ok((host.to_string(), port));
    }

    // host:port (host may be a name or IPv4)
    let (host, port_str) = host_port.rsplit_once(':').ok_or_else(|| {
        Box::new(GenericError(format!(
            "Invalid address '{host_port}', expected host:port"
        ))) as Box<dyn Error + Send + Sync + 'static>
    })?;

    let port: u16 = port_str.parse().map_err(|_| {
        Box::new(GenericError(format!(
            "Invalid port in address '{host_port}'"
        ))) as Box<dyn Error + Send + Sync + 'static>
    })?;

    if host.is_empty() {
        return Err(Box::new(GenericError(format!(
            "Invalid address '{host_port}', empty host"
        ))));
    }

    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_host_port_ipv4() {
        let (h, p) = parse_host_port("127.0.0.1:4433").unwrap();
        assert_eq!(h, "127.0.0.1");
        assert_eq!(p, 4433);
    }

    #[test]
    fn test_parse_host_port_domain() {
        let (h, p) = parse_host_port("example.com:4433").unwrap();
        assert_eq!(h, "example.com");
        assert_eq!(p, 4433);
    }

    #[test]
    fn test_parse_host_port_ipv6() {
        let (h, p) = parse_host_port("[::1]:4433").unwrap();
        assert_eq!(h, "::1");
        assert_eq!(p, 4433);
    }

    #[tokio::test]
    async fn test_resolve_localhost() {
        let (host, port, addr) = resolve_host_port("localhost:4433").await.unwrap();
        assert_eq!(host, "localhost");
        assert_eq!(port, 4433);
        assert_eq!(addr.port(), 4433);
    }

    #[test]
    fn test_parse_host_port_errors() {
        assert!(parse_host_port("noport").is_err());
        assert!(parse_host_port(":4433").is_err());
        assert!(parse_host_port("host:notaport").is_err());
        assert!(parse_host_port("[::1").is_err());
        assert!(parse_host_port("[::1]:xyz").is_err());
    }

    #[tokio::test]
    async fn test_resolve_ipv4_literal() {
        let (host, port, addr) = resolve_host_port("127.0.0.1:9").await.unwrap();
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 9);
        assert_eq!(addr, "127.0.0.1:9".parse().unwrap());
    }
}
