use crate::common::{TunnelType, DEFAULT_BUFSIZE};
use crate::quic::QuicLimits;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

#[derive(Clone)]
pub struct LocalConfig {
    pub tunnel_type: TunnelType,
    pub local_tcp_server_addr: SocketAddr,
    /// Original remote host (name or IP) used for SNI and cert cache keys.
    pub remote_host: String,
    /// Resolved remote QUIC server address.
    pub remote_quic_server_addr: SocketAddr,
    /// Explicit CA/certificate PEM. When empty and `insecure_fetch_cert` is false,
    /// the host OS root CA trust store is used.
    pub tls_cert: String,
    /// Opt-in insecure plaintext TCP certificate fetch from `QUIC port + 1` (dev only).
    pub insecure_fetch_cert: bool,
    pub buffer_size: usize,
    /// Optional override for cert cache path; default is ~/.sirang/certs/...
    pub cert_cache_path: Option<PathBuf>,
    /// When true (legacy reverse), parse HTTP on streams and print requests.
    pub http_mode: bool,
    /// Tunnel group to join (reverst-style). When set, uses REGISTER handshake
    /// and always proxies HTTP to local_tcp_server_addr.
    pub tunnel_group: Option<String>,
    /// Optional Authorization for group registration ("Basic …" or "Bearer …").
    pub authorization: Option<String>,
    /// Password to send when the remote challenges with AUTH_REQUIRED.
    pub connect_password: Option<String>,
    /// Automatically reconnect on transient network/remote drops.
    pub reconnect: bool,
    /// Initial backoff delay before reconnecting.
    pub reconnect_initial_delay: Duration,
    /// Maximum backoff delay between reconnect attempts.
    pub reconnect_max_delay: Duration,
    /// Timeout for QUIC connect, control handshake, and local backend TCP connect.
    pub connect_timeout: Duration,
    /// Max time without control-stream traffic before treating the remote as dead.
    pub keepalive_timeout: Duration,
    /// QUIC transport limits.
    pub quic_limits: QuicLimits,
}

impl LocalConfig {
    pub fn new(tunnel_type: &TunnelType) -> Self {
        Self {
            tunnel_type: tunnel_type.clone(),
            ..Self::default()
        }
    }
}

impl Default for LocalConfig {
    fn default() -> Self {
        Self {
            tunnel_type: TunnelType::Forward,
            local_tcp_server_addr: SocketAddr::from_str("127.0.0.1:8080").unwrap(),
            remote_host: String::new(),
            remote_quic_server_addr: SocketAddr::from_str("0.0.0.0:0").unwrap(),
            tls_cert: String::new(),
            insecure_fetch_cert: false,
            buffer_size: DEFAULT_BUFSIZE,
            cert_cache_path: None,
            http_mode: false,
            tunnel_group: None,
            authorization: None,
            connect_password: None,
            reconnect: true,
            reconnect_initial_delay: Duration::from_millis(500),
            reconnect_max_delay: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            keepalive_timeout: Duration::from_secs(60),
            quic_limits: QuicLimits::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LocalConfig;
    use crate::common::{TunnelType, DEFAULT_BUFSIZE};

    #[test]
    fn test_local_config_default() {
        let c = LocalConfig::default();
        assert_eq!(c.tunnel_type, TunnelType::Forward);
        assert_eq!(c.buffer_size, DEFAULT_BUFSIZE);
        assert!(!c.http_mode);
        assert!(c.tunnel_group.is_none());
        assert_eq!(c.local_tcp_server_addr.port(), 8080);

        let r = LocalConfig::new(&TunnelType::Reverse);
        assert_eq!(r.tunnel_type, TunnelType::Reverse);
        assert_eq!(r.local_tcp_server_addr.port(), 8080);
    }
}
