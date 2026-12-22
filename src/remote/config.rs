use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use crate::common::{TunnelType, DEFAULT_BUFSIZE};
use crate::quic::QuicLimits;
use crate::remote::groups::{AuthConfig, TunnelGroups};

/// IPv4 or IPv6 address / CIDR network matcher (e.g. `127.0.0.1`, `10.0.0.0/8`, `::1`, `fd00::/8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNet {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpNet {
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpNet::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (IpNet::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

impl FromStr for IpNet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if let Some((ip_part, prefix_part)) = s.split_once('/') {
            let ip: IpAddr = ip_part
                .parse()
                .map_err(|_| format!("invalid IP address in CIDR '{s}'"))?;
            let prefix: u32 = prefix_part
                .parse()
                .map_err(|_| format!("invalid prefix length in CIDR '{s}'"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("IPv4 prefix length {prefix} out of range (0..=32)"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    Ok(IpNet::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("IPv6 prefix length {prefix} out of range (0..=128)"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    Ok(IpNet::V6 {
                        network: u128::from(v6) & mask,
                        mask,
                    })
                }
            }
        } else {
            let ip: IpAddr = s
                .parse()
                .map_err(|_| format!("invalid IP address or CIDR '{s}'"))?;
            match ip {
                IpAddr::V4(v4) => Ok(IpNet::V4 {
                    network: u32::from(v4),
                    mask: !0u32,
                }),
                IpAddr::V6(v6) => Ok(IpNet::V6 {
                    network: u128::from(v6),
                    mask: !0u128,
                }),
            }
        }
    }
}

#[derive(Clone)]
pub struct RemoteConfig {
    pub tunnel_type: TunnelType,

    // only used for the forward tunnel
    pub tcp_forward_address: Option<SocketAddr>,

    // only used for the reverse tunnel (legacy per-client TCP listen)
    pub tcp_reverse_address: Option<SocketAddr>,

    pub quic_address: SocketAddr,
    /// Address of the plain-TCP certificate server (only started when `insecure_cert_server` is true).
    pub cert_address: Option<SocketAddr>,
    /// Opt-in insecure plaintext TCP certificate server on `QUIC port + 1` (dev only; default false).
    pub insecure_cert_server: bool,
    pub tls_cert: String,
    pub tls_key: String,
    pub buffer_size: usize,

    /// Shared HTTP listen address for reverst-style reverse proxy (optional).
    pub http_address: Option<SocketAddr>,
    /// Tunnel groups for HTTP load-balanced reverse mode.
    pub tunnel_groups: Option<TunnelGroups>,
    /// Path groups were loaded from (for logging).
    pub groups_path: Option<PathBuf>,
    /// Optional management HTTP address for /metrics, /healthz, /health, and /readyz.
    pub management_address: Option<SocketAddr>,
    /// Optional Bearer token enabling authenticated `/admin/*` endpoints on `--management`.
    pub admin_token: Option<String>,
    /// Optional HS256 secret enabling stateless JWT registration (and dynamic host provisioning).
    pub jwt_secret: Option<String>,
    /// When set, reverse remotes challenge locals with AUTH_REQUIRED on connect.
    pub connect_password: Option<String>,

    /// Peer IPs / CIDRs allowed to supply `X-Forwarded-Host` and `X-Forwarded-For`.
    pub trusted_proxies: Vec<IpNet>,
    /// Maximum concurrent public HTTP connections accepted by the reverse proxy.
    pub max_connections: usize,
    /// Maximum active tunnel clients registered per group.
    pub max_clients_per_group: usize,
    /// Timeout for QUIC control-stream auth & registration handshakes.
    pub handshake_timeout: Duration,
    /// Timeout for reading HTTP request headers on the public listener (Slowloris defense).
    pub header_read_timeout: Duration,
    /// Timeout for upstream tunnel response headers (returns 504 on expiry).
    pub request_timeout: Duration,
    /// Interval between control-stream PING probes to tunnel clients.
    pub keepalive_interval: Duration,
    /// Maximum wait for a PONG reply before evicting a dead tunnel client.
    pub keepalive_timeout: Duration,
    /// Maximum time to drain in-flight HTTP requests during graceful shutdown.
    pub shutdown_timeout: Duration,
    /// QUIC transport limits.
    pub quic_limits: QuicLimits,
}

impl RemoteConfig {
    pub fn new(tunnel_type: &TunnelType) -> Self {
        let tcp_reverse_address = match tunnel_type {
            TunnelType::Forward => None,
            TunnelType::Reverse => Some(SocketAddr::from_str("0.0.0.0:5000").unwrap()),
        };

        Self {
            tunnel_type: tunnel_type.clone(),
            tcp_forward_address: None,
            tcp_reverse_address,
            quic_address: SocketAddr::from_str("0.0.0.0:4433").unwrap(),
            cert_address: None,
            insecure_cert_server: false,
            tls_cert: String::new(),
            tls_key: String::new(),
            buffer_size: DEFAULT_BUFSIZE,
            http_address: None,
            tunnel_groups: None,
            groups_path: None,
            management_address: None,
            admin_token: None,
            jwt_secret: None,
            connect_password: None,
            trusted_proxies: Vec::new(),
            max_connections: 4096,
            max_clients_per_group: 64,
            handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(60),
            keepalive_interval: Duration::from_secs(20),
            keepalive_timeout: Duration::from_secs(10),
            shutdown_timeout: Duration::from_secs(15),
            quic_limits: QuicLimits::default(),
        }
    }

    #[inline]
    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|net| net.contains(ip))
    }

    pub fn cert_listen_addr(&self) -> SocketAddr {
        self.cert_address
            .unwrap_or_else(|| crate::cert::cert_addr_from_quic(self.quic_address))
    }

    /// Reverst-style mode: shared HTTP front + tunnel groups.
    pub fn is_group_http_mode(&self) -> bool {
        self.http_address.is_some() && self.tunnel_groups.is_some()
    }

    pub fn set_default_group(&mut self, name: &str, hosts: Vec<String>, auth: AuthConfig) {
        self.tunnel_groups = Some(TunnelGroups::single_group(name, hosts, auth));
    }
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self::new(&TunnelType::Forward)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::TunnelType;
    use crate::remote::groups::AuthConfig;

    #[test]
    fn test_remote_config_defaults() {
        let f = RemoteConfig::default();
        assert_eq!(f.tunnel_type, TunnelType::Forward);
        assert!(f.tcp_forward_address.is_none());
        assert!(!f.is_group_http_mode());
        assert_eq!(f.quic_address.port(), 4433);
        assert_eq!(f.cert_listen_addr().port(), 4434);

        let r = RemoteConfig::new(&TunnelType::Reverse);
        assert!(r.tcp_reverse_address.is_some());
        assert!(!r.is_group_http_mode());
    }

    #[test]
    fn test_group_http_mode_flag() {
        let mut r = RemoteConfig::new(&TunnelType::Reverse);
        r.http_address = Some("127.0.0.1:8181".parse().unwrap());
        assert!(!r.is_group_http_mode());
        r.set_default_group("localhost", vec!["localhost".into()], AuthConfig::default());
        assert!(r.is_group_http_mode());
    }

    #[test]
    fn test_ipnet_parsing_and_matching() {
        let lo: IpNet = "127.0.0.1".parse().unwrap();
        assert!(lo.contains("127.0.0.1".parse().unwrap()));
        assert!(!lo.contains("127.0.0.2".parse().unwrap()));
        assert!(!lo.contains("::1".parse().unwrap()));

        let private: IpNet = "10.0.0.0/8".parse().unwrap();
        assert!(private.contains("10.1.2.3".parse().unwrap()));
        assert!(!private.contains("11.0.0.1".parse().unwrap()));

        let all_v4: IpNet = "0.0.0.0/0".parse().unwrap();
        assert!(all_v4.contains("192.168.1.1".parse().unwrap()));

        let v6: IpNet = "fd00::/8".parse().unwrap();
        assert!(v6.contains("fd12:3456::1".parse().unwrap()));
        assert!(!v6.contains("fe80::1".parse().unwrap()));

        assert!("10.0.0.0/33".parse::<IpNet>().is_err());
        assert!("::1/129".parse::<IpNet>().is_err());
        assert!("not-an-ip".parse::<IpNet>().is_err());
    }
}
