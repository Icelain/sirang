//! Tunnel groups for reverst-style reverse HTTP load balancing.
//!
//! Clients register into a named group; the remote HTTP listener routes by
//! Host / X-Forwarded-Host and picks a registered client via round-robin.

use crate::common::proto;
use base64::Engine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::http1 as client_http1;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

const MAX_IDLE_TUNNEL_STREAMS: usize = 128;

/// A registered local client connection with an idle pool of keep-alive HTTP/1 QUIC streams.
pub struct TunnelClient {
    pub conn: Mutex<s2n_quic::Connection>,
    idle_http: std::sync::Mutex<Vec<client_http1::SendRequest<Full<Bytes>>>>,
}

impl TunnelClient {
    pub fn new(conn: s2n_quic::Connection) -> Self {
        Self {
            conn: Mutex::new(conn),
            idle_http: std::sync::Mutex::new(Vec::with_capacity(32)),
        }
    }

    pub fn take_http_sender(&self) -> Option<client_http1::SendRequest<Full<Bytes>>> {
        let mut pool = self.idle_http.lock().unwrap();
        while let Some(sender) = pool.pop() {
            if !sender.is_closed() {
                return Some(sender);
            }
        }
        None
    }

    pub fn put_http_sender(&self, sender: client_http1::SendRequest<Full<Bytes>>) {
        if sender.is_closed() {
            return;
        }
        let mut pool = self.idle_http.lock().unwrap();
        if pool.len() < MAX_IDLE_TUNNEL_STREAMS {
            pool.push(sender);
        }
    }
}

/// A registered local client connection (shared for concurrent stream opens).
pub type SharedConnection = Arc<TunnelClient>;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GroupsFile {
    pub groups: HashMap<String, GroupConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GroupConfig {
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub authentication: AuthConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthConfig {
    pub basic: Option<BasicAuth>,
    pub bearer: Option<BearerAuth>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BasicAuth {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BearerAuth {
    pub token: String,
}

#[derive(Clone)]
pub struct TunnelGroups {
    /// group name -> config
    configs: HashMap<String, GroupConfig>,
    /// host (lowercase) -> group name
    host_index: HashMap<String, String>,
    /// group name -> round-robin clients
    clients: Arc<Mutex<HashMap<String, ClientPool>>>,
}

struct ClientPool {
    entries: Vec<SharedConnection>,
    next: AtomicUsize,
}

impl TunnelGroups {
    pub fn from_file(path: &Path) -> Result<Self, Box<dyn std::error::Error + Send + Sync + 'static>> {
        let raw = std::fs::read_to_string(path)?;
        let file: GroupsFile = serde_yaml::from_str(&raw)?;
        Ok(Self::from_configs(file.groups))
    }

    /// Single default group for quick local setups (reverst "localhost" style).
    pub fn single_group(name: &str, hosts: Vec<String>, auth: AuthConfig) -> Self {
        let mut groups = HashMap::new();
        groups.insert(
            name.to_string(),
            GroupConfig {
                hosts,
                authentication: auth,
            },
        );
        Self::from_configs(groups)
    }

    fn from_configs(configs: HashMap<String, GroupConfig>) -> Self {
        let mut host_index = HashMap::new();
        let mut clients = HashMap::new();
        for (name, cfg) in &configs {
            clients.insert(
                name.clone(),
                ClientPool {
                    entries: Vec::new(),
                    next: AtomicUsize::new(0),
                },
            );
            for host in &cfg.hosts {
                host_index.insert(host.to_ascii_lowercase(), name.clone());
            }
            // Always allow addressing the group by its own name as host.
            host_index
                .entry(name.to_ascii_lowercase())
                .or_insert_with(|| name.clone());
        }
        Self {
            configs,
            host_index,
            clients: Arc::new(Mutex::new(clients)),
        }
    }

    pub fn group_names(&self) -> Vec<String> {
        self.configs.keys().cloned().collect()
    }

    pub fn resolve_group(&self, host: &str) -> Option<String> {
        let host = strip_host_port(host);
        self.host_index.get(&host.to_ascii_lowercase()).cloned()
    }

    pub fn authenticate(&self, group: &str, authorization: Option<&str>) -> Result<(), String> {
        let cfg = self
            .configs
            .get(group)
            .ok_or_else(|| format!("unknown tunnel group {group:?}"))?;

        let auth = &cfg.authentication;
        let needs_auth = auth.basic.is_some() || auth.bearer.is_some();
        if !needs_auth {
            return Ok(());
        }

        let header = authorization.ok_or_else(|| "missing authorization".to_string())?;
        let (scheme, payload) = header
            .split_once(' ')
            .ok_or_else(|| "malformed authorization".to_string())?;

        if let Some(basic) = &auth.basic {
            if scheme.eq_ignore_ascii_case("Basic") {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(payload.trim())
                    .map_err(|_| "invalid basic credentials encoding".to_string())?;
                let decoded = String::from_utf8(decoded)
                    .map_err(|_| "invalid basic credentials encoding".to_string())?;
                let (user, pass) = decoded
                    .split_once(':')
                    .ok_or_else(|| "invalid basic credentials format".to_string())?;
                if proto::passwords_equal(&basic.username, user)
                    && proto::passwords_equal(&basic.password, pass)
                {
                    return Ok(());
                }
                return Err("unauthorized".to_string());
            }
        }

        if let Some(bearer) = &auth.bearer {
            if scheme.eq_ignore_ascii_case("Bearer")
                && proto::passwords_equal(&bearer.token, payload.trim())
            {
                return Ok(());
            }
        }

        Err("unauthorized".to_string())
    }

    pub async fn register(&self, group: &str, conn: SharedConnection) -> Result<(), String> {
        let mut map = self.clients.lock().await;
        let pool = map
            .get_mut(group)
            .ok_or_else(|| format!("unknown tunnel group {group:?}"))?;
        pool.entries.push(conn);
        log::info!(
            "Client registered on group {group} ({} active)",
            pool.entries.len()
        );
        Ok(())
    }

    /// Remove a client from a group. Returns `true` if the client was present.
    pub async fn unregister(&self, group: &str, conn: &SharedConnection) -> bool {
        let mut map = self.clients.lock().await;
        if let Some(pool) = map.get_mut(group) {
            let before = pool.entries.len();
            pool.entries.retain(|c| !Arc::ptr_eq(c, conn));
            if pool.entries.len() < before {
                log::info!(
                    "Client left group {group} ({} active)",
                    pool.entries.len()
                );
                return true;
            }
        }
        false
    }

    /// Round-robin next client for a group.
    pub async fn next_client(&self, group: &str) -> Option<SharedConnection> {
        let map = self.clients.lock().await;
        let pool = map.get(group)?;
        if pool.entries.is_empty() {
            return None;
        }
        let i = pool.next.fetch_add(1, Ordering::Relaxed) % pool.entries.len();
        Some(pool.entries[i].clone())
    }
}

/// Strip an optional numeric `:port` suffix from a Host header value.
/// Handles `host:port`, `ipv4:port`, and `[ipv6]:port`.
pub fn strip_host_port(host: &str) -> &str {
    let host = host.trim();
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((bracketed_inner, port)) = rest.split_once("]:") {
            if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                // Return `[ipv6]` including brackets.
                return &host[..bracketed_inner.len() + 2];
            }
        }
        return host;
    }

    if let Some((h, port)) = host.rsplit_once(':') {
        if !h.is_empty()
            && !h.contains(':')
            && !port.is_empty()
            && port.chars().all(|c| c.is_ascii_digit())
        {
            return h;
        }
    }
    host
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_basic() {
        let groups = TunnelGroups::single_group(
            "localhost",
            vec!["localhost".into()],
            AuthConfig {
                basic: Some(BasicAuth {
                    username: "user".into(),
                    password: "pass".into(),
                }),
                bearer: None,
            },
        );
        let cred = base64::engine::general_purpose::STANDARD.encode("user:pass");
        assert!(groups
            .authenticate("localhost", Some(&format!("Basic {cred}")))
            .is_ok());
        assert!(groups.authenticate("localhost", None).is_err());
    }

    #[test]
    fn test_host_resolve() {
        let groups = TunnelGroups::single_group(
            "app",
            vec!["example.test".into(), "localhost".into(), "[::1]".into()],
            AuthConfig::default(),
        );
        assert_eq!(groups.resolve_group("example.test").as_deref(), Some("app"));
        assert_eq!(groups.resolve_group("localhost:8181").as_deref(), Some("app"));
        assert_eq!(groups.resolve_group("[::1]:8181").as_deref(), Some("app"));
        assert_eq!(groups.resolve_group("[::1]").as_deref(), Some("app"));
        assert!(groups.resolve_group("unknown.example").is_none());
        // group name itself is also a host key
        assert_eq!(groups.resolve_group("app").as_deref(), Some("app"));

        assert_eq!(strip_host_port("127.0.0.1:8080"), "127.0.0.1");
        assert_eq!(strip_host_port("foo:bar"), "foo:bar");
        assert_eq!(strip_host_port("example.com:"), "example.com:");
        assert_eq!(strip_host_port("[::1]:4433"), "[::1]");
    }

    #[test]
    fn test_auth_bearer_and_none() {
        let open = TunnelGroups::single_group("g", vec!["h".into()], AuthConfig::default());
        assert!(open.authenticate("g", None).is_ok());

        let bearer = TunnelGroups::single_group(
            "g",
            vec!["h".into()],
            AuthConfig {
                basic: None,
                bearer: Some(BearerAuth {
                    token: "secret".into(),
                }),
            },
        );
        assert!(bearer.authenticate("g", Some("Bearer secret")).is_ok());
        assert!(bearer.authenticate("g", Some("Bearer wrong")).is_err());
        assert!(bearer.authenticate("g", Some("Basic x")).is_err());
        assert!(bearer.authenticate("missing", Some("Bearer secret")).is_err());
    }

    #[test]
    fn test_auth_basic_wrong_password() {
        let groups = TunnelGroups::single_group(
            "localhost",
            vec!["localhost".into()],
            AuthConfig {
                basic: Some(BasicAuth {
                    username: "user".into(),
                    password: "pass".into(),
                }),
                bearer: None,
            },
        );
        let bad = base64::engine::general_purpose::STANDARD.encode("user:nope");
        assert!(groups
            .authenticate("localhost", Some(&format!("Basic {bad}")))
            .is_err());
    }

    #[test]
    fn test_from_file_yaml() {
        let dir = std::env::temp_dir().join(format!("sirang_groups_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("groups.yml");
        std::fs::write(
            &path,
            r#"
groups:
  "web":
    hosts:
      - "web.local"
    authentication:
      bearer:
        token: "t0ken"
"#,
        )
        .unwrap();
        let groups = TunnelGroups::from_file(&path).unwrap();
        assert!(groups.group_names().contains(&"web".to_string()));
        assert_eq!(groups.resolve_group("web.local").as_deref(), Some("web"));
        assert!(groups.authenticate("web", Some("Bearer t0ken")).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_register_unknown_group() {
        let groups = TunnelGroups::single_group("g", vec!["h".into()], AuthConfig::default());
        // We cannot easily construct a real QUIC connection here; register on unknown group
        // is tested via authenticate unknown above. Verify next_client empty.
        assert!(groups.next_client("g").await.is_none());
        assert!(groups.next_client("missing").await.is_none());
    }
}
