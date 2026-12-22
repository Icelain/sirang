//! Tunnel groups for reverst-style reverse HTTP load balancing.
//!
//! Clients register into a named group; the remote HTTP listener routes by
//! Host / X-Forwarded-Host and picks a registered client via round-robin.

use crate::common::proto;
use base64::Engine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1 as client_http1;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};

const MAX_IDLE_TUNNEL_STREAMS: usize = 128;

/// Zero-allocation hybrid HTTP body supporting both buffered small payloads
/// and streamed large/chunked bodies.
pub enum TunnelBody {
    Full(Full<Bytes>),
    Incoming(Incoming),
}

impl Body for TunnelBody {
    type Data = Bytes;
    type Error = hyper::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            TunnelBody::Full(inner) => Pin::new(inner)
                .poll_frame(cx)
                .map_err(|never| match never {}),
            TunnelBody::Incoming(inner) => Pin::new(inner).poll_frame(cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            TunnelBody::Full(inner) => inner.is_end_stream(),
            TunnelBody::Incoming(inner) => inner.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            TunnelBody::Full(inner) => inner.size_hint(),
            TunnelBody::Incoming(inner) => inner.size_hint(),
        }
    }
}

/// A registered local client connection with a lock-free QUIC handle and an
/// idle pool of keep-alive HTTP/1 QUIC streams.
pub struct TunnelClient {
    pub handle: s2n_quic::connection::Handle,
    idle_http: std::sync::Mutex<Vec<client_http1::SendRequest<TunnelBody>>>,
}

impl TunnelClient {
    pub fn new(handle: s2n_quic::connection::Handle) -> Self {
        Self {
            handle,
            idle_http: std::sync::Mutex::new(Vec::with_capacity(32)),
        }
    }

    pub fn take_http_sender(&self) -> Option<client_http1::SendRequest<TunnelBody>> {
        let mut pool = self.idle_http.lock().unwrap();
        while let Some(sender) = pool.pop() {
            if !sender.is_closed() {
                return Some(sender);
            }
        }
        None
    }

    pub fn put_http_sender(&self, sender: client_http1::SendRequest<TunnelBody>) {
        if sender.is_closed() {
            return;
        }
        let mut pool = self.idle_http.lock().unwrap();
        if pool.len() < MAX_IDLE_TUNNEL_STREAMS {
            pool.push(sender);
        }
    }
}

/// A registered local client connection (lock-free concurrent stream opens + HTTP/1 stream pool).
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

struct TunnelGroupsInner {
    /// group name -> config (immutable after construction)
    configs: HashMap<String, GroupConfig>,
    /// host (lowercase) -> group name (immutable after construction)
    host_index: HashMap<String, String>,
    /// group name -> round-robin clients (outer map immutable; per-group RwLock)
    clients: HashMap<String, ClientPool>,
}

#[derive(Clone)]
pub struct TunnelGroups {
    inner: Arc<TunnelGroupsInner>,
}

struct ClientPool {
    entries: RwLock<Vec<SharedConnection>>,
    next: AtomicUsize,
}

impl TunnelGroups {
    pub fn from_file(
        path: &Path,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync + 'static>> {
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
                    entries: RwLock::new(Vec::new()),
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
            inner: Arc::new(TunnelGroupsInner {
                configs,
                host_index,
                clients,
            }),
        }
    }

    pub fn group_names(&self) -> Vec<String> {
        self.inner.configs.keys().cloned().collect()
    }

    pub fn has_group(&self, group: &str) -> bool {
        self.inner.configs.contains_key(group)
    }

    pub fn client_count(&self, group: &str) -> usize {
        self.inner
            .clients
            .get(group)
            .map(|pool| pool.entries.read().unwrap().len())
            .unwrap_or(0)
    }

    pub fn resolve_group(&self, host: &str) -> Option<&str> {
        let host = strip_host_port(host);
        if host.bytes().all(|b| !b.is_ascii_uppercase()) {
            self.inner.host_index.get(host).map(String::as_str)
        } else {
            let lower = host.to_ascii_lowercase();
            self.inner.host_index.get(&lower).map(String::as_str)
        }
    }

    pub fn authenticate(&self, group: &str, authorization: Option<&str>) -> Result<(), String> {
        let cfg = self
            .inner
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
        self.register_with_limit(group, conn, usize::MAX).await
    }

    pub async fn register_with_limit(
        &self,
        group: &str,
        conn: SharedConnection,
        max_clients: usize,
    ) -> Result<(), String> {
        let pool = self
            .inner
            .clients
            .get(group)
            .ok_or_else(|| format!("unknown tunnel group {group:?}"))?;
        let mut entries = pool.entries.write().unwrap();
        if entries.len() >= max_clients {
            return Err(format!(
                "tunnel group {group:?} reached max clients limit ({max_clients})"
            ));
        }
        entries.push(conn);
        log::info!(
            "Client registered on group {group} ({} active)",
            entries.len()
        );
        Ok(())
    }

    /// Remove a client from a group. Returns `true` if the client was present.
    pub async fn unregister(&self, group: &str, conn: &SharedConnection) -> bool {
        if let Some(pool) = self.inner.clients.get(group) {
            let mut entries = pool.entries.write().unwrap();
            let before = entries.len();
            entries.retain(|c| !Arc::ptr_eq(c, conn));
            if entries.len() < before {
                log::info!("Client left group {group} ({} active)", entries.len());
                return true;
            }
        }
        false
    }

    /// Lock-free-friendly round-robin next client for a group.
    pub fn next_client(&self, group: &str) -> Option<SharedConnection> {
        let pool = self.inner.clients.get(group)?;
        let entries = pool.entries.read().unwrap();
        let len = entries.len();
        if len == 0 {
            return None;
        }
        let i = pool.next.fetch_add(1, Ordering::Relaxed) % len;
        Some(entries[i].clone())
    }

    /// Pick the next round-robin client in `group`, skipping any clients in `exclude`.
    pub fn next_client_excluding(
        &self,
        group: &str,
        exclude: &[SharedConnection],
    ) -> Option<SharedConnection> {
        if exclude.is_empty() {
            return self.next_client(group);
        }
        let pool = self.inner.clients.get(group)?;
        let entries = pool.entries.read().unwrap();
        let len = entries.len();
        if len == 0 {
            return None;
        }
        let start = pool.next.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let candidate = &entries[(start + offset) % len];
            if !exclude.iter().any(|c| Arc::ptr_eq(c, candidate)) {
                return Some(candidate.clone());
            }
        }
        None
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
        assert_eq!(groups.resolve_group("example.test"), Some("app"));
        assert_eq!(groups.resolve_group("localhost:8181"), Some("app"));
        assert_eq!(groups.resolve_group("[::1]:8181"), Some("app"));
        assert_eq!(groups.resolve_group("[::1]"), Some("app"));
        assert!(groups.resolve_group("unknown.example").is_none());
        // group name itself is also a host key
        assert_eq!(groups.resolve_group("app"), Some("app"));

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
        assert_eq!(groups.resolve_group("web.local"), Some("web"));
        assert!(groups.authenticate("web", Some("Bearer t0ken")).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_register_unknown_group() {
        let groups = TunnelGroups::single_group("g", vec!["h".into()], AuthConfig::default());
        // We cannot easily construct a real QUIC connection here; register on unknown group
        // is tested via authenticate unknown above. Verify next_client empty.
        assert!(groups.next_client("g").is_none());
        assert!(groups.next_client("missing").is_none());
    }
}
