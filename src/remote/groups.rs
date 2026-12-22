//! Tunnel groups for reverst-style reverse HTTP load balancing.
//!
//! Clients register into a named group; the remote HTTP listener routes by
//! Host / X-Forwarded-Host and picks a registered client via round-robin.

use crate::common::proto;
use crate::remote::jwt::JwtVerifier;
use base64::Engine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1 as client_http1;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GroupsFile {
    pub groups: HashMap<String, GroupConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GroupConfig {
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub authentication: AuthConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthConfig {
    #[serde(default)]
    pub basic: Option<BasicAuth>,
    #[serde(default)]
    pub bearer: Option<BearerAuth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicAuth {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BearerAuth {
    pub token: String,
}

/// Public snapshot of a group for the management Admin API (secrets redacted).
#[derive(Debug, Clone, Serialize)]
pub struct GroupInfo {
    pub name: String,
    pub hosts: Vec<String>,
    pub active_clients: usize,
    pub dynamic: bool,
    pub auth_modes: Vec<&'static str>,
}

/// Summary of a hot-reload operation from a YAML groups file.
#[derive(Debug, Clone, Serialize)]
pub struct ReloadSummary {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub total_groups: usize,
}

struct GroupEntry {
    name: Arc<str>,
    config: GroupConfig,
    dynamic: bool,
    clients: Vec<SharedConnection>,
    next: AtomicUsize,
}

struct RouteTable {
    /// group name -> group entry
    groups: HashMap<String, GroupEntry>,
    /// host (lowercase) -> canonical group name
    host_index: HashMap<String, Arc<str>>,
}

impl RouteTable {
    fn new() -> Self {
        Self {
            groups: HashMap::new(),
            host_index: HashMap::new(),
        }
    }

    fn canonical_hosts(name: &str, hosts: &[String]) -> Vec<String> {
        let mut out = Vec::with_capacity(hosts.len() + 1);
        let mut seen = HashSet::new();
        for h in hosts {
            let lower = h.trim().to_ascii_lowercase();
            if !lower.is_empty() && seen.insert(lower.clone()) {
                out.push(lower);
            }
        }
        let group_lower = name.trim().to_ascii_lowercase();
        if !group_lower.is_empty() && seen.insert(group_lower.clone()) {
            out.push(group_lower);
        }
        out
    }

    fn rebuild_host_index(&mut self) {
        self.host_index.clear();
        // Insert dynamic groups first, then static groups, so static config deterministically
        // takes precedence if a host is later claimed statically.
        for is_static in [false, true] {
            for entry in self.groups.values().filter(|e| e.dynamic != is_static) {
                for host in Self::canonical_hosts(&entry.name, &entry.config.hosts) {
                    self.host_index.insert(host, entry.name.clone());
                }
            }
        }
    }

    fn upsert_group_inner(
        &mut self,
        name: String,
        config: GroupConfig,
        dynamic: bool,
    ) -> Result<bool, String> {
        if name.is_empty() || name.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err("invalid group name".into());
        }
        // Prevent hijacking hosts owned by another group.
        let desired_hosts = Self::canonical_hosts(&name, &config.hosts);
        for host in &desired_hosts {
            if let Some(owner) = self.host_index.get(host) {
                if owner.as_ref() != name.as_str() {
                    return Err(format!(
                        "host {host:?} is already bound to group {:?}",
                        owner.as_ref()
                    ));
                }
            }
        }

        let existed = if let Some(existing) = self.groups.get_mut(&name) {
            existing.config = config;
            existing.dynamic = dynamic;
            true
        } else {
            let arc_name: Arc<str> = Arc::from(name.as_str());
            self.groups.insert(
                name,
                GroupEntry {
                    name: arc_name,
                    config,
                    dynamic,
                    clients: Vec::new(),
                    next: AtomicUsize::new(0),
                },
            );
            false
        };
        self.rebuild_host_index();
        Ok(existed)
    }

    fn remove_group_inner(&mut self, name: &str) -> Option<Vec<SharedConnection>> {
        let entry = self.groups.remove(name)?;
        self.rebuild_host_index();
        Some(entry.clients)
    }
}

#[derive(Clone)]
pub struct TunnelGroups {
    inner: Arc<RwLock<RouteTable>>,
    jwt_verifier: Arc<RwLock<Option<JwtVerifier>>>,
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
        let mut table = RouteTable::new();
        for (name, cfg) in configs {
            let arc_name: Arc<str> = Arc::from(name.as_str());
            table.groups.insert(
                name,
                GroupEntry {
                    name: arc_name,
                    config: cfg,
                    dynamic: false,
                    clients: Vec::new(),
                    next: AtomicUsize::new(0),
                },
            );
        }
        table.rebuild_host_index();
        Self {
            inner: Arc::new(RwLock::new(table)),
            jwt_verifier: Arc::new(RwLock::new(None)),
        }
    }

    /// Attach an HS256 JWT verifier for stateless SaaS registration tokens.
    pub fn set_jwt_verifier(&self, verifier: JwtVerifier) {
        *self.jwt_verifier.write().unwrap() = Some(verifier);
    }

    pub fn group_names(&self) -> Vec<String> {
        let table = self.inner.read().unwrap();
        table.groups.keys().cloned().collect()
    }

    pub fn has_group(&self, group: &str) -> bool {
        let table = self.inner.read().unwrap();
        table.groups.contains_key(group)
    }

    pub fn client_count(&self, group: &str) -> usize {
        let table = self.inner.read().unwrap();
        table
            .groups
            .get(group)
            .map(|entry| entry.clients.len())
            .unwrap_or(0)
    }

    pub fn resolve_group(&self, host: &str) -> Option<Arc<str>> {
        let host = strip_host_port(host);
        let table = self.inner.read().unwrap();
        if host.bytes().all(|b| !b.is_ascii_uppercase()) {
            table.host_index.get(host).cloned()
        } else {
            let lower = host.to_ascii_lowercase();
            table.host_index.get(&lower).cloned()
        }
    }

    /// Single-read-lock hot-path lookup returning `(group_name, first_client, active_count)`.
    #[inline]
    pub fn resolve_and_pick(&self, host: &str) -> Option<(Arc<str>, Option<SharedConnection>, usize)> {
        let host = strip_host_port(host);
        let table = self.inner.read().unwrap();
        let group_name = if host.bytes().all(|b| !b.is_ascii_uppercase()) {
            table.host_index.get(host)?
        } else {
            let lower = host.to_ascii_lowercase();
            table.host_index.get(&lower)?
        };
        let entry = table.groups.get(group_name.as_ref())?;
        let len = entry.clients.len();
        if len == 0 {
            return Some((group_name.clone(), None, 0));
        }
        let client = if len == 1 {
            entry.clients[0].clone()
        } else {
            let i = entry.next.fetch_add(1, Ordering::Relaxed) % len;
            entry.clients[i].clone()
        };
        Some((group_name.clone(), Some(client), len))
    }

    /// Dynamically create or update a static group at runtime without restarting.
    pub fn upsert_group(&self, name: String, config: GroupConfig) -> Result<bool, String> {
        let mut table = self.inner.write().unwrap();
        table.upsert_group_inner(name, config, false)
    }

    /// Dynamically remove a group and forcefully close all its active tunnel clients.
    /// Returns `Some(kicked_count)` if the group existed, or `None` if it did not.
    pub fn remove_group_and_count(&self, name: &str) -> Option<usize> {
        let kicked = {
            let mut table = self.inner.write().unwrap();
            table.remove_group_inner(name)
        };
        kicked.map(|clients| {
            let count = clients.len();
            for client in clients {
                client.handle.close(0u32.into());
            }
            count
        })
    }

    /// Dynamically remove a group and forcefully close all its active tunnel clients.
    pub fn remove_group(&self, name: &str) -> bool {
        self.remove_group_and_count(name).is_some()
    }

    /// Prune a dynamic group if it currently has zero registered clients (used on failed
    /// post-auth registration paths so rejected clients never leave empty dynamic groups).
    pub fn prune_if_empty_dynamic(&self, group: &str) {
        let mut table = self.inner.write().unwrap();
        if let Some(entry) = table.groups.get(group) {
            if entry.dynamic && entry.clients.is_empty() {
                table.groups.remove(group);
                table.rebuild_host_index();
            }
        }
    }

    /// Forcefully disconnect all active tunnel clients in `name` (instant revocation).
    pub fn kick_group_clients(&self, name: &str) -> Result<usize, String> {
        let clients = {
            let mut table = self.inner.write().unwrap();
            let entry = table
                .groups
                .get_mut(name)
                .ok_or_else(|| format!("unknown tunnel group {name:?}"))?;
            std::mem::take(&mut entry.clients)
        };
        let count = clients.len();
        for client in clients {
            client.handle.close(0u32.into());
        }
        Ok(count)
    }

    /// Hot-reload static groups from a YAML file while preserving active clients in
    /// retained groups and closing clients in removed groups.
    /// Returns `(summary, removed_group_client_counts)` so callers can reconcile metrics.
    pub fn reload_from_file_with_counts(
        &self,
        path: &Path,
    ) -> Result<(ReloadSummary, Vec<(String, usize)>), String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let file: GroupsFile = serde_yaml::from_str(&raw)
            .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;

        // Validate no duplicate hosts across distinct static groups in the new file.
        let mut seen_hosts: HashMap<String, String> = HashMap::new();
        for (name, cfg) in &file.groups {
            if name.is_empty() || name.bytes().any(|b| b <= b' ' || b == 0x7f) {
                return Err(format!("invalid group name {name:?} in {}", path.display()));
            }
            for host in RouteTable::canonical_hosts(name, &cfg.hosts) {
                if let Some(prev) = seen_hosts.insert(host.clone(), name.clone()) {
                    if prev != *name {
                        return Err(format!(
                            "duplicate host {host:?} configured in both {prev:?} and {name:?}"
                        ));
                    }
                }
            }
        }

        let mut kicked_clients = Vec::new();
        let mut removed_counts = Vec::new();
        let summary = {
            let mut table = self.inner.write().unwrap();
            let mut added = 0usize;
            let mut updated = 0usize;
            let mut removed = 0usize;

            let new_names: HashSet<String> = file.groups.keys().cloned().collect();
            let to_remove: Vec<String> = table
                .groups
                .iter()
                .filter(|(name, entry)| !entry.dynamic && !new_names.contains(*name))
                .map(|(name, _)| name.clone())
                .collect();

            for name in to_remove {
                if let Some(mut clients) = table.remove_group_inner(&name) {
                    if !clients.is_empty() {
                        removed_counts.push((name, clients.len()));
                    }
                    kicked_clients.append(&mut clients);
                    removed += 1;
                }
            }

            for (name, cfg) in file.groups {
                if let Some(existing) = table.groups.get_mut(&name) {
                    existing.config = cfg;
                    existing.dynamic = false;
                    updated += 1;
                } else {
                    let arc_name: Arc<str> = Arc::from(name.as_str());
                    table.groups.insert(
                        name,
                        GroupEntry {
                            name: arc_name,
                            config: cfg,
                            dynamic: false,
                            clients: Vec::new(),
                            next: AtomicUsize::new(0),
                        },
                    );
                    added += 1;
                }
            }
            table.rebuild_host_index();

            ReloadSummary {
                added,
                updated,
                removed,
                total_groups: table.groups.len(),
            }
        };

        for client in kicked_clients {
            client.handle.close(0u32.into());
        }

        Ok((summary, removed_counts))
    }

    /// Hot-reload static groups from a YAML file.
    pub fn reload_from_file(&self, path: &Path) -> Result<ReloadSummary, String> {
        self.reload_from_file_with_counts(path).map(|(s, _)| s)
    }

    /// Snapshot of all groups for the management Admin API (secrets never exposed).
    pub fn list_groups_snapshot(&self) -> Vec<GroupInfo> {
        let table = self.inner.read().unwrap();
        let mut out: Vec<GroupInfo> = table
            .groups
            .values()
            .map(|entry| {
                let mut auth_modes = Vec::new();
                if entry.config.authentication.basic.is_some() {
                    auth_modes.push("basic");
                }
                if entry.config.authentication.bearer.is_some() {
                    auth_modes.push("bearer");
                }
                GroupInfo {
                    name: entry.name.to_string(),
                    hosts: RouteTable::canonical_hosts(&entry.name, &entry.config.hosts),
                    active_clients: entry.clients.len(),
                    dynamic: entry.dynamic,
                    auth_modes,
                }
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Authenticate a client against a group (supports static Basic/Bearer AND HS256 JWTs,
    /// including dynamic host provisioning from signed JWT claims).
    pub fn authenticate(&self, group: &str, authorization: Option<&str>) -> Result<(), String> {
        // Check existing group under read lock.
        let existing = {
            let table = self.inner.read().unwrap();
            table
                .groups
                .get(group)
                .map(|e| (e.config.authentication.clone(), e.dynamic))
        };

        if let Some((auth, is_dynamic)) = existing {
            if is_dynamic {
                // Dynamic JWT-provisioned groups always require a valid JWT matching the group.
                let verifier = self
                    .jwt_verifier
                    .read()
                    .unwrap()
                    .clone()
                    .ok_or_else(|| "unauthorized".to_string())?;
                let header = authorization.ok_or_else(|| "missing authorization".to_string())?;
                let (scheme, payload) = header
                    .split_once(' ')
                    .ok_or_else(|| "malformed authorization".to_string())?;
                if !scheme.eq_ignore_ascii_case("Bearer") {
                    return Err("unauthorized".to_string());
                }
                let claims = verifier
                    .verify(payload.trim())
                    .map_err(|e| format!("unauthorized: {e}"))?;
                if claims.group != group {
                    return Err("unauthorized: jwt group mismatch".to_string());
                }
                return Ok(());
            }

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

            // Fall through to JWT verification if a JWT verifier is configured and Bearer was supplied.
            if scheme.eq_ignore_ascii_case("Bearer") {
                if let Some(verifier) = self.jwt_verifier.read().unwrap().as_ref() {
                    if let Ok(claims) = verifier.verify(payload.trim()) {
                        if claims.group == group {
                            return Ok(());
                        }
                    }
                }
            }

            return Err("unauthorized".to_string());
        }

        // Group not statically configured: allow dynamic provisioning via signed HS256 JWT.
        if let Some(verifier) = self.jwt_verifier.read().unwrap().clone() {
            if let Some(header) = authorization {
                if let Some((scheme, payload)) = header.split_once(' ') {
                    if scheme.eq_ignore_ascii_case("Bearer") {
                        let claims = verifier
                            .verify(payload.trim())
                            .map_err(|e| format!("unauthorized: {e}"))?;
                        if claims.group != group {
                            return Err("unauthorized: jwt group mismatch".to_string());
                        }
                        let mut table = self.inner.write().unwrap();
                        if !table.groups.contains_key(group) {
                            table.upsert_group_inner(
                                group.to_string(),
                                GroupConfig {
                                    hosts: claims.hosts,
                                    authentication: AuthConfig::default(),
                                },
                                true,
                            )?;
                        }
                        return Ok(());
                    }
                }
            }
        }

        Err(format!("unknown tunnel group {group:?}"))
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
        let mut table = self.inner.write().unwrap();
        let entry = table
            .groups
            .get_mut(group)
            .ok_or_else(|| format!("unknown tunnel group {group:?}"))?;
        if entry.clients.len() >= max_clients {
            return Err(format!(
                "tunnel group {group:?} reached max clients limit ({max_clients})"
            ));
        }
        entry.clients.push(conn);
        log::info!(
            "Client registered on group {group} ({} active)",
            entry.clients.len()
        );
        Ok(())
    }

    /// Remove a client from a group. Returns `true` if the client was present.
    /// Empty dynamic (JWT-provisioned) groups are automatically pruned.
    pub async fn unregister(&self, group: &str, conn: &SharedConnection) -> bool {
        let mut table = self.inner.write().unwrap();
        let Some(entry) = table.groups.get_mut(group) else {
            return false;
        };
        let before = entry.clients.len();
        entry.clients.retain(|c| !Arc::ptr_eq(c, conn));
        let removed = entry.clients.len() < before;
        if removed {
            log::info!("Client left group {group} ({} active)", entry.clients.len());
        }
        if entry.dynamic && entry.clients.is_empty() {
            table.groups.remove(group);
            table.rebuild_host_index();
            log::info!("Pruned empty dynamic tunnel group {group}");
        }
        removed
    }

    /// Lock-free-friendly round-robin next client for a group.
    pub fn next_client(&self, group: &str) -> Option<SharedConnection> {
        let table = self.inner.read().unwrap();
        let entry = table.groups.get(group)?;
        let len = entry.clients.len();
        if len == 0 {
            return None;
        }
        if len == 1 {
            return Some(entry.clients[0].clone());
        }
        let i = entry.next.fetch_add(1, Ordering::Relaxed) % len;
        Some(entry.clients[i].clone())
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
        let table = self.inner.read().unwrap();
        let entry = table.groups.get(group)?;
        let len = entry.clients.len();
        if len == 0 {
            return None;
        }
        let start = entry.next.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let candidate = &entry.clients[(start + offset) % len];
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

        // Hot-reload: update web hosts, add api group
        std::fs::write(
            &path,
            r#"
groups:
  "web":
    hosts:
      - "web2.local"
  "api":
    hosts:
      - "api.local"
"#,
        )
        .unwrap();
        let summary = groups.reload_from_file(&path).unwrap();
        assert_eq!(summary.added, 1);
        assert_eq!(summary.updated, 1);
        assert_eq!(summary.removed, 0);
        assert!(groups.resolve_group("web.local").is_none());
        assert_eq!(groups.resolve_group("web2.local").as_deref(), Some("web"));
        assert_eq!(groups.resolve_group("api.local").as_deref(), Some("api"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_dynamic_upsert_remove_and_jwt_provisioning() {
        use crate::remote::jwt::{sign_hs256, JwtClaims, JwtVerifier};

        let groups = TunnelGroups::single_group(
            "static-app",
            vec!["static.example.com".into()],
            AuthConfig::default(),
        );
        let secret = b"jwt-test-secret";
        groups.set_jwt_verifier(JwtVerifier::new_hs256(secret));

        // Upsert new dynamic/admin group and prevent host hijacking.
        groups
            .upsert_group(
                "beta".into(),
                GroupConfig {
                    hosts: vec!["beta.example.com".into()],
                    authentication: AuthConfig::default(),
                },
            )
            .unwrap();
        assert_eq!(
            groups.resolve_group("beta.example.com").as_deref(),
            Some("beta")
        );
        assert!(groups
            .upsert_group(
                "hijack".into(),
                GroupConfig {
                    hosts: vec!["beta.example.com".into()],
                    authentication: AuthConfig::default(),
                },
            )
            .is_err());

        // Signed JWT dynamically provisions a new tenant group & hosts.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let jwt = sign_hs256(
            secret,
            &JwtClaims {
                sub: Some("user-1".into()),
                group: "tenant-1".into(),
                hosts: vec!["tenant-1.example.com".into()],
                exp: now + 300,
                nbf: None,
                iat: Some(now),
            },
        )
        .unwrap();
        assert!(groups
            .authenticate("tenant-1", Some(&format!("Bearer {jwt}")))
            .is_ok());
        assert_eq!(
            groups.resolve_group("tenant-1.example.com").as_deref(),
            Some("tenant-1")
        );
        // Unauthenticated client cannot join the dynamic JWT group!
        assert!(groups.authenticate("tenant-1", None).is_err());
        // Valid JWT can join again.
        assert!(groups
            .authenticate("tenant-1", Some(&format!("Bearer {jwt}")))
            .is_ok());

        // JWT cannot hijack a static host.
        let hijack_jwt = sign_hs256(
            secret,
            &JwtClaims {
                sub: None,
                group: "evil".into(),
                hosts: vec!["static.example.com".into()],
                exp: now + 300,
                nbf: None,
                iat: None,
            },
        )
        .unwrap();
        assert!(groups
            .authenticate("evil", Some(&format!("Bearer {hijack_jwt}")))
            .is_err());

        // Remove group works.
        assert!(groups.remove_group("beta"));
        assert!(groups.resolve_group("beta.example.com").is_none());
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
