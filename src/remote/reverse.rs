use super::config::{IpNet, RemoteConfig};
use super::groups::{strip_host_port, SharedConnection, TunnelBody, TunnelClient, TunnelGroups};
use super::jwt::JwtVerifier;
use super::metrics::{self, AdminContext, Metrics};
use crate::{
    cert,
    common::{proto, wait_for_shutdown},
    errors::GenericError,
    quic,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1 as client_http1;
use hyper::header::{HeaderMap, HeaderName, HeaderValue, CONNECTION, CONTENT_TYPE, HOST, UPGRADE, VIA};
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto as server_auto;
use s2n_quic::stream::BidirectionalStream;
use std::{
    cell::Cell,
    collections::HashMap,
    error::Error,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{
        mpsc::{self, Sender},
        watch, Semaphore,
    },
};

const MAX_AUTH_FAILURES_PER_WINDOW: u32 = 10;
const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_AUTH_IPS: usize = 8192;

static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
static X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
static THREAD_PREFIX_SEQ: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static LOCAL_REQ_ID: Cell<u64> = Cell::new(
        THREAD_PREFIX_SEQ.fetch_add(1, Ordering::Relaxed) << 40
    );
}

#[inline]
fn next_request_id() -> HeaderValue {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let id = LOCAL_REQ_ID.with(|c| {
        let v = c.get();
        c.set(v.wrapping_add(1));
        v
    });
    let mut buf = [0u8; 19];
    buf[0] = b's';
    buf[1] = b'r';
    buf[2] = b'-';
    for i in 0..16 {
        let nibble = ((id >> (60 - i * 4)) & 0x0f) as usize;
        buf[3 + i] = HEX[nibble];
    }
    HeaderValue::from_bytes(&buf).unwrap()
}

#[inline]
fn is_upgrade_request(headers: &HeaderMap) -> bool {
    if !headers.contains_key(UPGRADE) {
        return false;
    }
    headers.get_all(CONNECTION).iter().any(|val| {
        val.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
    })
}

#[inline]
fn is_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let b = ct.as_bytes();
            b.len() >= 17 && b[..17].eq_ignore_ascii_case(b"text/event-stream")
        })
}

/// Bounded per-IP auth failure tracker to throttle brute-force AUTH/REGISTER attempts.
struct AuthRateLimiter {
    entries: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl AuthRateLimiter {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn is_blocked(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else {
            return false;
        };
        let mut map = self.entries.lock().unwrap();
        let now = Instant::now();
        if let Some((count, start)) = map.get(&ip).copied() {
            if now.duration_since(start) >= AUTH_FAILURE_WINDOW {
                map.remove(&ip);
                false
            } else {
                count >= MAX_AUTH_FAILURES_PER_WINDOW
            }
        } else {
            false
        }
    }

    fn record_failure(&self, ip: Option<IpAddr>) {
        let Some(ip) = ip else {
            return;
        };
        let mut map = self.entries.lock().unwrap();
        let now = Instant::now();
        if map.len() >= MAX_TRACKED_AUTH_IPS && !map.contains_key(&ip) {
            map.retain(|_, (_, start)| now.duration_since(*start) < AUTH_FAILURE_WINDOW);
            if map.len() >= MAX_TRACKED_AUTH_IPS {
                return;
            }
        }
        let entry = map.entry(ip).or_insert((0, now));
        if now.duration_since(entry.1) >= AUTH_FAILURE_WINDOW {
            *entry = (1, now);
        } else {
            entry.0 = entry.0.saturating_add(1);
        }
    }

    fn clear(&self, ip: Option<IpAddr>) {
        if let Some(ip) = ip {
            self.entries.lock().unwrap().remove(&ip);
        }
    }
}

pub async fn reverse_remote_with_shutdown(
    config: RemoteConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    if config.insecure_cert_server {
        log::warn!(
            "Insecure plaintext certificate server enabled on {}; do not expose this port to untrusted networks",
            config.cert_listen_addr()
        );
        cert::serve_cert(config.cert_listen_addr(), config.tls_cert.clone()).await?;
    }

    if let (Some(ref groups), Some(ref secret)) = (&config.tunnel_groups, &config.jwt_secret) {
        groups.set_jwt_verifier(JwtVerifier::new_hs256(secret.as_bytes()));
        log::info!("HS256 JWT registration auth enabled");
    }

    let metrics = Metrics::new();
    if let Some(mgmt) = config.management_address {
        let admin = config.admin_token.as_ref().and_then(|token| {
            config.tunnel_groups.as_ref().map(|groups| AdminContext {
                groups: groups.clone(),
                groups_path: config.groups_path.clone(),
                admin_token: token.clone(),
            })
        });
        metrics::serve_management_with_admin(mgmt, metrics.clone(), admin).await?;
    }

    match (&config.http_address, &config.tunnel_groups) {
        (Some(_), Some(_)) => run_group_http_mode(config, metrics, shutdown_rx).await,
        (Some(_), None) => Err(Box::new(GenericError(
            "http_address requires tunnel_groups to be configured".into(),
        ))),
        (None, Some(_)) => Err(Box::new(GenericError(
            "tunnel_groups requires http_address to be configured".into(),
        ))),
        (None, None) => run_legacy_tcp_mode(config, metrics, shutdown_rx).await,
    }
}

// ---------------------------------------------------------------------------
// Reverst-style: shared HTTP listener + tunnel groups + round-robin clients
// ---------------------------------------------------------------------------

async fn run_group_http_mode(
    config: RemoteConfig,
    metrics: Metrics,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let groups = config.tunnel_groups.clone().expect("group mode");
    let http_addr = config.http_address.expect("group mode");

    // Bind HTTP listener first so a bind error never leaks a running QUIC server.
    let http_listener = TcpListener::bind(http_addr).await?;
    let mut quic_srv = quic::new_quic_server_with_limits(
        config.quic_address,
        &config.tls_cert,
        &config.tls_key,
        &config.quic_limits,
    )
    .await?;

    log::info!("QUIC tunnel listener on {}", config.quic_address);
    log::info!("HTTP reverse-proxy listener on {http_addr} (HTTP/1.1 + HTTP/2 + WebSockets)");
    if let Some(ref path) = config.groups_path {
        log::info!("Loaded tunnel groups from {}", path.display());
    }
    log::info!("Tunnel groups: {:?}", groups.group_names());

    // Hot-reload groups YAML on Unix SIGHUP when `--groups` is configured.
    #[cfg(unix)]
    if let Some(reload_path) = config.groups_path.clone() {
        let groups_reload = groups.clone();
        let metrics_reload = metrics.clone();
        let mut hup_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let Ok(mut hup) = signal(SignalKind::hangup()) else {
                return;
            };
            loop {
                tokio::select! {
                    Some(()) = hup.recv() => {
                        match groups_reload.reload_from_file_with_counts(&reload_path) {
                            Ok((s, removed_counts)) => {
                                for (grp, n) in removed_counts {
                                    for _ in 0..n {
                                        metrics_reload.client_unregistered(&grp);
                                    }
                                }
                                log::info!(
                                    "SIGHUP hot-reloaded {}: added={} updated={} removed={} total={}",
                                    reload_path.display(), s.added, s.updated, s.removed, s.total_groups
                                );
                            }
                            Err(e) => log::error!("SIGHUP reload failed: {e}"),
                        }
                    }
                    _ = wait_for_shutdown(&mut hup_shutdown) => break,
                }
            }
        });
    }

    let groups_accept = groups.clone();
    let metrics_accept = metrics.clone();
    let rate_limiter = Arc::new(AuthRateLimiter::new());
    let cfg_accept = config.clone();
    let mut accept_shutdown = shutdown_rx.clone();
    let quic_task = tokio::spawn(async move {
        loop {
            let conn = tokio::select! {
                res = quic_srv.accept() => match res {
                    Some(c) => c,
                    None => break,
                },
                _ = wait_for_shutdown(&mut accept_shutdown) => break,
            };
            metrics_accept.quic_accepted();
            let groups = groups_accept.clone();
            let metrics = metrics_accept.clone();
            let rate_limiter = rate_limiter.clone();
            let cfg = cfg_accept.clone();
            let client_shutdown = accept_shutdown.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_group_registration(
                    conn,
                    groups,
                    metrics,
                    rate_limiter,
                    cfg,
                    client_shutdown,
                )
                .await
                {
                    log::warn!("Tunnel client session ended: {e}");
                }
            });
        }
        drop(quic_srv);
    });

    let res =
        serve_http_proxy(http_listener, http_addr, groups, metrics, config, &mut shutdown_rx).await;
    if tokio::time::timeout(Duration::from_secs(2), quic_task)
        .await
        .is_err()
    {
        log::debug!("QUIC accept task did not exit within 2s during shutdown");
    }
    res
}

/// Negotiate connect-password authentication on the control stream.
/// Always sends `AuthRequired` (when configured) or `AuthOk` (when not) so
/// clients in both legacy and group modes follow one deadlock-free handshake.
async fn negotiate_connect_auth(
    stream: &mut BidirectionalStream,
    expected: Option<&str>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let Some(expected) = expected else {
        proto::send_command(stream, &proto::ProtoCommand::AuthOk).await?;
        return Ok(());
    };

    proto::send_command(stream, &proto::ProtoCommand::AuthRequired).await?;
    let cmd = proto::recv_command(stream)
        .await?
        .ok_or_else(|| GenericError("client closed during password challenge".into()))?;
    match cmd {
        proto::ProtoCommand::Auth(provided) if proto::passwords_equal(expected, &provided) => {
            proto::send_command(stream, &proto::ProtoCommand::AuthOk).await?;
            log::debug!("Connect password accepted");
            Ok(())
        }
        proto::ProtoCommand::Auth(_) => {
            let _ = proto::send_command(
                stream,
                &proto::ProtoCommand::AuthErr("invalid password".into()),
            )
            .await;
            Err(Box::new(GenericError("invalid connect password".into())))
        }
        proto::ProtoCommand::Register { .. } => {
            let _ = proto::send_command(
                stream,
                &proto::ProtoCommand::AuthErr("password required before REGISTER".into()),
            )
            .await;
            Err(Box::new(GenericError("password required".into())))
        }
        _ => {
            let _ = proto::send_command(
                stream,
                &proto::ProtoCommand::AuthErr("expected AUTH".into()),
            )
            .await;
            Err(Box::new(GenericError("expected AUTH response".into())))
        }
    }
}

async fn handle_group_registration(
    mut quic_conn: s2n_quic::Connection,
    groups: TunnelGroups,
    metrics: Metrics,
    rate_limiter: Arc<AuthRateLimiter>,
    config: RemoteConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let peer_addr = quic_conn.remote_addr().ok();
    let peer_ip = peer_addr.map(|a| a.ip());
    let peer = peer_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| "?".into());

    if rate_limiter.is_blocked(peer_ip) {
        log::warn!("Rejecting rate-limited tunnel client from {peer}");
        metrics.registration(metrics::UNKNOWN_LABEL, "rate_limited");
        return Err(Box::new(GenericError(
            "too many authentication failures; try again later".into(),
        )));
    }

    let (mut reg_stream, group) = tokio::time::timeout(config.handshake_timeout, async {
        let Some(mut reg_stream) = quic_conn.accept_bidirectional_stream().await? else {
            return Ok::<_, Box<dyn Error + Send + Sync + 'static>>(None);
        };

        if let Err(e) =
            negotiate_connect_auth(&mut reg_stream, config.connect_password.as_deref()).await
        {
            if config.connect_password.is_some() {
                rate_limiter.record_failure(peer_ip);
                metrics.registration("_", "unauthorized");
            }
            return Err(e);
        }

        let cmd = match proto::recv_command(&mut reg_stream).await {
            Ok(Some(cmd)) => cmd,
            Ok(None) => return Ok(None),
            Err(e) => {
                metrics.registration("_", "error");
                let _ = proto::send_command(
                    &mut reg_stream,
                    &proto::ProtoCommand::RegisterErr("invalid registration command".into()),
                )
                .await;
                return Err(e);
            }
        };

        let (group, authorization) = match cmd {
            proto::ProtoCommand::Register {
                group,
                authorization,
            } => (group, authorization),
            _ => {
                metrics.registration("_", "error");
                let _ = proto::send_command(
                    &mut reg_stream,
                    &proto::ProtoCommand::RegisterErr("expected REGISTER".into()),
                )
                .await;
                return Err(Box::new(GenericError("expected REGISTER".into())));
            }
        };

        if let Err(e) = groups.authenticate(&group, authorization.as_deref()) {
            rate_limiter.record_failure(peer_ip);
            let (metric_group, result) = if !groups.has_group(&group) {
                (metrics::UNKNOWN_LABEL, "not_found")
            } else {
                (group.as_str(), "unauthorized")
            };
            metrics.registration(metric_group, result);
            let _ = proto::send_command(
                &mut reg_stream,
                &proto::ProtoCommand::RegisterErr(e.clone()),
            )
            .await;
            return Err(Box::new(GenericError(e)));
        }

        Ok(Some((reg_stream, group)))
    })
    .await
    .map_err(|_| {
        Box::new(GenericError(format!(
            "tunnel client {peer} timed out during handshake"
        ))) as Box<dyn Error + Send + Sync + 'static>
    })??
    .ok_or_else(|| {
        Box::new(GenericError("client closed before registration".into()))
            as Box<dyn Error + Send + Sync + 'static>
    })?;

    rate_limiter.clear(peer_ip);

    let shared: SharedConnection = Arc::new(TunnelClient::new(quic_conn.handle()));
    if let Err(e) = groups
        .register_with_limit(&group, shared.clone(), config.max_clients_per_group)
        .await
    {
        groups.prune_if_empty_dynamic(&group);
        metrics.registration(&group, "error");
        let _ = proto::send_command(&mut reg_stream, &proto::ProtoCommand::RegisterErr(e.clone()))
            .await;
        return Err(Box::new(GenericError(e)));
    }

    if let Err(e) = proto::send_command(&mut reg_stream, &proto::ProtoCommand::Registered).await {
        groups.unregister(&group, &shared).await;
        return Err(e);
    }

    metrics.registration(&group, "ok");
    metrics.client_registered(&group);
    log::info!("Registered tunnel client from {peer} on group {group}");

    // Keep `quic_conn` alive while monitoring the registration control stream.
    let keep_conn = quic_conn;

    monitor_control_stream(
        &mut reg_stream,
        &peer,
        config.keepalive_interval,
        config.keepalive_timeout,
        &mut shutdown_rx,
    )
    .await;

    if groups.unregister(&group, &shared).await {
        metrics.client_unregistered(&group);
    }
    keep_conn.close(0u32.into());
    Ok(())
}

/// Monitor a control stream with periodic `PING`/`PONG` keepalive probes,
/// graceful close handling, and remote shutdown notification.
async fn monitor_control_stream(
    stream: &mut BidirectionalStream,
    peer: &str,
    keepalive_interval: Duration,
    keepalive_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let mut ping_ticker = tokio::time::interval(keepalive_interval);
    ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick so we wait a full interval before first PING.
    ping_ticker.tick().await;

    let mut awaiting_pong = false;
    let pong_sleep = tokio::time::sleep(keepalive_timeout);
    tokio::pin!(pong_sleep);

    loop {
        tokio::select! {
            res = proto::recv_command(stream) => match res {
                Ok(Some(proto::ProtoCommand::Closed)) => {
                    log::debug!("Client {peer} closed connection");
                    let _ = proto::send_command(stream, &proto::ProtoCommand::Ack).await;
                    break;
                }
                Ok(Some(proto::ProtoCommand::Pong)) => {
                    awaiting_pong = false;
                }
                Ok(Some(proto::ProtoCommand::Ping)) => {
                    if proto::send_command(stream, &proto::ProtoCommand::Pong).await.is_err() {
                        break;
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => {
                    log::debug!("Client {peer} disconnected");
                    break;
                }
            },
            _ = ping_ticker.tick(), if !awaiting_pong => {
                if let Err(e) = proto::send_command(stream, &proto::ProtoCommand::Ping).await {
                    log::debug!("Failed to send PING to {peer}: {e}");
                    break;
                }
                awaiting_pong = true;
                pong_sleep.as_mut().reset(tokio::time::Instant::now() + keepalive_timeout);
            },
            _ = &mut pong_sleep, if awaiting_pong => {
                log::warn!("Client {peer} missed keepalive PONG ({keepalive_timeout:?}); disconnecting");
                break;
            },
            _ = wait_for_shutdown(shutdown_rx) => {
                let _ = proto::send_command(stream, &proto::ProtoCommand::Closed).await;
                break;
            }
        }
    }
}

async fn serve_http_proxy(
    listener: TcpListener,
    http_addr: SocketAddr,
    groups: TunnelGroups,
    metrics: Metrics,
    config: RemoteConfig,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let conn_sem = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let trusted_proxies: Arc<Vec<IpNet>> = Arc::new(config.trusted_proxies.clone());
    let header_read_timeout = config.header_read_timeout;
    let request_timeout = config.request_timeout;
    let shutdown_timeout = config.shutdown_timeout;
    log::info!(
        "HTTP proxy accepting connections on {http_addr} (max_conns={}, header_timeout={}s, request_timeout={}s)",
        config.max_connections,
        header_read_timeout.as_secs(),
        request_timeout.as_secs()
    );

    loop {
        let (stream, peer) = tokio::select! {
            res = listener.accept() => res?,
            _ = wait_for_shutdown(shutdown_rx) => {
                log::info!("Shutdown signal received; marking /readyz not-ready and draining in-flight requests...");
                metrics.set_ready(false);
                drop(listener);
                drain_inflight(&metrics, shutdown_timeout).await;
                return Ok(());
            }
        };

        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            log::warn!("Max public HTTP connections ({}) reached; rejecting {peer}", config.max_connections);
            metrics.proxy_error();
            drop(stream);
            continue;
        };

        let _ = stream.set_nodelay(true);
        let groups = groups.clone();
        let metrics = metrics.clone();
        let trusted_proxy = trusted_proxies.iter().any(|net| net.contains(peer.ip()));
        let peer_ip_str: Arc<str> = Arc::from(peer.ip().to_string());
        let peer_ip_hdr = HeaderValue::from_str(&peer_ip_str).unwrap();
        tokio::spawn(async move {
            let _permit = permit;
            // Peek the first 4 bytes once per TCP connection to dispatch directly to
            // native HTTP/1.1 or HTTP/2 without per-read Rewind/auto wrapper overhead.
            let mut prefix = [0u8; 4];
            let peeked =
                tokio::time::timeout(header_read_timeout, stream.peek(&mut prefix)).await;
            let n = match peeked {
                Ok(Ok(n)) if n > 0 => n,
                _ => return,
            };

            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| {
                let groups = groups.clone();
                let metrics = metrics.clone();
                let peer_ip_str = peer_ip_str.clone();
                let peer_ip_hdr = peer_ip_hdr.clone();
                async move {
                    proxy_request(
                        req,
                        groups,
                        metrics,
                        peer_ip_str,
                        peer_ip_hdr,
                        trusted_proxy,
                        request_timeout,
                    )
                    .await
                }
            });

            if n >= 4 && &prefix == b"PRI " {
                let mut h2 = server_http2::Builder::new(TokioExecutor::new());
                h2.initial_stream_window_size(2 * 1024 * 1024)
                    .initial_connection_window_size(8 * 1024 * 1024)
                    .max_concurrent_streams(256)
                    .keep_alive_interval(Duration::from_secs(20))
                    .keep_alive_timeout(Duration::from_secs(10))
                    .timer(TokioTimer::new());
                if let Err(e) = h2.serve_connection(io, svc).await {
                    log::debug!("HTTP/2 connection from {peer} ended: {e}");
                }
            } else if n >= 4 {
                if let Err(e) = server_http1::Builder::new()
                    .keep_alive(true)
                    .preserve_header_case(true)
                    .title_case_headers(false)
                    .max_buf_size(256 * 1024)
                    .writev(true)
                    .pipeline_flush(true)
                    .timer(TokioTimer::new())
                    .header_read_timeout(header_read_timeout)
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await
                {
                    log::debug!("HTTP/1 connection from {peer} ended: {e}");
                }
            } else {
                // Fallback for fragmented initial TCP packets (< 4 bytes).
                let mut builder = server_auto::Builder::new(TokioExecutor::new());
                builder
                    .http1()
                    .keep_alive(true)
                    .preserve_header_case(true)
                    .title_case_headers(false)
                    .max_buf_size(256 * 1024)
                    .writev(true)
                    .pipeline_flush(true)
                    .timer(TokioTimer::new())
                    .header_read_timeout(header_read_timeout);
                builder
                    .http2()
                    .initial_stream_window_size(2 * 1024 * 1024)
                    .initial_connection_window_size(8 * 1024 * 1024)
                    .max_concurrent_streams(256)
                    .keep_alive_interval(Duration::from_secs(20))
                    .keep_alive_timeout(Duration::from_secs(10))
                    .timer(TokioTimer::new());
                if let Err(e) = builder.serve_connection_with_upgrades(io, svc).await {
                    log::debug!("HTTP auto connection from {peer} ended: {e}");
                }
            }
        });
    }
}

async fn drain_inflight(metrics: &Metrics, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let inflight = metrics.inflight();
        if inflight <= 0 {
            log::info!("All in-flight HTTP requests drained cleanly");
            return;
        }
        if Instant::now() >= deadline {
            log::warn!("Graceful drain timed out with {inflight} in-flight request(s) remaining");
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Bodies up to this exact size use the single-frame `Full<Bytes>` fast path;
/// larger or unknown-length (chunked/SSE) bodies stream zero-copy with O(1) RAM.
const INLINE_BODY_MAX_BYTES: u64 = 256 * 1024;

#[inline]
fn content_length_header(len: usize) -> HeaderValue {
    let mut buf = [0u8; 20];
    let mut n = len;
    let mut i = buf.len();
    if n == 0 {
        return HeaderValue::from_static("0");
    }
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    HeaderValue::from_bytes(&buf[i..]).unwrap()
}

/// Response body returned to the public HTTP listener: either a single buffered
/// frame or a streamed `Incoming` body that returns its pooled QUIC sender on EOF.
enum ProxyBody {
    Full(Full<Bytes>),
    Streamed {
        inner: Incoming,
        sender: Option<client_http1::SendRequest<TunnelBody>>,
        client: SharedConnection,
    },
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = hyper::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            ProxyBody::Full(inner) => Pin::new(inner)
                .poll_frame(cx)
                .map_err(|never| match never {}),
            ProxyBody::Streamed {
                inner,
                sender,
                client,
            } => {
                let poll = Pin::new(inner).poll_frame(cx);
                if matches!(poll, Poll::Ready(None)) {
                    if let Some(s) = sender.take() {
                        client.put_http_sender(s);
                    }
                }
                poll
            }
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            ProxyBody::Full(inner) => inner.is_end_stream(),
            ProxyBody::Streamed { inner, .. } => inner.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            ProxyBody::Full(inner) => inner.size_hint(),
            ProxyBody::Streamed { inner, .. } => inner.size_hint(),
        }
    }
}

#[inline]
fn full_body(bytes: Bytes) -> ProxyBody {
    ProxyBody::Full(Full::new(bytes))
}

/// Proxy an inbound HTTP/1.1 or HTTP/2 request onto a tunnel client using pooled HTTP/1 over QUIC
/// (or a dedicated QUIC stream with upgrade splicing for WebSockets / 101 Switching Protocols).
async fn proxy_request(
    mut req: Request<Incoming>,
    groups: TunnelGroups,
    metrics: Metrics,
    peer_ip_str: Arc<str>,
    peer_ip_hdr: HeaderValue,
    trusted_proxy: bool,
    request_timeout: Duration,
) -> Result<Response<ProxyBody>, std::io::Error> {
    let _inflight = metrics.track_inflight();
    let start = Instant::now();
    let is_h2 = req.version() == Version::HTTP_2;
    let is_upgrade = !is_h2 && is_upgrade_request(req.headers());

    // Extract routing host: X-Forwarded-Host (trusted proxies only) -> Host header -> HTTP/2 :authority.
    let host_hdr = if trusted_proxy {
        req.headers()
            .get(&X_FORWARDED_HOST)
            .or_else(|| req.headers().get(HOST))
            .cloned()
    } else {
        req.headers().get(HOST).cloned()
    };
    let authority_str = if host_hdr.is_none() {
        req.uri().authority().map(|a| a.as_str().to_string())
    } else {
        None
    };
    let host_key = host_hdr
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .or(authority_str.as_deref())
        .map(strip_host_port)
        .unwrap_or("");

    let Some((group_arc, first_client_opt, active_count)) = groups.resolve_and_pick(host_key)
    else {
        log::debug!(target: "sirang::proxy", "unknown host host={host_key}");
        // Bucket unknown hosts under a fixed label to prevent metric cardinality DoS.
        metrics.proxy_request(metrics::UNKNOWN_LABEL, "_", 502, start.elapsed());
        return Ok(framed_error(
            StatusCode::BAD_GATEWAY,
            b"bad gateway: unknown host",
            is_h2,
        ));
    };
    let group = group_arc.as_ref();

    let max_attempts = active_count.clamp(1, 3);
    let Some(first_client) = first_client_opt else {
        log::debug!(target: "sirang::proxy", "no clients group={group} host={host_key}");
        metrics.proxy_request(host_key, group, 502, start.elapsed());
        return Ok(framed_error(
            StatusCode::BAD_GATEWAY,
            b"bad gateway: no tunnel clients",
            is_h2,
        ));
    };

    // Register inbound upgrade listener BEFORE `req.into_parts()`.
    let inbound_upgrade = if is_upgrade {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let log_proxy = log::log_enabled!(target: "sirang::proxy", log::Level::Info);
    let is_head = *req.method() == hyper::Method::HEAD;
    let log_meta = if log_proxy {
        Some((req.method().clone(), req.uri().clone()))
    } else {
        None
    };
    let (mut parts, body) = req.into_parts();

    // Translate HTTP/2 requests cleanly to HTTP/1.1 for the tunnel hop.
    if is_h2 {
        parts.version = Version::HTTP_11;
        if !parts.headers.contains_key(HOST) {
            if let Some(auth) = parts.uri.authority() {
                if let Ok(hv) = HeaderValue::from_str(auth.as_str()) {
                    parts.headers.insert(HOST, hv);
                }
            }
        }
        if let Some(pq) = parts.uri.path_and_query() {
            if let Ok(origin_uri) = hyper::Uri::try_from(pq.as_str()) {
                parts.uri = origin_uri;
            }
        }
    }

    // Strip hop-by-hop headers (preserving Upgrade / Connection: upgrade for WebSocket upgrades).
    strip_hop_by_hop(&mut parts.headers, is_upgrade);
    parts
        .headers
        .append(VIA, HeaderValue::from_static("1.1 sirang"));

    // Propagate or generate a zero-alloc X-Request-Id header.
    let req_id = match parts.headers.get(&X_REQUEST_ID) {
        Some(existing) => existing.clone(),
        None => {
            let id = next_request_id();
            parts.headers.insert(X_REQUEST_ID.clone(), id.clone());
            id
        }
    };

    // Sanitize / set X-Forwarded-* headers based on trusted proxy status (zero-alloc for untrusted).
    if trusted_proxy {
        match parts
            .headers
            .get(&X_FORWARDED_FOR)
            .and_then(|v| v.to_str().ok())
        {
            Some(existing) if !existing.is_empty() => {
                let xff_val = format!("{existing}, {peer_ip_str}");
                if let Ok(val) = HeaderValue::from_str(&xff_val) {
                    parts.headers.insert(X_FORWARDED_FOR.clone(), val);
                }
            }
            _ => {
                parts.headers.insert(X_FORWARDED_FOR.clone(), peer_ip_hdr);
            }
        }
        if !parts.headers.contains_key(&X_FORWARDED_PROTO) {
            parts
                .headers
                .insert(X_FORWARDED_PROTO.clone(), HeaderValue::from_static("http"));
        }
    } else {
        parts.headers.remove(&X_FORWARDED_HOST);
        parts.headers.insert(X_FORWARDED_FOR.clone(), peer_ip_hdr);
        parts
            .headers
            .insert(X_FORWARDED_PROTO.clone(), HeaderValue::from_static("http"));
    }

    // Fast path for empty or small known-size request bodies; stream larger/chunked bodies.
    let outbound_body = if body.is_end_stream() || is_upgrade {
        if !is_upgrade {
            parts.headers.remove(hyper::header::CONTENT_LENGTH);
        }
        TunnelBody::Full(Full::new(Bytes::new()))
    } else if body
        .size_hint()
        .exact()
        .is_some_and(|n| n <= INLINE_BODY_MAX_BYTES)
    {
        let body_bytes = match body.collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => {
                metrics.proxy_error();
                return Err(std::io::Error::other(e));
            }
        };
        if !body_bytes.is_empty() {
            parts.headers.insert(
                hyper::header::CONTENT_LENGTH,
                content_length_header(body_bytes.len()),
            );
        } else {
            parts.headers.remove(hyper::header::CONTENT_LENGTH);
        }
        TunnelBody::Full(Full::new(body_bytes))
    } else {
        TunnelBody::Incoming(body)
    };

    let mut outbound = Request::from_parts(parts, outbound_body);

    // Send with automatic failover across healthy clients in the group if opening
    // a tunnel stream / handshake fails before any request bytes are transmitted.
    // Lazily allocated (`Vec::new()`) so the 99.99% first-attempt path does zero heap allocs.
    let mut tried: Vec<SharedConnection> = Vec::new();
    let mut current_client = Some(first_client);
    let (client, sender, mut response) = 'send: loop {
        let Some(client) = current_client.take() else {
            metrics.proxy_error();
            metrics.proxy_request(host_key, group, 502, start.elapsed());
            return Ok(framed_error(
                StatusCode::BAD_GATEWAY,
                b"bad gateway: no healthy tunnel clients",
                is_h2,
            ));
        };

        // Fast path: reuse an idle keep-alive HTTP/1 QUIC stream (skipped for upgrade requests).
        if !is_upgrade {
            if let Some(mut pooled) = client.take_http_sender() {
                if pooled.ready().await.is_ok() {
                    match tokio::time::timeout(request_timeout, pooled.try_send_request(outbound))
                        .await
                    {
                        Ok(Ok(r)) => break 'send (client, pooled, r),
                        Ok(Err(mut e)) => {
                            if let Some(orig) = e.take_message() {
                                outbound = orig;
                            } else {
                                log::warn!(target: "sirang::proxy", "pooled send_request failed");
                                metrics.proxy_error();
                                metrics.proxy_request(host_key, group, 502, start.elapsed());
                                return Ok(framed_error(
                                    StatusCode::BAD_GATEWAY,
                                    b"bad gateway: upstream error",
                                    is_h2,
                                ));
                            }
                        }
                        Err(_) => {
                            log::warn!(target: "sirang::proxy", "upstream request timed out group={group}");
                            metrics.proxy_error();
                            metrics.proxy_request(host_key, group, 504, start.elapsed());
                            return Ok(framed_error(
                                StatusCode::GATEWAY_TIMEOUT,
                                b"gateway timeout: upstream timed out",
                                is_h2,
                            ));
                        }
                    }
                }
            }
        }

        let quic_stream = {
            let mut handle = client.handle.clone();
            match tokio::time::timeout(request_timeout, handle.open_bidirectional_stream()).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    log::warn!(target: "sirang::proxy", "open stream failed group={group}: {e}");
                    if groups.unregister(group, &client).await {
                        metrics.client_unregistered(group);
                    }
                    tried.push(client);
                    if tried.len() < max_attempts {
                        current_client = groups.next_client_excluding(group, &tried);
                        continue 'send;
                    }
                    metrics.proxy_error();
                    metrics.proxy_request(host_key, group, 502, start.elapsed());
                    return Ok(framed_error(
                        StatusCode::BAD_GATEWAY,
                        b"bad gateway: tunnel stream error",
                        is_h2,
                    ));
                }
                Err(_) => {
                    log::warn!(target: "sirang::proxy", "open stream timed out group={group}");
                    metrics.proxy_error();
                    metrics.proxy_request(host_key, group, 504, start.elapsed());
                    return Ok(framed_error(
                        StatusCode::GATEWAY_TIMEOUT,
                        b"gateway timeout: tunnel stream timed out",
                        is_h2,
                    ));
                }
            }
        };

        let io = TokioIo::new(quic_stream);
        let (mut sender, conn) = match tokio::time::timeout(
            request_timeout,
            client_http1::Builder::new()
                .preserve_header_case(true)
                .max_buf_size(256 * 1024)
                .writev(true)
                .handshake(io),
        )
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                log::warn!(target: "sirang::proxy", "HTTP framing handshake failed: {e}");
                tried.push(client);
                if tried.len() < max_attempts {
                    current_client = groups.next_client_excluding(group, &tried);
                    continue 'send;
                }
                metrics.proxy_error();
                metrics.proxy_request(host_key, group, 502, start.elapsed());
                return Ok(framed_error(
                    StatusCode::BAD_GATEWAY,
                    b"bad gateway: framing error",
                    is_h2,
                ));
            }
            Err(_) => {
                log::warn!(target: "sirang::proxy", "HTTP framing handshake timed out");
                metrics.proxy_error();
                metrics.proxy_request(host_key, group, 504, start.elapsed());
                return Ok(framed_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    b"gateway timeout: framing timed out",
                    is_h2,
                ));
            }
        };
        if is_upgrade {
            tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });
        } else {
            tokio::spawn(async move {
                let _ = conn.await;
            });
        }

        let response = match tokio::time::timeout(request_timeout, sender.send_request(outbound))
            .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                log::warn!(target: "sirang::proxy", "send_request failed: {e}");
                metrics.proxy_error();
                metrics.proxy_request(host_key, group, 502, start.elapsed());
                return Ok(framed_error(
                    StatusCode::BAD_GATEWAY,
                    b"bad gateway: upstream error",
                    is_h2,
                ));
            }
            Err(_) => {
                log::warn!(target: "sirang::proxy", "upstream send_request timed out group={group}");
                metrics.proxy_error();
                metrics.proxy_request(host_key, group, 504, start.elapsed());
                return Ok(framed_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    b"gateway timeout: upstream timed out",
                    is_h2,
                ));
            }
        };
        break 'send (client, sender, response);
    };

    let status = response.status();

    // Handle 101 Switching Protocols (WebSocket / HTTP upgrade) by splicing upgraded byte streams.
    if status == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(inbound_up) = inbound_upgrade {
            let upstream_up = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                match tokio::try_join!(inbound_up, upstream_up) {
                    Ok((client_up, tunnel_up)) => {
                        let mut c = TokioIo::new(client_up);
                        let mut t = TokioIo::new(tunnel_up);
                        if let Err(e) = tokio::io::copy_bidirectional(&mut c, &mut t).await {
                            log::debug!(target: "sirang::proxy", "upgraded stream ended: {e}");
                        }
                    }
                    Err(e) => {
                        log::debug!(target: "sirang::proxy", "upgrade handshake failed: {e}");
                    }
                }
            });
        }
        let (mut res_parts, _) = response.into_parts();
        strip_hop_by_hop(&mut res_parts.headers, true);
        res_parts
            .headers
            .append(VIA, HeaderValue::from_static("1.1 sirang"));
        res_parts.headers.insert(X_REQUEST_ID.clone(), req_id);
        let elapsed = start.elapsed();
        metrics.proxy_request(host_key, group, status.as_u16(), elapsed);
        if let Some((method, uri)) = log_meta {
            log::info!(
                target: "sirang::proxy",
                "{method} {uri} host={host_key} group={group} status=101 upgrade=true latency_ms={:.2}",
                elapsed.as_secs_f64() * 1000.0
            );
        }
        return Ok(Response::from_parts(res_parts, full_body(Bytes::new())));
    }

    let (mut res_parts, res_body) = response.into_parts();

    strip_hop_by_hop(&mut res_parts.headers, false);
    let body_forbidden = status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || is_head;
    let force_stream = is_event_stream(&res_parts.headers);

    let (body_len, out_body) = if res_body.is_end_stream() {
        if !is_upgrade {
            client.put_http_sender(sender);
        }
        if body_forbidden {
            res_parts.headers.remove(hyper::header::CONTENT_LENGTH);
        } else {
            res_parts
                .headers
                .insert(hyper::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
        (0usize, ProxyBody::Full(Full::new(Bytes::new())))
    } else if !force_stream
        && res_body
            .size_hint()
            .exact()
            .is_some_and(|n| n <= INLINE_BODY_MAX_BYTES)
    {
        let res_bytes = match res_body.collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => {
                metrics.proxy_error();
                return Err(std::io::Error::other(e));
            }
        };
        if !is_upgrade {
            client.put_http_sender(sender);
        }
        if body_forbidden {
            res_parts.headers.remove(hyper::header::CONTENT_LENGTH);
        } else {
            res_parts.headers.insert(
                hyper::header::CONTENT_LENGTH,
                content_length_header(res_bytes.len()),
            );
        }
        let len = res_bytes.len();
        (len, ProxyBody::Full(Full::new(res_bytes)))
    } else {
        if body_forbidden {
            res_parts.headers.remove(hyper::header::CONTENT_LENGTH);
        }
        let len = res_body.size_hint().exact().unwrap_or(0) as usize;
        (
            len,
            ProxyBody::Streamed {
                inner: res_body,
                sender: if is_upgrade { None } else { Some(sender) },
                client,
            },
        )
    };

    res_parts
        .headers
        .append(VIA, HeaderValue::from_static("1.1 sirang"));
    if !res_parts.headers.contains_key(&X_REQUEST_ID) {
        res_parts.headers.insert(X_REQUEST_ID.clone(), req_id.clone());
    }

    let elapsed = start.elapsed();
    metrics.proxy_request(host_key, group, status.as_u16(), elapsed);
    if let Some((method, uri)) = log_meta {
        let req_id_str = req_id.to_str().unwrap_or("-");
        log::info!(
            target: "sirang::proxy",
            "{method} {uri} host={host_key} group={group} status={} bytes={} req_id={req_id_str} latency_ms={:.2}",
            status.as_u16(),
            body_len,
            elapsed.as_secs_f64() * 1000.0
        );
    }

    Ok(Response::from_parts(res_parts, out_body))
}

fn framed_error(status: StatusCode, body: &'static [u8], is_h2: bool) -> Response<ProxyBody> {
    let mut b = Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(hyper::header::CONTENT_LENGTH, body.len())
        .header(VIA, "1.1 sirang");
    // RFC 9113 forbids Connection header in HTTP/2 responses.
    if !is_h2 {
        b = b.header(CONNECTION, "close");
    }
    b.body(full_body(Bytes::from_static(body))).unwrap()
}

#[inline]
fn strip_hop_by_hop(headers: &mut hyper::HeaderMap, preserve_upgrade: bool) {
    // Only parse Connection header tokens if a Connection header is actually present.
    if let Some(conn) = headers.remove(CONNECTION) {
        if let Ok(conn_str) = conn.to_str() {
            for name in conn_str.split(',') {
                let name = name.trim();
                if !name.is_empty() && !(preserve_upgrade && name.eq_ignore_ascii_case("upgrade")) {
                    headers.remove(name);
                }
            }
        }
    }
    const HOP: &[&str] = &[
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "proxy-connection",
    ];
    for name in HOP {
        headers.remove(*name);
    }
    if preserve_upgrade {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        headers.remove(UPGRADE);
    }
}

// ---------------------------------------------------------------------------
// Legacy mode: one TCP port per local client (original sirang behaviour)
// ---------------------------------------------------------------------------

async fn run_legacy_tcp_mode(
    config: RemoteConfig,
    metrics: Metrics,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let preferred_tcp_addr = config.tcp_reverse_address.ok_or_else(|| {
        Box::new(GenericError(
            "TCP reverse listen address is required in legacy mode".to_string(),
        )) as Box<dyn Error + Send + Sync + 'static>
    })?;

    let mut quic_srv = setup_quic_server(&config, preferred_tcp_addr).await?;

    handle_connections(
        &mut quic_srv,
        config,
        preferred_tcp_addr,
        &mut shutdown_rx,
        metrics,
    )
    .await
}

async fn setup_quic_server(
    config: &RemoteConfig,
    preferred_tcp_addr: SocketAddr,
) -> Result<s2n_quic::Server, Box<dyn Error + Send + Sync + 'static>> {
    let quic_srv = quic::new_quic_server_with_limits(
        config.quic_address,
        &config.tls_cert,
        &config.tls_key,
        &config.quic_limits,
    )
    .await?;

    log::info!("QUIC server started on: {}", config.quic_address);
    log::info!("Preferred TCP listen address: {preferred_tcp_addr}");

    Ok(quic_srv)
}

async fn handle_connections(
    quic_srv: &mut s2n_quic::Server,
    config: RemoteConfig,
    preferred_tcp_addr: SocketAddr,
    shutdown_rx: &mut watch::Receiver<bool>,
    metrics: Metrics,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let rate_limiter = Arc::new(AuthRateLimiter::new());
    loop {
        let quic_conn = tokio::select! {
            res = quic_srv.accept() => match res {
                Some(qc) => qc,
                None => return Ok(()),
            },
            _ = wait_for_shutdown(shutdown_rx) => {
                log::info!("Global shutdown signal received, exiting...");
                metrics.set_ready(false);
                return Ok(());
            }
        };
        metrics.quic_accepted();

        let cfg = config.clone();
        let client_shutdown = shutdown_rx.clone();
        let rate_limiter = rate_limiter.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_client_connection(
                quic_conn,
                cfg,
                preferred_tcp_addr,
                client_shutdown,
                rate_limiter,
            )
            .await
            {
                log::warn!("Client session ended with error: {e}");
            }
        });
    }
}

async fn handle_client_connection(
    mut quic_conn: s2n_quic::Connection,
    config: RemoteConfig,
    preferred_tcp_addr: SocketAddr,
    shutdown_rx: watch::Receiver<bool>,
    rate_limiter: Arc<AuthRateLimiter>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let peer_addr = quic_conn.remote_addr().ok();
    let peer_ip = peer_addr.map(|a| a.ip());
    let peer = peer_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| "?".into());

    if let Some(addr) = peer_addr {
        log::info!("Local client connected from {addr}");
    }

    if rate_limiter.is_blocked(peer_ip) {
        log::warn!("Rejecting rate-limited legacy client from {peer}");
        return Err(Box::new(GenericError(
            "too many authentication failures; try again later".into(),
        )));
    }

    let Some(mut command_stream) = tokio::time::timeout(config.handshake_timeout, async {
        let Some(mut command_stream) = quic_conn.accept_bidirectional_stream().await? else {
            return Ok::<_, Box<dyn Error + Send + Sync + 'static>>(None);
        };
        if let Err(e) =
            negotiate_connect_auth(&mut command_stream, config.connect_password.as_deref()).await
        {
            if config.connect_password.is_some() {
                rate_limiter.record_failure(peer_ip);
            }
            return Err(e);
        }
        Ok(Some(command_stream))
    })
    .await
    .map_err(|_| {
        Box::new(GenericError(format!(
            "legacy client {peer} timed out during handshake"
        ))) as Box<dyn Error + Send + Sync + 'static>
    })??
    else {
        return Ok(());
    };

    rate_limiter.clear(peer_ip);

    let (tcp_listener, bound_addr) = setup_tcp_listener(preferred_tcp_addr).await?;
    send_connection_handshake(&mut command_stream, bound_addr).await?;

    let (close_tcpwait_sender, mut close_tcpwait_receiver) = mpsc::channel::<()>(1);

    spawn_command_stream_handler(
        command_stream,
        peer,
        config.keepalive_interval,
        config.keepalive_timeout,
        close_tcpwait_sender,
        shutdown_rx,
    );

    handle_tcp_connections(
        tcp_listener,
        &mut quic_conn,
        config.buffer_size,
        &mut close_tcpwait_receiver,
    )
    .await?;

    if let Ok(client_address) = quic_conn.remote_addr() {
        log::debug!("Local client disconnected: {client_address}");
    }
    quic_conn.close(0u32.into());

    Ok(())
}

async fn setup_tcp_listener(
    preferred: SocketAddr,
) -> Result<(TcpListener, SocketAddr), Box<dyn Error + Send + Sync + 'static>> {
    match TcpListener::bind(preferred).await {
        Ok(listener) => {
            let addr = listener.local_addr()?;
            log::info!("TCP server for client listening on: {addr}");
            Ok((listener, addr))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            let fallback = SocketAddr::new(preferred.ip(), 0);
            let listener = TcpListener::bind(fallback).await.map_err(|e2| {
                log::warn!("TCP listener could not be created on fallback port: {e2}");
                Box::new(e2) as Box<dyn Error + Send + Sync + 'static>
            })?;
            let addr = listener.local_addr()?;
            log::info!(
                "Preferred address {preferred} in use; TCP server for client listening on: {addr}"
            );
            Ok((listener, addr))
        }
        Err(e) => {
            log::warn!("TCP listener could not be created: {e}");
            Err(Box::new(e))
        }
    }
}

async fn send_connection_handshake(
    command_stream: &mut BidirectionalStream,
    bound_addr: SocketAddr,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    proto::send_command(command_stream, &proto::ProtoCommand::Connected(bound_addr))
        .await
        .map_err(|e| {
            log::warn!(
                "Error while sending connect handshake message to local reverse tunnel instance: {e}"
            );
            e
        })
}

async fn handle_tcp_connections(
    tcp_listener: TcpListener,
    quic_conn: &mut s2n_quic::Connection,
    buffer_size: usize,
    close_tcpwait_receiver: &mut mpsc::Receiver<()>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    loop {
        let (tcp_stream, tcp_addr) = tokio::select! {
            res = tcp_listener.accept() => res?,
            _ = close_tcpwait_receiver.recv() => {
                log::debug!("Client session closing TCP accept loop");
                return Ok(());
            },
        };

        let _ = tcp_stream.set_nodelay(true);
        log::info!("Stream received from {tcp_addr}");
        spawn_stream_handler(quic_conn, tcp_stream, buffer_size).await?;
    }
}

async fn spawn_stream_handler(
    quic_conn: &mut s2n_quic::Connection,
    tcp_stream: TcpStream,
    buffer_size: usize,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let quic_data_stream = quic_conn.open_bidirectional_stream().await.map_err(|e| {
        log::warn!(
            "Unable to create bidirectional QUIC stream with local reverse tunnel instance: {e}"
        );
        Box::new(e) as Box<dyn Error + Send + Sync + 'static>
    })?;

    tokio::spawn(handle_stream_copy(
        tcp_stream,
        quic_data_stream,
        buffer_size,
    ));
    Ok(())
}

async fn handle_stream_copy(
    mut tcp_stream: TcpStream,
    mut quic_stream: BidirectionalStream,
    buffer_size: usize,
) {
    if let Err(e) = tokio::io::copy_bidirectional_with_sizes(
        &mut tcp_stream,
        &mut quic_stream,
        buffer_size,
        buffer_size,
    )
    .await
    {
        log::warn!("Error during bidirectional copy: {e}");
    }
}

fn spawn_command_stream_handler(
    command_stream: BidirectionalStream,
    peer: String,
    keepalive_interval: Duration,
    keepalive_timeout: Duration,
    close_tcpwait_sender: Sender<()>,
    shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(handle_command_stream(
        command_stream,
        peer,
        keepalive_interval,
        keepalive_timeout,
        close_tcpwait_sender,
        shutdown_rx,
    ));
}

async fn handle_command_stream(
    mut command_stream: BidirectionalStream,
    peer: String,
    keepalive_interval: Duration,
    keepalive_timeout: Duration,
    close_tcpwait_sender: Sender<()>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    monitor_control_stream(
        &mut command_stream,
        &peer,
        keepalive_interval,
        keepalive_timeout,
        &mut shutdown_rx,
    )
    .await;

    let _ = close_tcpwait_sender.send(()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_rate_limiter_blocks_and_clears() {
        let rl = AuthRateLimiter::new();
        let ip = Some("192.0.2.10".parse().unwrap());
        assert!(!rl.is_blocked(ip));
        for _ in 0..MAX_AUTH_FAILURES_PER_WINDOW {
            rl.record_failure(ip);
        }
        assert!(rl.is_blocked(ip));
        rl.clear(ip);
        assert!(!rl.is_blocked(ip));
    }
}
