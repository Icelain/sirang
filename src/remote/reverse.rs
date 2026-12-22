use super::config::{IpNet, RemoteConfig};
use super::groups::{strip_host_port, SharedConnection, TunnelBody, TunnelClient, TunnelGroups};
use super::metrics::{self, Metrics};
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
use hyper::header::{HeaderName, HeaderValue, CONNECTION, HOST, VIA};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use s2n_quic::stream::BidirectionalStream;
use std::{
    collections::HashMap,
    error::Error,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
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

    let metrics = Metrics::new();
    if let Some(mgmt) = config.management_address {
        metrics::serve_management(mgmt, metrics.clone()).await?;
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
    log::info!("HTTP reverse-proxy listener on {http_addr}");
    if let Some(ref path) = config.groups_path {
        log::info!("Loaded tunnel groups from {}", path.display());
    }
    log::info!("Tunnel groups: {:?}", groups.group_names());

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
        let peer_ip = peer.ip();
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| {
                let groups = groups.clone();
                let metrics = metrics.clone();
                async move {
                    proxy_request(req, groups, metrics, peer_ip, trusted_proxy, request_timeout)
                        .await
                }
            });
            // Preserve header case, enforce header read timeout, and use tuned HTTP/1 framing.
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
                .await
            {
                log::debug!("HTTP connection from {peer} ended: {e}");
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

/// Proxy an inbound HTTP/1 request onto a tunnel client using pooled HTTP/1 over QUIC.
async fn proxy_request(
    req: Request<Incoming>,
    groups: TunnelGroups,
    metrics: Metrics,
    peer_ip: IpAddr,
    trusted_proxy: bool,
    request_timeout: Duration,
) -> Result<Response<ProxyBody>, std::io::Error> {
    let _inflight = metrics.track_inflight();
    let start = Instant::now();

    // Only trust X-Forwarded-Host when the TCP peer is an explicitly configured trusted proxy.
    let host_hdr = if trusted_proxy {
        req.headers()
            .get(&X_FORWARDED_HOST)
            .or_else(|| req.headers().get(HOST))
            .cloned()
    } else {
        req.headers().get(HOST).cloned()
    };
    let host_key = host_hdr
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .map(strip_host_port)
        .unwrap_or("");

    let Some(group) = groups.resolve_group(host_key) else {
        log::debug!(target: "sirang::proxy", "unknown host host={host_key}");
        // Bucket unknown hosts under a fixed label to prevent metric cardinality DoS.
        metrics.proxy_request(metrics::UNKNOWN_LABEL, "_", 502, start.elapsed());
        return Ok(framed_error(
            StatusCode::BAD_GATEWAY,
            b"bad gateway: unknown host",
        ));
    };

    let max_attempts = groups.client_count(group).clamp(1, 3);
    let Some(first_client) = groups.next_client(group) else {
        log::debug!(target: "sirang::proxy", "no clients group={group} host={host_key}");
        metrics.proxy_request(host_key, group, 502, start.elapsed());
        return Ok(framed_error(
            StatusCode::BAD_GATEWAY,
            b"bad gateway: no tunnel clients",
        ));
    };

    let log_proxy = log::log_enabled!(target: "sirang::proxy", log::Level::Info);
    let is_head = *req.method() == hyper::Method::HEAD;
    let log_meta = if log_proxy {
        Some((req.method().clone(), req.uri().clone()))
    } else {
        None
    };
    let (mut parts, body) = req.into_parts();

    // Strip hop-by-hop headers before framing onto the tunnel.
    strip_hop_by_hop(&mut parts.headers);
    parts
        .headers
        .append(VIA, HeaderValue::from_static("1.1 sirang"));

    // Sanitize / set X-Forwarded-* headers based on trusted proxy status.
    let peer_ip_str = peer_ip.to_string();
    if trusted_proxy {
        let xff_val = match parts
            .headers
            .get(&X_FORWARDED_FOR)
            .and_then(|v| v.to_str().ok())
        {
            Some(existing) if !existing.is_empty() => format!("{existing}, {peer_ip_str}"),
            _ => peer_ip_str,
        };
        if let Ok(val) = HeaderValue::from_str(&xff_val) {
            parts.headers.insert(X_FORWARDED_FOR.clone(), val);
        }
        if !parts.headers.contains_key(&X_FORWARDED_PROTO) {
            parts
                .headers
                .insert(X_FORWARDED_PROTO.clone(), HeaderValue::from_static("http"));
        }
    } else {
        parts.headers.remove(&X_FORWARDED_HOST);
        if let Ok(val) = HeaderValue::from_str(&peer_ip_str) {
            parts.headers.insert(X_FORWARDED_FOR.clone(), val);
        }
        parts
            .headers
            .insert(X_FORWARDED_PROTO.clone(), HeaderValue::from_static("http"));
    }

    // Fast path for empty or small known-size request bodies; stream larger/chunked bodies.
    let outbound_body = if body.is_end_stream() {
        parts.headers.remove(hyper::header::CONTENT_LENGTH);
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
    let mut tried: Vec<SharedConnection> = Vec::with_capacity(max_attempts);
    let mut current_client = Some(first_client);
    let (client, sender, response) = 'send: loop {
        let Some(client) = current_client.take() else {
            metrics.proxy_error();
            metrics.proxy_request(host_key, group, 502, start.elapsed());
            return Ok(framed_error(
                StatusCode::BAD_GATEWAY,
                b"bad gateway: no healthy tunnel clients",
            ));
        };

        // Fast path: reuse an idle keep-alive HTTP/1 QUIC stream to this tunnel client.
        if let Some(mut pooled) = client.take_http_sender() {
            if pooled.ready().await.is_ok() {
                match tokio::time::timeout(request_timeout, pooled.try_send_request(outbound)).await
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
                        ));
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
                    ));
                }
                Err(_) => {
                    log::warn!(target: "sirang::proxy", "open stream timed out group={group}");
                    metrics.proxy_error();
                    metrics.proxy_request(host_key, group, 504, start.elapsed());
                    return Ok(framed_error(
                        StatusCode::GATEWAY_TIMEOUT,
                        b"gateway timeout: tunnel stream timed out",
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
                ));
            }
            Err(_) => {
                log::warn!(target: "sirang::proxy", "HTTP framing handshake timed out");
                metrics.proxy_error();
                metrics.proxy_request(host_key, group, 504, start.elapsed());
                return Ok(framed_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    b"gateway timeout: framing timed out",
                ));
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });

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
                ));
            }
            Err(_) => {
                log::warn!(target: "sirang::proxy", "upstream send_request timed out group={group}");
                metrics.proxy_error();
                metrics.proxy_request(host_key, group, 504, start.elapsed());
                return Ok(framed_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    b"gateway timeout: upstream timed out",
                ));
            }
        };
        break 'send (client, sender, response);
    };

    let status = response.status();
    let (mut res_parts, res_body) = response.into_parts();

    strip_hop_by_hop(&mut res_parts.headers);
    let body_forbidden = status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || is_head;

    let (body_len, out_body) = if res_body.is_end_stream() {
        client.put_http_sender(sender);
        if body_forbidden {
            res_parts.headers.remove(hyper::header::CONTENT_LENGTH);
        } else {
            res_parts
                .headers
                .insert(hyper::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
        (0usize, ProxyBody::Full(Full::new(Bytes::new())))
    } else if res_body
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
        client.put_http_sender(sender);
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
                sender: Some(sender),
                client,
            },
        )
    };

    res_parts
        .headers
        .append(VIA, HeaderValue::from_static("1.1 sirang"));

    let elapsed = start.elapsed();
    metrics.proxy_request(host_key, group, status.as_u16(), elapsed);
    if let Some((method, uri)) = log_meta {
        log::info!(
            target: "sirang::proxy",
            "{method} {uri} host={host_key} group={group} status={} bytes={} latency_ms={:.2}",
            status.as_u16(),
            body_len,
            elapsed.as_secs_f64() * 1000.0
        );
    }

    Ok(Response::from_parts(res_parts, out_body))
}

fn framed_error(status: StatusCode, body: &'static [u8]) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(hyper::header::CONTENT_LENGTH, body.len())
        .header(CONNECTION, "close")
        .header(VIA, "1.1 sirang")
        .body(full_body(Bytes::from_static(body)))
        .unwrap()
}

#[inline]
fn strip_hop_by_hop(headers: &mut hyper::HeaderMap) {
    // Only parse Connection header tokens if a Connection header is actually present.
    if let Some(conn) = headers.remove(CONNECTION) {
        if let Ok(conn_str) = conn.to_str() {
            for name in conn_str.split(',') {
                let name = name.trim();
                if !name.is_empty() {
                    headers.remove(name);
                }
            }
        }
    }
    // Fast-path skip static hop-by-hop probes when map is tiny or check directly.
    const HOP: &[&str] = &[
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "proxy-connection",
    ];
    for name in HOP {
        headers.remove(*name);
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
