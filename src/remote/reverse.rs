use super::config::RemoteConfig;
use super::groups::{strip_host_port, SharedConnection, TunnelBody, TunnelClient, TunnelGroups};
use super::metrics::{self, Metrics};
use crate::{cert, common::proto, errors::GenericError, quic};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use std::pin::Pin;
use std::task::{Context, Poll};
use hyper::client::conn::http1 as client_http1;
use hyper::header::{HeaderValue, CONNECTION, HOST, VIA};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use s2n_quic::stream::BidirectionalStream;
use std::{error::Error, net::SocketAddr, sync::Arc, time::Instant};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{
        mpsc::{self, Sender},
        watch,
    },
};

fn spawn_shutdown_watcher() -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            log::info!("Received Ctrl-C signal, initiating shutdown...");
            let _ = tx.send(true);
        }
    });
    rx
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

pub async fn reverse_remote(
    config: RemoteConfig,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    cert::serve_cert(config.cert_listen_addr(), config.tls_cert.clone()).await?;

    let metrics = Metrics::new();
    if let Some(mgmt) = config.management_address {
        metrics::serve_management(mgmt, metrics.clone()).await?;
    }

    let shutdown_rx = spawn_shutdown_watcher();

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

    let mut quic_srv =
        quic::new_quic_server(config.quic_address, &config.tls_cert, &config.tls_key).await?;

    log::info!("QUIC tunnel listener on {}", config.quic_address);
    log::info!("HTTP reverse-proxy listener on {http_addr}");
    if let Some(ref path) = config.groups_path {
        log::info!("Loaded tunnel groups from {}", path.display());
    }
    log::info!("Tunnel groups: {:?}", groups.group_names());

    let groups_accept = groups.clone();
    let metrics_accept = metrics.clone();
    let connect_password = config.connect_password.clone();
    let mut accept_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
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
            let connect_password = connect_password.clone();
            let client_shutdown = accept_shutdown.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_group_registration(
                    conn,
                    groups,
                    metrics,
                    connect_password,
                    client_shutdown,
                )
                .await
                {
                    log::warn!("Tunnel client session ended: {e}");
                }
            });
        }
    });

    serve_http_proxy(http_addr, groups, metrics, &mut shutdown_rx).await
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
    connect_password: Option<String>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let peer = quic_conn
        .remote_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".into());

    let Some(mut reg_stream) = quic_conn.accept_bidirectional_stream().await? else {
        return Ok(());
    };

    if let Err(e) = negotiate_connect_auth(&mut reg_stream, connect_password.as_deref()).await {
        if connect_password.is_some() {
            metrics.registration("_", "unauthorized");
        }
        return Err(e);
    }

    let cmd = match proto::recv_command(&mut reg_stream).await {
        Ok(Some(cmd)) => cmd,
        Ok(None) => return Ok(()),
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
        let result = if e.contains("unknown") {
            "not_found"
        } else {
            "unauthorized"
        };
        metrics.registration(&group, result);
        let _ = proto::send_command(
            &mut reg_stream,
            &proto::ProtoCommand::RegisterErr(e.clone()),
        )
        .await;
        return Err(Box::new(GenericError(e)));
    }

    proto::send_command(&mut reg_stream, &proto::ProtoCommand::Registered).await?;

    let shared: SharedConnection = Arc::new(TunnelClient::new(quic_conn.handle()));
    if let Err(e) = groups.register(&group, shared.clone()).await {
        metrics.registration(&group, "error");
        return Err(Box::new(GenericError(e)));
    }
    metrics.registration(&group, "ok");
    metrics.client_registered(&group);
    log::info!("Registered tunnel client from {peer} on group {group}");

    // Keep `quic_conn` alive while monitoring the registration control stream.
    let _keep_conn = quic_conn;

    // Monitor the registration control stream for graceful close, disconnect,
    // or remote shutdown so the client is cleanly unregistered.
    loop {
        tokio::select! {
            res = proto::recv_command(&mut reg_stream) => match res {
                Ok(Some(proto::ProtoCommand::Closed)) => {
                    log::debug!("Group client {peer} closed connection");
                    let _ = proto::send_command(&mut reg_stream, &proto::ProtoCommand::Ack).await;
                    break;
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => {
                    log::debug!("Group client {peer} disconnected");
                    break;
                }
            },
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                let _ = proto::send_command(&mut reg_stream, &proto::ProtoCommand::Closed).await;
                break;
            }
        }
    }

    if groups.unregister(&group, &shared).await {
        metrics.client_unregistered(&group);
    }
    Ok(())
}

async fn serve_http_proxy(
    http_addr: SocketAddr,
    groups: TunnelGroups,
    metrics: Metrics,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let listener = TcpListener::bind(http_addr).await?;
    log::info!("HTTP proxy accepting connections on {http_addr}");

    loop {
        let (stream, peer) = tokio::select! {
            res = listener.accept() => res?,
            _ = wait_for_shutdown(shutdown_rx) => {
                log::info!("Global shutdown signal received, exiting...");
                return Ok(());
            }
        };
        let _ = stream.set_nodelay(true);
        let groups = groups.clone();
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| {
                let groups = groups.clone();
                let metrics = metrics.clone();
                async move { proxy_request(req, groups, metrics).await }
            });
            // Preserve header case and use tuned HTTP/1 framing on the public edge.
            if let Err(e) = server_http1::Builder::new()
                .keep_alive(true)
                .preserve_header_case(true)
                .title_case_headers(false)
                .max_buf_size(256 * 1024)
                .writev(true)
                .pipeline_flush(true)
                .serve_connection(io, svc)
                .await
            {
                log::debug!("HTTP connection from {peer} ended: {e}");
            }
        });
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
) -> Result<Response<ProxyBody>, std::io::Error> {
    let _inflight = metrics.track_inflight();
    let start = Instant::now();

    // Clone the refcounted HeaderValue (zero heap copy) so we can borrow host_key
    // across `req.into_parts()`.
    let host_hdr = req
        .headers()
        .get("x-forwarded-host")
        .or_else(|| req.headers().get(HOST))
        .cloned();
    let host_key = host_hdr
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .map(strip_host_port)
        .unwrap_or("");

    let Some(group) = groups.resolve_group(host_key) else {
        log::debug!(target: "sirang::proxy", "unknown host host={host_key}");
        metrics.proxy_request(host_key, "_", 502, start.elapsed());
        return Ok(framed_error(
            StatusCode::BAD_GATEWAY,
            b"bad gateway: unknown host",
        ));
    };

    let Some(client) = groups.next_client(group) else {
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

    // Fast path: reuse an idle keep-alive HTTP/1 QUIC stream to this tunnel client.
    let (sender, response) = 'send: {
        if let Some(mut pooled) = client.take_http_sender() {
            if pooled.ready().await.is_ok() {
                match pooled.try_send_request(outbound).await {
                    Ok(r) => break 'send (pooled, r),
                    Err(mut e) => {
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
                }
            }
        }

        let quic_stream = {
            let mut handle = client.handle.clone();
            match handle.open_bidirectional_stream().await {
                Ok(s) => s,
                Err(e) => {
                    log::warn!(target: "sirang::proxy", "open stream failed group={group}: {e}");
                    if groups.unregister(group, &client).await {
                        metrics.client_unregistered(group);
                    }
                    metrics.proxy_error();
                    metrics.proxy_request(host_key, group, 502, start.elapsed());
                    return Ok(framed_error(
                        StatusCode::BAD_GATEWAY,
                        b"bad gateway: tunnel stream error",
                    ));
                }
            }
        };

        let io = TokioIo::new(quic_stream);
        let (mut sender, conn) = match client_http1::Builder::new()
            .preserve_header_case(true)
            .max_buf_size(256 * 1024)
            .writev(true)
            .handshake(io)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                log::warn!(target: "sirang::proxy", "HTTP framing handshake failed: {e}");
                metrics.proxy_error();
                metrics.proxy_request(host_key, group, 502, start.elapsed());
                return Ok(framed_error(
                    StatusCode::BAD_GATEWAY,
                    b"bad gateway: framing error",
                ));
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let response = match sender.send_request(outbound).await {
            Ok(r) => r,
            Err(e) => {
                log::warn!(target: "sirang::proxy", "send_request failed: {e}");
                metrics.proxy_error();
                metrics.proxy_request(host_key, group, 502, start.elapsed());
                return Ok(framed_error(
                    StatusCode::BAD_GATEWAY,
                    b"bad gateway: upstream error",
                ));
            }
        };
        (sender, response)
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
    let quic_srv =
        quic::new_quic_server(config.quic_address, &config.tls_cert, &config.tls_key).await?;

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
    loop {
        let quic_conn = tokio::select! {
            res = quic_srv.accept() => match res {
                Some(qc) => qc,
                None => return Ok(()),
            },
            _ = wait_for_shutdown(shutdown_rx) => {
                log::info!("Global shutdown signal received, exiting...");
                return Ok(());
            }
        };
        metrics.quic_accepted();

        let cfg = config.clone();
        let client_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(e) =
                handle_client_connection(quic_conn, cfg, preferred_tcp_addr, client_shutdown).await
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
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    if let Ok(client_address) = quic_conn.remote_addr() {
        log::info!("Local client connected from {client_address}");
    }

    let Some(mut command_stream) = quic_conn.accept_bidirectional_stream().await? else {
        return Ok(());
    };

    negotiate_connect_auth(&mut command_stream, config.connect_password.as_deref()).await?;

    let (tcp_listener, bound_addr) = setup_tcp_listener(preferred_tcp_addr).await?;
    send_connection_handshake(&mut command_stream, bound_addr).await?;

    let (close_tcpwait_sender, mut close_tcpwait_receiver) = mpsc::channel::<()>(1);

    spawn_command_stream_handler(command_stream, close_tcpwait_sender, shutdown_rx);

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
    close_tcpwait_sender: Sender<()>,
    shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(handle_command_stream(
        command_stream,
        close_tcpwait_sender,
        shutdown_rx,
    ));
}

async fn handle_command_stream(
    mut command_stream: BidirectionalStream,
    close_tcpwait_sender: Sender<()>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            res = proto::recv_command(&mut command_stream) => match res {
                Ok(Some(proto::ProtoCommand::Closed)) => {
                    log::debug!("Local tunnel instance has closed the connection");
                    if let Err(e) = proto::send_command(&mut command_stream, &proto::ProtoCommand::Ack).await {
                        log::warn!("Failed to send ACK: {e}");
                    }
                    break;
                }
                Ok(Some(_)) => {
                    log::debug!("Received unhandled command");
                }
                Ok(None) | Err(_) => break,
            },
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                let _ = proto::send_command(&mut command_stream, &proto::ProtoCommand::Closed).await;
                break;
            }
        }
    }

    let _ = close_tcpwait_sender.send(()).await;
}
