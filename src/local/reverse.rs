use super::config::LocalConfig;
use super::{ensure_tls_cert, setup_quic_connection};
use crate::{
    common::{
        proto::{self, ProtoCommand},
        spawn_shutdown_watcher, wait_for_shutdown,
    },
    errors::GenericError,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1 as client_http1;
use hyper::header::{HeaderMap, CONNECTION, CONTENT_TYPE, UPGRADE};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use s2n_quic::stream::BidirectionalStream;
use std::error::Error;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::watch;

const MAX_IDLE_LOCAL_CONNS: usize = 128;
const INLINE_BODY_MAX_BYTES: u64 = 256 * 1024;
const LOCAL_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HEALTHY_SESSION_RESET_SECS: u64 = 10;

type BoxErr = Box<dyn Error + Send + Sync + 'static>;

enum SessionError {
    /// Permanent auth/configuration failure — do not retry.
    Permanent(BoxErr),
    /// Transient transport/network error — eligible for reconnect.
    Transient(BoxErr),
}

enum SessionEnd {
    Shutdown,
    RemoteClosed,
}

struct LocalHttpPool {
    addr: SocketAddr,
    connect_timeout: Duration,
    idle: Mutex<Vec<client_http1::SendRequest<LocalBody>>>,
}

impl LocalHttpPool {
    fn new(addr: SocketAddr, connect_timeout: Duration) -> Self {
        Self {
            addr,
            connect_timeout,
            idle: Mutex::new(Vec::with_capacity(32)),
        }
    }

    fn take(&self) -> Option<client_http1::SendRequest<LocalBody>> {
        let mut pool = self.idle.lock().unwrap();
        while let Some(sender) = pool.pop() {
            if !sender.is_closed() {
                return Some(sender);
            }
        }
        None
    }

    fn put(&self, sender: client_http1::SendRequest<LocalBody>) {
        if sender.is_closed() {
            return;
        }
        let mut pool = self.idle.lock().unwrap();
        if pool.len() < MAX_IDLE_LOCAL_CONNS {
            pool.push(sender);
        }
    }

    async fn connect(&self) -> Result<client_http1::SendRequest<LocalBody>, String> {
        self.connect_inner(false).await
    }

    async fn connect_for_upgrade(&self) -> Result<client_http1::SendRequest<LocalBody>, String> {
        self.connect_inner(true).await
    }

    async fn connect_inner(
        &self,
        with_upgrades: bool,
    ) -> Result<client_http1::SendRequest<LocalBody>, String> {
        let stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect(self.addr))
            .await
            .map_err(|_| format!("Timed out connecting to local address {}", self.addr))?
            .map_err(|e| format!("Unable to connect to local address {}: {e}", self.addr))?;
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);

        let (sender, conn) = tokio::time::timeout(
            self.connect_timeout,
            client_http1::Builder::new()
                .preserve_header_case(true)
                .max_buf_size(256 * 1024)
                .writev(true)
                .handshake(io),
        )
        .await
        .map_err(|_| format!("HTTP handshake with local {} timed out", self.addr))?
        .map_err(|e| format!("HTTP handshake with local failed: {e}"))?;

        if with_upgrades {
            tokio::spawn(async move {
                if let Err(e) = conn.with_upgrades().await {
                    log::debug!("Local upgraded HTTP connection closed with error: {e}");
                }
            });
        } else {
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    log::debug!("Local HTTP connection closed with error: {e}");
                }
            });
        }

        Ok(sender)
    }
}

fn jittered_delay(base: Duration) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let max_jitter_ms = (base.as_millis() as u64 / 4).max(1);
    let jitter_ms = nanos % max_jitter_ms;
    base + Duration::from_millis(jitter_ms)
}

pub async fn reverse_local(mut config: LocalConfig) -> Result<(), BoxErr> {
    ensure_tls_cert(&mut config).await?;
    let mut shutdown_rx = spawn_shutdown_watcher();
    let mut backoff = config.reconnect_initial_delay;

    loop {
        if *shutdown_rx.borrow() {
            return Ok(());
        }

        let attempt_start = Instant::now();
        match run_reverse_session(&config, &mut shutdown_rx).await {
            Ok(SessionEnd::Shutdown) => return Ok(()),
            Ok(SessionEnd::RemoteClosed) => {
                if !config.reconnect {
                    return Ok(());
                }
                if attempt_start.elapsed() >= Duration::from_secs(HEALTHY_SESSION_RESET_SECS) {
                    backoff = config.reconnect_initial_delay;
                }
                let wait = jittered_delay(backoff);
                log::warn!(
                    "Tunnel session disconnected; reconnecting to {} in {:.2}s...",
                    config.remote_host,
                    wait.as_secs_f64()
                );
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
                }
                backoff = (backoff * 2).min(config.reconnect_max_delay);
            }
            Err(SessionError::Permanent(e)) => return Err(e),
            Err(SessionError::Transient(e)) => {
                if !config.reconnect {
                    return Err(e);
                }
                if attempt_start.elapsed() >= Duration::from_secs(HEALTHY_SESSION_RESET_SECS) {
                    backoff = config.reconnect_initial_delay;
                }
                let wait = jittered_delay(backoff);
                log::warn!(
                    "Tunnel error ({e}); reconnecting to {} in {:.2}s...",
                    config.remote_host,
                    wait.as_secs_f64()
                );
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
                }
                backoff = (backoff * 2).min(config.reconnect_max_delay);
            }
        }
    }
}

async fn run_reverse_session(
    config: &LocalConfig,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<SessionEnd, SessionError> {
    let mut quic_client = setup_quic_connection(config)
        .await
        .map_err(SessionError::Transient)?;

    let group_mode = config.tunnel_group.is_some();
    let print_requests = config.http_mode;

    let (command_stream, use_http) = if group_mode {
        let stream = tokio::time::timeout(
            config.connect_timeout,
            register_with_group(&mut quic_client, config),
        )
        .await
        .map_err(|_| {
            SessionError::Transient(Box::new(GenericError(
                "timed out waiting for group registration".into(),
            )))
        })??;

        log::info!(
            "Registered on tunnel group {:?} at {} ({}); proxying HTTP to {}",
            config.tunnel_group,
            config.remote_host,
            config.remote_quic_server_addr,
            config.local_tcp_server_addr
        );
        if print_requests {
            log::info!("HTTP request printing enabled");
        }
        // Always HTTP-proxy in group mode (reverst parity).
        (stream, true)
    } else {
        let mut command_stream = quic_client
            .open_bidirectional_stream()
            .await
            .map_err(|e| SessionError::Transient(Box::new(e)))?;
        let remote_tcp_address = tokio::time::timeout(
            config.connect_timeout,
            perform_handshake(&mut command_stream, config.connect_password.as_deref()),
        )
        .await
        .map_err(|_| {
            SessionError::Transient(Box::new(GenericError(
                "timed out waiting for reverse handshake".into(),
            )))
        })??;

        log::info!(
            "Access this tunnel at {} (via remote {})",
            remote_tcp_address,
            config.remote_host
        );
        if print_requests {
            log::info!("HTTP mode enabled: requests over the tunnel are parsed and printed here");
        }
        (command_stream, print_requests)
    };

    let http_pool = Arc::new(LocalHttpPool::new(
        config.local_tcp_server_addr,
        config.connect_timeout,
    ));

    let accept_loop = async {
        while let Some(s) = quic_client.accept_bidirectional_stream().await? {
            spawn_tunnel_handler(
                s,
                config.local_tcp_server_addr,
                config.buffer_size,
                config.connect_timeout,
                use_http,
                print_requests,
                http_pool.clone(),
            );
        }
        Ok::<(), BoxErr>(())
    };

    tokio::select! {
        res = accept_loop => {
            res.map_err(SessionError::Transient)?;
            Ok(SessionEnd::RemoteClosed)
        }
        end = handle_command_stream(command_stream, config.keepalive_timeout, shutdown_rx) => Ok(end),
    }
}

async fn register_with_group(
    quic_client: &mut s2n_quic::connection::Connection,
    config: &LocalConfig,
) -> Result<BidirectionalStream, SessionError> {
    let group = config
        .tunnel_group
        .as_ref()
        .ok_or_else(|| SessionError::Permanent(Box::new(GenericError("tunnel group required".into()))))?;

    let mut stream = quic_client
        .open_bidirectional_stream()
        .await
        .map_err(|e| SessionError::Transient(Box::new(e)))?;

    complete_connect_auth(&mut stream, config.connect_password.as_deref()).await?;

    let cmd = ProtoCommand::Register {
        group: group.clone(),
        authorization: config.authorization.clone(),
    };
    proto::send_command(&mut stream, &cmd)
        .await
        .map_err(SessionError::Transient)?;

    match proto::recv_command(&mut stream)
        .await
        .map_err(SessionError::Transient)?
    {
        Some(ProtoCommand::Registered) => Ok(stream),
        Some(ProtoCommand::RegisterErr(msg)) => Err(SessionError::Permanent(Box::new(
            GenericError(format!("registration rejected: {msg}")),
        ))),
        Some(ProtoCommand::AuthRequired) => Err(SessionError::Permanent(Box::new(GenericError(
            "remote requires --connect-password".into(),
        )))),
        Some(ProtoCommand::AuthErr(msg)) => Err(SessionError::Permanent(Box::new(GenericError(
            format!("connect password rejected: {msg}"),
        )))),
        None => Err(SessionError::Transient(Box::new(GenericError(
            "no registration response from remote".into(),
        )))),
        other => Err(SessionError::Transient(Box::new(GenericError(format!(
            "unexpected registration response: {other:?}"
        ))))),
    }
}

/// Complete the initial connect-password handshake with the remote.
/// Remote always sends either `AuthOk` (no password required) or `AuthRequired`.
async fn complete_connect_auth(
    stream: &mut BidirectionalStream,
    password: Option<&str>,
) -> Result<(), SessionError> {
    match proto::recv_command(stream)
        .await
        .map_err(SessionError::Transient)?
    {
        Some(ProtoCommand::AuthOk) => {
            if password.is_some() {
                log::debug!("Remote did not require a connect password");
            }
            Ok(())
        }
        Some(ProtoCommand::AuthRequired) => {
            let password = password.ok_or_else(|| {
                SessionError::Permanent(Box::new(GenericError(
                    "remote requires a connect password; pass --connect-password".into(),
                )))
            })?;

            proto::send_command(stream, &ProtoCommand::Auth(password.to_string()))
                .await
                .map_err(SessionError::Transient)?;

            match proto::recv_command(stream)
                .await
                .map_err(SessionError::Transient)?
            {
                Some(ProtoCommand::AuthOk) => {
                    log::info!("Connect password accepted by remote");
                    Ok(())
                }
                Some(ProtoCommand::AuthErr(msg)) => Err(SessionError::Permanent(Box::new(
                    GenericError(format!("connect password rejected: {msg}")),
                ))),
                None => Err(SessionError::Transient(Box::new(GenericError(
                    "no AUTH response from remote".into(),
                )))),
                other => Err(SessionError::Transient(Box::new(GenericError(format!(
                    "unexpected response to AUTH: {other:?}"
                ))))),
            }
        }
        Some(ProtoCommand::AuthErr(msg)) => Err(SessionError::Permanent(Box::new(GenericError(
            format!("connect password rejected: {msg}"),
        )))),
        None => Err(SessionError::Transient(Box::new(GenericError(
            "remote closed during connect handshake".into(),
        )))),
        other => Err(SessionError::Transient(Box::new(GenericError(format!(
            "unexpected connect handshake command from remote: {other:?}"
        ))))),
    }
}

async fn perform_handshake(
    command_stream: &mut BidirectionalStream,
    connect_password: Option<&str>,
) -> Result<SocketAddr, SessionError> {
    complete_connect_auth(command_stream, connect_password).await?;

    let cmd = proto::recv_command(command_stream)
        .await
        .map_err(SessionError::Transient)?
        .ok_or_else(|| {
            SessionError::Transient(Box::new(GenericError(
                "Unable to receive handshake data".to_string(),
            )))
        })?;

    log::debug!("Handshake complete");

    match cmd {
        ProtoCommand::Connected(socket_addr) => Ok(socket_addr),
        ProtoCommand::AuthErr(msg) => Err(SessionError::Permanent(Box::new(GenericError(
            format!("connect password rejected: {msg}"),
        )))),
        _ => Err(SessionError::Transient(Box::new(GenericError(
            "Invalid command from remote instance".to_string(),
        )))),
    }
}

fn spawn_tunnel_handler(
    quic_stream: BidirectionalStream,
    tcp_addr: SocketAddr,
    buffer_size: usize,
    connect_timeout: Duration,
    use_http: bool,
    print_requests: bool,
    http_pool: Arc<LocalHttpPool>,
) {
    tokio::spawn(async move {
        if use_http {
            if let Err(e) = handle_http_tunnel(quic_stream, http_pool, print_requests).await {
                log::debug!("HTTP tunnel stream error: {e}");
            }
        } else if let Err(e) =
            handle_single_tunnel(quic_stream, tcp_addr, buffer_size, connect_timeout).await
        {
            log::debug!("Tunnel stream error: {e}");
        }
    });
}

async fn handle_single_tunnel(
    mut quic_stream: BidirectionalStream,
    tcp_addr: SocketAddr,
    buffer_size: usize,
    connect_timeout: Duration,
) -> Result<(), BoxErr> {
    let mut tcp_stream = tokio::time::timeout(connect_timeout, TcpStream::connect(tcp_addr))
        .await
        .map_err(|_| {
            Box::new(GenericError(format!(
                "Timed out connecting to local target {tcp_addr}"
            ))) as BoxErr
        })??;
    let _ = tcp_stream.set_nodelay(true);

    tokio::io::copy_bidirectional_with_sizes(
        &mut tcp_stream,
        &mut quic_stream,
        buffer_size,
        buffer_size,
    )
    .await?;

    Ok(())
}

/// HTTP mode / group mode: hyper parses requests on the QUIC stream,
/// optionally prints them when `-H/--http` is set, and proxies to the local TCP target.
async fn handle_http_tunnel(
    quic_stream: BidirectionalStream,
    http_pool: Arc<LocalHttpPool>,
    print_requests: bool,
) -> Result<(), BoxErr> {
    let io = TokioIo::new(quic_stream);

    let service = service_fn(move |req: Request<Incoming>| {
        let http_pool = http_pool.clone();
        async move { proxy_http(req, http_pool, print_requests).await }
    });

    if let Err(e) = server_http1::Builder::new()
        .keep_alive(true)
        .preserve_header_case(true)
        .title_case_headers(false)
        .max_buf_size(256 * 1024)
        .writev(true)
        .pipeline_flush(true)
        .timer(TokioTimer::new())
        .header_read_timeout(LOCAL_HEADER_READ_TIMEOUT)
        .serve_connection(io, service)
        .with_upgrades()
        .await
    {
        log::debug!("HTTP connection on tunnel ended: {e}");
    }

    Ok(())
}

enum LocalBody {
    Incoming(Incoming),
    Full(Full<Bytes>),
}

impl Body for LocalBody {
    type Data = Bytes;
    type Error = hyper::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            LocalBody::Incoming(inner) => Pin::new(inner).poll_frame(cx),
            LocalBody::Full(inner) => Pin::new(inner)
                .poll_frame(cx)
                .map_err(|never| match never {}),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            LocalBody::Incoming(inner) => inner.is_end_stream(),
            LocalBody::Full(inner) => inner.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            LocalBody::Incoming(inner) => inner.size_hint(),
            LocalBody::Full(inner) => inner.size_hint(),
        }
    }
}

enum LocalRespBody {
    Full(Full<Bytes>),
    Streamed {
        inner: Incoming,
        sender: Option<client_http1::SendRequest<LocalBody>>,
        pool: Arc<LocalHttpPool>,
    },
}

impl Body for LocalRespBody {
    type Data = Bytes;
    type Error = hyper::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            LocalRespBody::Full(inner) => Pin::new(inner)
                .poll_frame(cx)
                .map_err(|never| match never {}),
            LocalRespBody::Streamed {
                inner,
                sender,
                pool,
            } => {
                let poll = Pin::new(inner).poll_frame(cx);
                if matches!(poll, Poll::Ready(None)) {
                    if let Some(s) = sender.take() {
                        pool.put(s);
                    }
                }
                poll
            }
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            LocalRespBody::Full(inner) => inner.is_end_stream(),
            LocalRespBody::Streamed { inner, .. } => inner.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            LocalRespBody::Full(inner) => inner.size_hint(),
            LocalRespBody::Streamed { inner, .. } => inner.size_hint(),
        }
    }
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

async fn proxy_http(
    mut req: Request<Incoming>,
    http_pool: Arc<LocalHttpPool>,
    print_requests: bool,
) -> Result<Response<LocalRespBody>, std::io::Error> {
    let is_upgrade = is_upgrade_request(req.headers());
    let tunnel_upgrade = if is_upgrade {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let log_meta = if log::log_enabled!(log::Level::Info) {
        Some((req.method().clone(), req.uri().clone()))
    } else {
        None
    };

    let (parts, body) = req.into_parts();
    let outbound_body = if print_requests && !is_upgrade {
        let body_bytes = if body.is_end_stream() {
            Bytes::new()
        } else {
            body.collect()
                .await
                .map_err(|e| std::io::Error::other(format!("Failed to read request body: {e}")))?
                .to_bytes()
        };
        display_http_request(&parts, &body_bytes);
        LocalBody::Full(Full::new(body_bytes))
    } else if body.is_end_stream() || is_upgrade {
        if print_requests {
            display_http_request(&parts, &Bytes::new());
        }
        LocalBody::Full(Full::new(Bytes::new()))
    } else if body
        .size_hint()
        .exact()
        .is_some_and(|n| n <= INLINE_BODY_MAX_BYTES)
    {
        let body_bytes = body
            .collect()
            .await
            .map_err(|e| std::io::Error::other(format!("Failed to read request body: {e}")))?
            .to_bytes();
        LocalBody::Full(Full::new(body_bytes))
    } else {
        LocalBody::Incoming(body)
    };

    let (sender, mut response) = if is_upgrade {
        let mut s = http_pool
            .connect_for_upgrade()
            .await
            .map_err(std::io::Error::other)?;
        let resp = s
            .send_request(Request::from_parts(parts, outbound_body))
            .await
            .map_err(|e| std::io::Error::other(format!("Failed to send upgrade to local: {e}")))?;
        (s, resp)
    } else {
        send_to_local(Request::from_parts(parts, outbound_body), &http_pool)
            .await
            .map_err(std::io::Error::other)?
    };

    // Splice upgraded bidirectional streams (WebSockets / 101 Switching Protocols).
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(tunnel_up) = tunnel_upgrade {
            let backend_up = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                match tokio::try_join!(tunnel_up, backend_up) {
                    Ok((t_up, b_up)) => {
                        let mut t = TokioIo::new(t_up);
                        let mut b = TokioIo::new(b_up);
                        if let Err(e) = tokio::io::copy_bidirectional(&mut t, &mut b).await {
                            log::debug!("Local upgraded stream ended: {e}");
                        }
                    }
                    Err(e) => {
                        log::debug!("Local upgrade splice failed: {e}");
                    }
                }
            });
        }
        let (res_parts, _) = response.into_parts();
        if let Some((method, uri)) = log_meta {
            log::info!("HTTP {} {} -> 101 (upgrade)", method, uri);
        }
        return Ok(Response::from_parts(
            res_parts,
            LocalRespBody::Full(Full::new(Bytes::new())),
        ));
    }

    let (mut res_parts, res_body) = response.into_parts();
    // Keep the QUIC stream alive even if the local backend replied with Connection: close.
    res_parts.headers.remove(hyper::header::CONNECTION);
    let force_stream = is_event_stream(&res_parts.headers);

    let (res_len, out_body) = if res_body.is_end_stream() {
        if !is_upgrade {
            http_pool.put(sender);
        }
        (0usize, LocalRespBody::Full(Full::new(Bytes::new())))
    } else if !force_stream
        && res_body
            .size_hint()
            .exact()
            .is_some_and(|n| n <= INLINE_BODY_MAX_BYTES)
    {
        let res_bytes = res_body
            .collect()
            .await
            .map_err(|e| std::io::Error::other(format!("Failed to read response body: {e}")))?
            .to_bytes();
        if !is_upgrade {
            http_pool.put(sender);
        }
        let len = res_bytes.len();
        (len, LocalRespBody::Full(Full::new(res_bytes)))
    } else {
        let len = res_body.size_hint().exact().unwrap_or(0) as usize;
        (
            len,
            LocalRespBody::Streamed {
                inner: res_body,
                sender: if is_upgrade { None } else { Some(sender) },
                pool: http_pool,
            },
        )
    };

    if let Some((method, uri)) = log_meta {
        log::info!(
            "HTTP {} {} -> {} ({} bytes)",
            method,
            uri,
            res_parts.status,
            res_len
        );
    }

    Ok(Response::from_parts(res_parts, out_body))
}

fn display_http_request(parts: &hyper::http::request::Parts, body: &Bytes) {
    println!("---------- HTTP request ----------");
    println!("{} {} {:?}", parts.method, parts.uri, parts.version);
    for (name, value) in parts.headers.iter() {
        let value = value.to_str().unwrap_or("<non-utf8>");
        println!("{name}: {value}");
    }
    if body.is_empty() {
        println!("(empty body)");
    } else {
        println!();
        match std::str::from_utf8(body) {
            Ok(text) => println!("{text}"),
            Err(_) => println!("<binary body, {} bytes>", body.len()),
        }
    }
    println!("----------------------------------");
}

async fn send_to_local(
    mut outbound: Request<LocalBody>,
    http_pool: &LocalHttpPool,
) -> Result<(client_http1::SendRequest<LocalBody>, Response<Incoming>), String> {
    // Fast path: reuse an idle keep-alive connection to the local backend.
    if let Some(mut sender) = http_pool.take() {
        if sender.ready().await.is_ok() {
            match sender.try_send_request(outbound).await {
                Ok(resp) => return Ok((sender, resp)),
                Err(mut e) => {
                    if let Some(orig) = e.take_message() {
                        outbound = orig;
                    } else {
                        return Err("Failed to send request to local on pooled connection".into());
                    }
                }
            }
        }
    }

    let mut sender = http_pool.connect().await?;
    let resp = sender
        .send_request(outbound)
        .await
        .map_err(|e| format!("Failed to send request to local: {e}"))?;
    Ok((sender, resp))
}

async fn handle_command_stream(
    command_stream: BidirectionalStream,
    keepalive_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> SessionEnd {
    let (mut receiver, mut sender) = command_stream.split();
    let mut closing = false;

    loop {
        tokio::select! {
            res = tokio::time::timeout(keepalive_timeout, proto::recv_command(&mut receiver)) => match res {
                Ok(Ok(Some(ProtoCommand::Closed))) => {
                    log::info!("Remote tunnel instance has closed the connection");
                    return if closing { SessionEnd::Shutdown } else { SessionEnd::RemoteClosed };
                }
                Ok(Ok(Some(ProtoCommand::Ack))) => {
                    log::info!("Closing local instance");
                    return SessionEnd::Shutdown;
                }
                Ok(Ok(Some(ProtoCommand::Ping))) => {
                    if let Err(e) = proto::send_command(&mut sender, &ProtoCommand::Pong).await {
                        log::debug!("Failed to send keepalive PONG: {e}");
                        return if closing { SessionEnd::Shutdown } else { SessionEnd::RemoteClosed };
                    }
                }
                Ok(Ok(Some(_))) => {}
                Ok(Ok(None)) | Ok(Err(_)) => {
                    return if closing { SessionEnd::Shutdown } else { SessionEnd::RemoteClosed };
                }
                Err(_) => {
                    log::warn!("Control stream idle for {keepalive_timeout:?} without keepalive; reconnecting");
                    return if closing { SessionEnd::Shutdown } else { SessionEnd::RemoteClosed };
                }
            },
            _ = wait_for_shutdown(shutdown_rx), if !closing => {
                closing = true;
                if let Err(e) = proto::send_command(&mut sender, &ProtoCommand::Closed).await {
                    log::warn!("Could not send CLOSED to remote reverse tunnel instance: {e}");
                    return SessionEnd::Shutdown;
                }
            }
        }
    }
}
