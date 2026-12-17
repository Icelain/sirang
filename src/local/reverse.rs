use super::config::LocalConfig;
use super::{ensure_tls_cert, setup_quic_connection};
use crate::{
    common::proto::{self, ProtoCommand},
    errors::GenericError,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use std::pin::Pin;
use std::task::{Context, Poll};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use s2n_quic::stream::BidirectionalStream;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpStream;

const MAX_IDLE_LOCAL_CONNS: usize = 128;
const INLINE_BODY_MAX_BYTES: u64 = 256 * 1024;

struct LocalHttpPool {
    addr: SocketAddr,
    idle: Mutex<Vec<client_http1::SendRequest<LocalBody>>>,
}

impl LocalHttpPool {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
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
        let stream = TcpStream::connect(self.addr)
            .await
            .map_err(|e| format!("Unable to connect to local address {}: {e}", self.addr))?;
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);

        let (sender, conn) = client_http1::Builder::new()
            .preserve_header_case(true)
            .max_buf_size(256 * 1024)
            .writev(true)
            .handshake(io)
            .await
            .map_err(|e| format!("HTTP handshake with local failed: {e}"))?;

        tokio::spawn(async move {
            if let Err(e) = conn.await {
                log::debug!("Local HTTP connection closed with error: {e}");
            }
        });

        Ok(sender)
    }
}

pub async fn reverse_local(
    mut config: LocalConfig,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    ensure_tls_cert(&mut config).await?;
    let mut quic_client = setup_quic_connection(&config).await?;

    let group_mode = config.tunnel_group.is_some();

    let print_requests = config.http_mode;
    let (command_stream, use_http) = if group_mode {
        let stream = register_with_group(&mut quic_client, &config).await?;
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
        let mut command_stream = quic_client.open_bidirectional_stream().await?;
        let remote_tcp_address =
            perform_handshake(&mut command_stream, config.connect_password.as_deref()).await?;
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

    let http_pool = Arc::new(LocalHttpPool::new(config.local_tcp_server_addr));

    let accept_loop = async {
        while let Some(s) = quic_client.accept_bidirectional_stream().await? {
            spawn_tunnel_handler(
                s,
                config.local_tcp_server_addr,
                config.buffer_size,
                use_http,
                print_requests,
                http_pool.clone(),
            );
        }
        Ok::<(), Box<dyn Error + Send + Sync + 'static>>(())
    };

    tokio::select! {
        res = accept_loop => res?,
        _ = handle_command_stream(command_stream) => {}
    }

    Ok(())
}

async fn register_with_group(
    quic_client: &mut s2n_quic::connection::Connection,
    config: &LocalConfig,
) -> Result<BidirectionalStream, Box<dyn Error + Send + Sync + 'static>> {
    let group = config
        .tunnel_group
        .as_ref()
        .ok_or_else(|| GenericError("tunnel group required".into()))?;

    let mut stream = quic_client.open_bidirectional_stream().await?;

    complete_connect_auth(&mut stream, config.connect_password.as_deref()).await?;

    let cmd = ProtoCommand::Register {
        group: group.clone(),
        authorization: config.authorization.clone(),
    };
    proto::send_command(&mut stream, &cmd).await?;

    match proto::recv_command(&mut stream).await? {
        Some(ProtoCommand::Registered) => Ok(stream),
        Some(ProtoCommand::RegisterErr(msg)) => Err(Box::new(GenericError(format!(
            "registration rejected: {msg}"
        )))),
        Some(ProtoCommand::AuthRequired) => Err(Box::new(GenericError(
            "remote requires --connect-password".into(),
        ))),
        Some(ProtoCommand::AuthErr(msg)) => Err(Box::new(GenericError(format!(
            "connect password rejected: {msg}"
        )))),
        None => Err(Box::new(GenericError(
            "no registration response from remote".into(),
        ))),
        other => Err(Box::new(GenericError(format!(
            "unexpected registration response: {other:?}"
        )))),
    }
}

/// Complete the initial connect-password handshake with the remote.
/// Remote always sends either `AuthOk` (no password required) or `AuthRequired`.
async fn complete_connect_auth(
    stream: &mut BidirectionalStream,
    password: Option<&str>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    match proto::recv_command(stream).await? {
        Some(ProtoCommand::AuthOk) => {
            if password.is_some() {
                log::debug!("Remote did not require a connect password");
            }
            Ok(())
        }
        Some(ProtoCommand::AuthRequired) => {
            let password = password.ok_or_else(|| {
                GenericError("remote requires a connect password; pass --connect-password".into())
            })?;

            proto::send_command(stream, &ProtoCommand::Auth(password.to_string())).await?;

            match proto::recv_command(stream).await? {
                Some(ProtoCommand::AuthOk) => {
                    log::info!("Connect password accepted by remote");
                    Ok(())
                }
                Some(ProtoCommand::AuthErr(msg)) => Err(Box::new(GenericError(format!(
                    "connect password rejected: {msg}"
                )))),
                None => Err(Box::new(GenericError(
                    "no AUTH response from remote".into(),
                ))),
                other => Err(Box::new(GenericError(format!(
                    "unexpected response to AUTH: {other:?}"
                )))),
            }
        }
        Some(ProtoCommand::AuthErr(msg)) => Err(Box::new(GenericError(format!(
            "connect password rejected: {msg}"
        )))),
        None => Err(Box::new(GenericError(
            "remote closed during connect handshake".into(),
        ))),
        other => Err(Box::new(GenericError(format!(
            "unexpected connect handshake command from remote: {other:?}"
        )))),
    }
}

async fn perform_handshake(
    command_stream: &mut BidirectionalStream,
    connect_password: Option<&str>,
) -> Result<SocketAddr, Box<dyn Error + Send + Sync + 'static>> {
    complete_connect_auth(command_stream, connect_password).await?;

    let cmd = proto::recv_command(command_stream)
        .await?
        .ok_or_else(|| GenericError("Unable to receive handshake data".to_string()))?;

    log::debug!("Handshake complete");

    match cmd {
        ProtoCommand::Connected(socket_addr) => Ok(socket_addr),
        ProtoCommand::AuthErr(msg) => Err(Box::new(GenericError(format!(
            "connect password rejected: {msg}"
        )))),
        _ => Err(Box::new(GenericError(
            "Invalid command from remote instance".to_string(),
        ))),
    }
}

fn spawn_tunnel_handler(
    quic_stream: BidirectionalStream,
    tcp_addr: SocketAddr,
    buffer_size: usize,
    use_http: bool,
    print_requests: bool,
    http_pool: Arc<LocalHttpPool>,
) {
    tokio::spawn(async move {
        if use_http {
            if let Err(e) = handle_http_tunnel(quic_stream, http_pool, print_requests).await {
                log::debug!("HTTP tunnel stream error: {e}");
            }
        } else if let Err(e) = handle_single_tunnel(quic_stream, tcp_addr, buffer_size).await {
            log::debug!("Tunnel stream error: {e}");
        }
    });
}

async fn handle_single_tunnel(
    mut quic_stream: BidirectionalStream,
    tcp_addr: SocketAddr,
    buffer_size: usize,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let mut tcp_stream = TcpStream::connect(tcp_addr).await?;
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
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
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
        .serve_connection(io, service)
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

async fn proxy_http(
    req: Request<Incoming>,
    http_pool: Arc<LocalHttpPool>,
    print_requests: bool,
) -> Result<Response<LocalRespBody>, std::io::Error> {
    let log_meta = if log::log_enabled!(log::Level::Info) {
        Some((req.method().clone(), req.uri().clone()))
    } else {
        None
    };

    let (parts, body) = req.into_parts();
    let outbound_body = if print_requests {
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
    } else if body.is_end_stream() {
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

    let (sender, response) = send_to_local(Request::from_parts(parts, outbound_body), &http_pool)
        .await
        .map_err(std::io::Error::other)?;

    let (mut res_parts, res_body) = response.into_parts();
    // Keep the QUIC stream alive even if the local backend replied with Connection: close.
    res_parts.headers.remove(hyper::header::CONNECTION);

    let (res_len, out_body) = if res_body.is_end_stream() {
        http_pool.put(sender);
        (0usize, LocalRespBody::Full(Full::new(Bytes::new())))
    } else if res_body
        .size_hint()
        .exact()
        .is_some_and(|n| n <= INLINE_BODY_MAX_BYTES)
    {
        let res_bytes = res_body
            .collect()
            .await
            .map_err(|e| std::io::Error::other(format!("Failed to read response body: {e}")))?
            .to_bytes();
        http_pool.put(sender);
        let len = res_bytes.len();
        (len, LocalRespBody::Full(Full::new(res_bytes)))
    } else {
        let len = res_body.size_hint().exact().unwrap_or(0) as usize;
        (
            len,
            LocalRespBody::Streamed {
                inner: res_body,
                sender: Some(sender),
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

async fn handle_command_stream(command_stream: BidirectionalStream) {
    let (mut receiver, mut sender) = command_stream.split();
    let mut ctrl_c = std::pin::pin!(tokio::signal::ctrl_c());
    let mut ctrl_c_sent = false;
    let mut recv_fut = std::pin::pin!(async {
        while let Ok(Some(cmd)) = proto::recv_command(&mut receiver).await {
            match cmd {
                ProtoCommand::Closed => {
                    log::info!("Remote tunnel instance has closed the connection");
                    break;
                }
                ProtoCommand::Ack => {
                    log::info!("Closing local instance");
                    break;
                }
                _ => {}
            }
        }
    });

    loop {
        tokio::select! {
            _ = &mut recv_fut => break,
            res = &mut ctrl_c, if !ctrl_c_sent => {
                ctrl_c_sent = true;
                if res.is_ok() {
                    if let Err(e) = proto::send_command(&mut sender, &ProtoCommand::Closed).await {
                        log::warn!("Could not send CLOSED to remote reverse tunnel instance: {e}");
                        break;
                    }
                }
            }
        }
    }
}
