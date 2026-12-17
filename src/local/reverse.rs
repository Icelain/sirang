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
use tokio::net::TcpStream;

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

    let accept_loop = async {
        while let Some(s) = quic_client.accept_bidirectional_stream().await? {
            spawn_tunnel_handler(
                s,
                config.local_tcp_server_addr,
                config.buffer_size,
                use_http,
                print_requests,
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
) {
    tokio::spawn(async move {
        if use_http {
            if let Err(e) = handle_http_tunnel(quic_stream, tcp_addr, print_requests).await {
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
    local_tcp_addr: SocketAddr,
    print_requests: bool,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let io = TokioIo::new(quic_stream);

    let service = service_fn(move |req: Request<Incoming>| async move {
        proxy_http(req, local_tcp_addr, print_requests).await
    });

    if let Err(e) = server_http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(false)
        .max_buf_size(256 * 1024)
        .writev(true)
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

async fn proxy_http(
    req: Request<Incoming>,
    local_tcp_addr: SocketAddr,
    print_requests: bool,
) -> Result<Response<Incoming>, std::io::Error> {
    let method = req.method().clone();
    let uri = req.uri().clone();

    let outbound: Request<LocalBody> = if print_requests {
        let (parts, body) = req.into_parts();
        let body_bytes = body
            .collect()
            .await
            .map_err(|e| std::io::Error::other(format!("Failed to read request body: {e}")))?
            .to_bytes();
        display_http_request(&parts, &body_bytes);
        Request::from_parts(parts, LocalBody::Full(Full::new(body_bytes)))
    } else {
        let (parts, body) = req.into_parts();
        Request::from_parts(parts, LocalBody::Incoming(body))
    };

    let response = send_to_local(outbound, local_tcp_addr)
        .await
        .map_err(std::io::Error::other)?;

    log::info!(
        "HTTP {} {} -> {} ({} bytes)",
        method,
        uri,
        response.status(),
        response.body().size_hint().exact().unwrap_or(0)
    );

    Ok(response)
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
    req: Request<LocalBody>,
    local_tcp_addr: SocketAddr,
) -> Result<Response<Incoming>, String> {
    let stream = TcpStream::connect(local_tcp_addr)
        .await
        .map_err(|e| format!("Unable to connect to local address {local_tcp_addr}: {e}"))?;
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);

    let (mut sender, conn) = client_http1::Builder::new()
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

    sender
        .send_request(req)
        .await
        .map_err(|e| format!("Failed to send request to local: {e}"))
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
