pub const DEFAULT_BUFSIZE: usize = 1024 * 128;

#[derive(Debug, PartialEq, Clone)]
pub enum TunnelType {
    Forward,
    Reverse,
}

/// Output format for process logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

struct JsonLogger {
    max_level: log::LevelFilter,
}

/// Format a log record into a single JSON line (newline-delimited JSON).
pub fn format_json_log_line(ts_ms: u128, level: &str, target: &str, msg: &str) -> String {
    serde_json::json!({
        "ts_ms": ts_ms,
        "level": level,
        "target": target,
        "msg": msg,
    })
    .to_string()
}

impl log::Log for JsonLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= self.max_level
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let ts_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let msg = format!("{}", record.args());
        let line = format_json_log_line(ts_ms, record.level().as_str(), record.target(), &msg);
        eprintln!("{line}");
    }

    fn flush(&self) {}
}

/// Initialize global logging in either human-readable text mode or structured JSON mode.
pub fn init_logging(format: LogFormat, debug: bool) {
    let level = if debug {
        log::LevelFilter::Trace
    } else {
        log::LevelFilter::Info
    };
    match format {
        LogFormat::Text => {
            let mut log_builder = colog::default_builder();
            log_builder.filter_level(level);
            log_builder.init();
        }
        LogFormat::Json => {
            let logger = Box::leak(Box::new(JsonLogger { max_level: level }));
            if log::set_logger(logger).is_ok() {
                log::set_max_level(level);
            }
        }
    }
}

/// Wait for either `Ctrl-C` (`SIGINT`) or Unix `SIGTERM`.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => Some(s),
            Err(e) => {
                log::warn!("Failed to install SIGTERM handler: {e}");
                None
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                log::info!("Received SIGINT (Ctrl-C), initiating graceful shutdown...");
            }
            _ = async {
                if let Some(ref mut s) = term {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                log::info!("Received SIGTERM, initiating graceful shutdown...");
            }
        }
    }

    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_ok() {
            log::info!("Received Ctrl-C, initiating graceful shutdown...");
        }
    }
}

/// Spawn a watcher task that signals `true` on `SIGINT` or `SIGTERM`.
pub fn spawn_shutdown_watcher() -> tokio::sync::watch::Receiver<bool> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = tx.send(true);
    });
    rx
}

/// Resolve once the shutdown watch channel becomes `true`.
pub async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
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

pub mod proto {
    use crate::errors::GenericError;
    use core::str;
    use std::error::Error;
    use std::{net::SocketAddr, str::FromStr};

    use bytes::Bytes;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    /// Maximum framed control message size (64 KiB).
    pub const MAX_CONTROL_FRAME_LEN: usize = 64 * 1024;

    #[derive(Debug, PartialEq, Eq, Clone)]
    pub enum ProtoCommand {
        Connected(SocketAddr),
        Closed,
        Ack,
        /// Local client registers into a tunnel group (reverst-style).
        /// Optional second field is a full Authorization header value (e.g. "Basic xxx").
        Register {
            group: String,
            authorization: Option<String>,
        },
        Registered,
        RegisterErr(String),
        /// Remote asks the local client for a connect password.
        AuthRequired,
        /// Local supplies the connect password (may contain spaces in the remainder).
        Auth(String),
        AuthOk,
        AuthErr(String),
        /// Control-stream keepalive probe.
        Ping,
        /// Control-stream keepalive reply.
        Pong,
    }

    impl ProtoCommand {
        /// Encode a command into its wire representation.
        pub fn encode(&self) -> Bytes {
            match self {
                ProtoCommand::Connected(socket_addr) => {
                    Bytes::from(format!("CONNECTED {socket_addr}"))
                }
                ProtoCommand::Closed => Bytes::from_static(b"CLOSED"),
                ProtoCommand::Ack => Bytes::from_static(b"ACK"),
                ProtoCommand::Register {
                    group,
                    authorization,
                } => {
                    let mut s = format!("REGISTER {group}");
                    if let Some(auth) = authorization {
                        s.push(' ');
                        s.push_str(auth);
                    }
                    Bytes::from(s)
                }
                ProtoCommand::Registered => Bytes::from_static(b"REGISTERED"),
                ProtoCommand::RegisterErr(msg) => Bytes::from(format!("REGISTER_ERR {msg}")),
                ProtoCommand::AuthRequired => Bytes::from_static(b"AUTH_REQUIRED"),
                ProtoCommand::Auth(password) => Bytes::from(format!("AUTH {password}")),
                ProtoCommand::AuthOk => Bytes::from_static(b"AUTH_OK"),
                ProtoCommand::AuthErr(msg) => Bytes::from(format!("AUTH_ERR {msg}")),
                ProtoCommand::Ping => Bytes::from_static(b"PING"),
                ProtoCommand::Pong => Bytes::from_static(b"PONG"),
            }
        }

        /// Decode a wire payload into a command.
        pub fn decode(data: Bytes) -> Option<Self> {
            let text = str::from_utf8(&data).ok()?;
            if text.is_empty() {
                return None;
            }

            let (cmd, rest) = match text.split_once(' ') {
                Some((c, r)) => (c, Some(r)),
                None => (text, None),
            };

            match cmd {
                "CONNECTED" => {
                    let addr_str = rest?;
                    let address = SocketAddr::from_str(addr_str).ok()?;
                    Some(ProtoCommand::Connected(address))
                }
                "CLOSED" if rest.is_none() => Some(ProtoCommand::Closed),
                "ACK" if rest.is_none() => Some(ProtoCommand::Ack),
                "REGISTERED" if rest.is_none() => Some(ProtoCommand::Registered),
                "AUTH_REQUIRED" if rest.is_none() => Some(ProtoCommand::AuthRequired),
                "AUTH_OK" if rest.is_none() => Some(ProtoCommand::AuthOk),
                "PING" if rest.is_none() => Some(ProtoCommand::Ping),
                "PONG" if rest.is_none() => Some(ProtoCommand::Pong),
                "AUTH_ERR" => {
                    let msg = rest.filter(|s| !s.is_empty()).unwrap_or("error");
                    Some(ProtoCommand::AuthErr(msg.to_string()))
                }
                "AUTH" => {
                    let password = rest.filter(|s| !s.is_empty())?;
                    Some(ProtoCommand::Auth(password.to_string()))
                }
                "REGISTER_ERR" => {
                    let msg = rest.filter(|s| !s.is_empty()).unwrap_or("error");
                    Some(ProtoCommand::RegisterErr(msg.to_string()))
                }
                "REGISTER" => {
                    let rest = rest?;
                    let mut parts = rest.splitn(3, ' ');
                    let group = parts.next().filter(|s| !s.is_empty())?.to_string();
                    let scheme = parts.next();
                    let payload = parts.next();
                    let authorization = match (scheme, payload) {
                        (Some(s), Some(p)) if !s.is_empty() && !p.is_empty() => {
                            Some(format!("{s} {p}"))
                        }
                        (Some(_), _) => return None,
                        (None, _) => None,
                    };
                    Some(ProtoCommand::Register {
                        group,
                        authorization,
                    })
                }
                _ => None,
            }
        }
    }

    /// Write a length-prefixed control command onto a QUIC stream.
    pub async fn send_command<W>(
        writer: &mut W,
        cmd: &ProtoCommand,
    ) -> Result<(), Box<dyn Error + Send + Sync + 'static>>
    where
        W: AsyncWrite + Unpin,
    {
        let payload = cmd.encode();
        if payload.len() > MAX_CONTROL_FRAME_LEN {
            return Err(Box::new(GenericError(format!(
                "control frame exceeds maximum size ({} > {MAX_CONTROL_FRAME_LEN})",
                payload.len()
            ))));
        }
        let len = (payload.len() as u32).to_be_bytes();
        writer.write_all(&len).await?;
        writer.write_all(&payload).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Read a length-prefixed control command from a QUIC stream.
    /// Returns `Ok(None)` on clean EOF before any header byte is read.
    pub async fn recv_command<R>(
        reader: &mut R,
    ) -> Result<Option<ProtoCommand>, Box<dyn Error + Send + Sync + 'static>>
    where
        R: AsyncRead + Unpin,
    {
        let mut len_buf = [0u8; 4];
        let mut read = 0;
        while read < len_buf.len() {
            let n = reader.read(&mut len_buf[read..]).await?;
            if n == 0 {
                if read == 0 {
                    return Ok(None);
                }
                return Err(Box::new(GenericError(
                    "truncated control frame length".to_string(),
                )));
            }
            read += n;
        }

        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_CONTROL_FRAME_LEN {
            return Err(Box::new(GenericError(format!(
                "invalid control frame length: {len}"
            ))));
        }

        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;

        ProtoCommand::decode(Bytes::from(buf))
            .map(Some)
            .ok_or_else(|| {
                Box::new(GenericError("invalid control command payload".to_string()))
                    as Box<dyn Error + Send + Sync + 'static>
            })
    }

    /// Constant-time-ish password compare (length leak only).
    pub fn passwords_equal(expected: &str, provided: &str) -> bool {
        let a = expected.as_bytes();
        let b = provided.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    #[cfg(test)]
    mod tests {

        use std::{net::SocketAddr, str::FromStr};

        use bytes::Bytes;

        use super::{recv_command, send_command, ProtoCommand};

        #[test]
        fn test_decode() {
            assert_eq!(
                ProtoCommand::decode(Bytes::from_static(b"CLOSED")).unwrap(),
                ProtoCommand::Closed
            );

            assert_eq!(
                ProtoCommand::decode(Bytes::from_static(b"ACK")).unwrap(),
                ProtoCommand::Ack
            );

            assert_eq!(
                ProtoCommand::decode(Bytes::from_static(b"CONNECTED 127.0.0.1:5050")).unwrap(),
                ProtoCommand::Connected(SocketAddr::from_str("127.0.0.1:5050").unwrap())
            );
        }

        #[test]
        fn test_encode() {
            let closed_cmd = ProtoCommand::Closed;
            let ack_cmd = ProtoCommand::Ack;
            let connected_cmd =
                ProtoCommand::Connected(SocketAddr::from_str("127.0.0.1:5050").unwrap());

            assert_eq!(closed_cmd.encode(), Bytes::from_static(b"CLOSED"));
            assert_eq!(ack_cmd.encode(), Bytes::from_static(b"ACK"));
            assert_eq!(
                connected_cmd.encode(),
                Bytes::from_static(b"CONNECTED 127.0.0.1:5050")
            );
        }

        #[test]
        fn test_register_roundtrip() {
            let cmd = ProtoCommand::Register {
                group: "localhost".into(),
                authorization: None,
            };
            assert_eq!(ProtoCommand::decode(cmd.encode()).unwrap(), cmd);

            let cmd = ProtoCommand::Register {
                group: "g".into(),
                authorization: Some("Basic dXNlcjpwYXNz".into()),
            };
            assert_eq!(ProtoCommand::decode(cmd.encode()).unwrap(), cmd);

            let cmd = ProtoCommand::Register {
                group: "g".into(),
                authorization: Some("Bearer token with spaces".into()),
            };
            assert_eq!(ProtoCommand::decode(cmd.encode()).unwrap(), cmd);
        }

        #[test]
        fn test_registered_and_err_roundtrip() {
            assert_eq!(
                ProtoCommand::decode(ProtoCommand::Registered.encode()).unwrap(),
                ProtoCommand::Registered
            );
            let err = ProtoCommand::RegisterErr("unauthorized".into());
            assert_eq!(
                ProtoCommand::decode(err.encode()).unwrap(),
                ProtoCommand::RegisterErr("unauthorized".into())
            );
            let err_multi =
                ProtoCommand::decode(Bytes::from_static(b"REGISTER_ERR bad gateway no clients"))
                    .unwrap();
            assert_eq!(
                err_multi,
                ProtoCommand::RegisterErr("bad gateway no clients".into())
            );
        }

        #[test]
        fn test_decode_invalid() {
            for raw in [
                b"NOPE" as &[u8],
                b"CONNECTED",
                b"CONNECTED not-an-addr",
                b"REGISTER",
                b"REGISTER ",
                b"REGISTER g Basic",
                b"REGISTER g Basic ",
                b"AUTH",
                b"AUTH ",
                b"CLOSED extra",
                b"ACK extra",
                b"PING extra",
                b"PONG extra",
                b"",
            ] {
                assert!(
                    ProtoCommand::decode(Bytes::copy_from_slice(raw)).is_none(),
                    "expected invalid for {:?}",
                    std::str::from_utf8(raw)
                );
            }
        }

        #[test]
        fn test_auth_commands_roundtrip() {
            for cmd in [
                ProtoCommand::AuthRequired,
                ProtoCommand::AuthOk,
                ProtoCommand::Auth("s3cret".into()),
                ProtoCommand::Auth("pass with spaces".into()),
                ProtoCommand::AuthErr("bad password".into()),
                ProtoCommand::Ping,
                ProtoCommand::Pong,
            ] {
                assert_eq!(ProtoCommand::decode(cmd.encode()).unwrap(), cmd);
            }
        }

        #[tokio::test]
        async fn test_framed_send_recv_back_to_back() {
            let (mut a, mut b) = tokio::io::duplex(256);
            let addr = SocketAddr::from_str("127.0.0.1:5000").unwrap();
            send_command(&mut a, &ProtoCommand::AuthOk).await.unwrap();
            send_command(&mut a, &ProtoCommand::Connected(addr))
                .await
                .unwrap();
            drop(a);

            assert_eq!(recv_command(&mut b).await.unwrap(), Some(ProtoCommand::AuthOk));
            assert_eq!(
                recv_command(&mut b).await.unwrap(),
                Some(ProtoCommand::Connected(addr))
            );
            assert_eq!(recv_command(&mut b).await.unwrap(), None);
        }

        #[test]
        fn test_passwords_equal() {
            assert!(super::passwords_equal("abc", "abc"));
            assert!(!super::passwords_equal("abc", "abd"));
            assert!(!super::passwords_equal("abc", "ab"));
        }
    }

    #[cfg(test)]
    mod tunnel_type_tests {
        use super::super::{TunnelType, DEFAULT_BUFSIZE};

        #[test]
        fn test_defaults() {
            assert_eq!(DEFAULT_BUFSIZE, 1024 * 128);
            assert_eq!(TunnelType::Forward, TunnelType::Forward);
            assert_ne!(TunnelType::Forward, TunnelType::Reverse);

            let line = super::super::format_json_log_line(
                1_700_000_000_123,
                "INFO",
                "sirang::proxy",
                "GET / \"quoted\"\nline",
            );
            let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(parsed["level"], "INFO");
            assert_eq!(parsed["target"], "sirang::proxy");
            assert_eq!(parsed["msg"], "GET / \"quoted\"\nline");
            assert_eq!(parsed["ts_ms"], 1_700_000_000_123u64);
        }
    }
}
