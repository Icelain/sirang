//! Integration tests for legacy per-client TCP reverse mode (including HTTP mode and connect password).

use std::net::SocketAddr;
use std::time::Duration;

use sirang::common::TunnelType;
use sirang::local;
use sirang::local::config::LocalConfig;
use sirang::remote;
use sirang::remote::config::RemoteConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn alloc_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

#[tokio::test]
async fn reverse_legacy_tcp_echo() {
    // Local TCP echo service
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = backend.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let quic_addr = alloc_port().await;
    let tcp_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = include_str!("../test_cert.pem").into();
    remote_cfg.tls_key = include_str!("../test_key.pem").into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.cert_address = Some("127.0.0.1:0".parse().unwrap());
    remote_cfg.tcp_reverse_address = Some(tcp_addr);

    tokio::spawn(async move {
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut local_cfg = LocalConfig::new(&TunnelType::Reverse);
    local_cfg.remote_host = "localhost".into();
    local_cfg.remote_quic_server_addr = quic_addr;
    local_cfg.tls_cert = include_str!("../test_cert.pem").into();
    local_cfg.local_tcp_server_addr = backend_addr;

    tokio::spawn(async move {
        let _ = local::start_local(local_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(350)).await;

    let mut client = TcpStream::connect(tcp_addr).await.unwrap();
    client.write_all(b"ping-reverse").await.unwrap();
    let mut buf = [0u8; 32];
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping-reverse");
}

#[tokio::test]
async fn reverse_legacy_connect_password_and_http_mode() {
    // Local tiny HTTP server
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = backend.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nlegacy-ok";
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let quic_addr = alloc_port().await;
    let tcp_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = include_str!("../test_cert.pem").into();
    remote_cfg.tls_key = include_str!("../test_key.pem").into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.cert_address = Some("127.0.0.1:0".parse().unwrap());
    remote_cfg.tcp_reverse_address = Some(tcp_addr);
    remote_cfg.connect_password = Some("legacy-secret".into());

    tokio::spawn(async move {
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Wrong password rejected
    let mut bad = LocalConfig::new(&TunnelType::Reverse);
    bad.remote_host = "localhost".into();
    bad.remote_quic_server_addr = quic_addr;
    bad.tls_cert = include_str!("../test_cert.pem").into();
    bad.local_tcp_server_addr = backend_addr;
    bad.connect_password = Some("nope".into());
    assert!(local::start_local(bad).await.is_err());

    // Correct password + HTTP mode succeeds
    let mut good = LocalConfig::new(&TunnelType::Reverse);
    good.remote_host = "localhost".into();
    good.remote_quic_server_addr = quic_addr;
    good.tls_cert = include_str!("../test_cert.pem").into();
    good.local_tcp_server_addr = backend_addr;
    good.http_mode = true;
    good.connect_password = Some("legacy-secret".into());

    tokio::spawn(async move {
        let _ = local::start_local(good).await;
    });
    tokio::time::sleep(Duration::from_millis(350)).await;

    let mut client = TcpStream::connect(tcp_addr).await.unwrap();
    client
        .write_all(b"GET /test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("200 OK"), "resp={text}");
    assert!(text.contains("legacy-ok"), "resp={text}");
}
