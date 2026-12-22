//! Integration tests for reverst-style reverse group HTTP mode.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sirang::common::TunnelType;
use sirang::local;
use sirang::local::config::LocalConfig;
use sirang::remote;
use sirang::remote::config::RemoteConfig;
use sirang::remote::groups::AuthConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

async fn spawn_tiny_http(body: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = body;
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });
    addr
}

async fn http_get(addr: SocketAddr, host: &str, path: &str) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let status = std::str::from_utf8(&buf)
        .unwrap_or("")
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, buf)
}

async fn alloc_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

#[tokio::test]
async fn reverse_group_http_proxy_and_metrics() {
    let svc = spawn_tiny_http(b"hello-group").await;

    let http_addr = alloc_port().await;
    let mgmt_addr = alloc_port().await;
    let quic_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = include_str!("../test_cert.pem").into();
    remote_cfg.tls_key = include_str!("../test_key.pem").into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.cert_address = Some("127.0.0.1:0".parse().unwrap());
    remote_cfg.http_address = Some(http_addr);
    remote_cfg.management_address = Some(mgmt_addr);
    remote_cfg.set_default_group(
        "localhost",
        vec!["localhost".into(), "127.0.0.1".into()],
        AuthConfig::default(),
    );

    let ready = Arc::new(Notify::new());
    let ready2 = ready.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        ready2.notify_one();
        let _ = remote::start_remote(remote_cfg).await;
    });
    ready.notified().await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut local_cfg = LocalConfig::new(&TunnelType::Reverse);
    local_cfg.remote_host = "localhost".into();
    local_cfg.remote_quic_server_addr = quic_addr;
    local_cfg.tls_cert = include_str!("../test_cert.pem").into();
    local_cfg.local_tcp_server_addr = svc;
    local_cfg.tunnel_group = Some("localhost".into());

    tokio::spawn(async move {
        let _ = local::start_local(local_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(400)).await;

    let (status, body) = http_get(http_addr, "localhost", "/hi").await;
    assert_eq!(status, 200, "body={}", String::from_utf8_lossy(&body));
    assert!(body.windows(b"hello-group".len()).any(|w| w == b"hello-group"));
    assert!(
        std::str::from_utf8(&body).unwrap_or("").to_ascii_lowercase().contains("via"),
        "expected Via header in response"
    );

    // unknown host -> 502
    let (status, _) = http_get(http_addr, "no-such-host.invalid", "/").await;
    assert_eq!(status, 502);

    // metrics endpoint
    let mut s = TcpStream::connect(mgmt_addr).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut metrics_body = Vec::new();
    s.read_to_end(&mut metrics_body).await.unwrap();
    let metrics_text = String::from_utf8_lossy(&metrics_body);
    assert!(metrics_text.contains("sirang_up 1"), "{metrics_text}");
    assert!(metrics_text.contains("sirang_proxy_requests_total"), "{metrics_text}");
    assert!(metrics_text.contains("registrations_total"), "{metrics_text}");
    assert!(
        metrics_text.contains("sirang_proxy_request_duration_seconds_count"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("sirang_proxy_requests_inflight 0"),
        "{metrics_text}"
    );
}

#[tokio::test]
async fn reverse_group_connect_password() {
    let svc = spawn_tiny_http(b"pw-ok").await;

    let http_addr = alloc_port().await;
    let quic_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = include_str!("../test_cert.pem").into();
    remote_cfg.tls_key = include_str!("../test_key.pem").into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.cert_address = Some("127.0.0.1:0".parse().unwrap());
    remote_cfg.http_address = Some(http_addr);
    remote_cfg.connect_password = Some("s3cret".into());
    remote_cfg.set_default_group(
        "localhost",
        vec!["localhost".into()],
        AuthConfig::default(),
    );

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Missing password fails cleanly (no deadlock)
    let mut missing = LocalConfig::new(&TunnelType::Reverse);
    missing.remote_host = "localhost".into();
    missing.remote_quic_server_addr = quic_addr;
    missing.tls_cert = include_str!("../test_cert.pem").into();
    missing.local_tcp_server_addr = svc;
    missing.tunnel_group = Some("localhost".into());
    let err = tokio::time::timeout(Duration::from_secs(3), local::start_local(missing))
        .await
        .expect("missing password should not hang");
    assert!(err.is_err(), "missing password should fail");

    // Wrong password fails
    let mut bad = LocalConfig::new(&TunnelType::Reverse);
    bad.remote_host = "localhost".into();
    bad.remote_quic_server_addr = quic_addr;
    bad.tls_cert = include_str!("../test_cert.pem").into();
    bad.local_tcp_server_addr = svc;
    bad.tunnel_group = Some("localhost".into());
    bad.connect_password = Some("wrong".into());
    let err = local::start_local(bad).await;
    assert!(err.is_err(), "wrong password should fail");

    // Correct password works
    let mut good = LocalConfig::new(&TunnelType::Reverse);
    good.remote_host = "localhost".into();
    good.remote_quic_server_addr = quic_addr;
    good.tls_cert = include_str!("../test_cert.pem").into();
    good.local_tcp_server_addr = svc;
    good.tunnel_group = Some("localhost".into());
    good.connect_password = Some("s3cret".into());
    tokio::spawn(async move {
        let _ = local::start_local(good).await;
    });
    tokio::time::sleep(Duration::from_millis(400)).await;

    let (status, body) = http_get(http_addr, "localhost", "/").await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert!(body.windows(5).any(|w| w == b"pw-ok"));
}

#[tokio::test]
async fn reverse_group_local_password_without_remote_password_does_not_deadlock() {
    let svc = spawn_tiny_http(b"no-deadlock").await;

    let http_addr = alloc_port().await;
    let quic_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = include_str!("../test_cert.pem").into();
    remote_cfg.tls_key = include_str!("../test_key.pem").into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.cert_address = Some("127.0.0.1:0".parse().unwrap());
    remote_cfg.http_address = Some(http_addr);
    remote_cfg.connect_password = None;
    remote_cfg.set_default_group("localhost", vec!["localhost".into()], AuthConfig::default());

    tokio::spawn(async move {
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut local_cfg = LocalConfig::new(&TunnelType::Reverse);
    local_cfg.remote_host = "localhost".into();
    local_cfg.remote_quic_server_addr = quic_addr;
    local_cfg.tls_cert = include_str!("../test_cert.pem").into();
    local_cfg.local_tcp_server_addr = svc;
    local_cfg.tunnel_group = Some("localhost".into());
    local_cfg.connect_password = Some("unused-password".into());

    tokio::spawn(async move {
        let _ = local::start_local(local_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(400)).await;

    let (status, body) = tokio::time::timeout(
        Duration::from_secs(3),
        http_get(http_addr, "localhost", "/"),
    )
    .await
    .expect("request should not hang")
    ;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert!(body.windows(b"no-deadlock".len()).any(|w| w == b"no-deadlock"));
}

#[tokio::test]
async fn reverse_group_client_disconnect_unregisters() {
    let svc = spawn_tiny_http(b"alive").await;

    let http_addr = alloc_port().await;
    let mgmt_addr = alloc_port().await;
    let quic_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = include_str!("../test_cert.pem").into();
    remote_cfg.tls_key = include_str!("../test_key.pem").into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.cert_address = Some("127.0.0.1:0".parse().unwrap());
    remote_cfg.http_address = Some(http_addr);
    remote_cfg.management_address = Some(mgmt_addr);
    remote_cfg.set_default_group("localhost", vec!["localhost".into()], AuthConfig::default());

    tokio::spawn(async move {
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut local_cfg = LocalConfig::new(&TunnelType::Reverse);
    local_cfg.remote_host = "localhost".into();
    local_cfg.remote_quic_server_addr = quic_addr;
    local_cfg.tls_cert = include_str!("../test_cert.pem").into();
    local_cfg.local_tcp_server_addr = svc;
    local_cfg.tunnel_group = Some("localhost".into());

    let client_handle = tokio::spawn(async move {
        let _ = local::start_local(local_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(350)).await;

    let (status, _) = http_get(http_addr, "localhost", "/").await;
    assert_eq!(status, 200);

    // Abort local client; remote should detect disconnect or stream failure and unregister it.
    client_handle.abort();
    let _ = client_handle.await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (status, _) = http_get(http_addr, "localhost", "/").await;
    assert_eq!(status, 502);

    let mut s = TcpStream::connect(mgmt_addr).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut metrics_body = Vec::new();
    s.read_to_end(&mut metrics_body).await.unwrap();
    let metrics_text = String::from_utf8_lossy(&metrics_body);
    assert!(
        metrics_text.contains("sirang_tunnel_group_active_clients{group=\"localhost\"} 0"),
        "{metrics_text}"
    );
}

#[tokio::test]
async fn reverse_group_rejects_bad_auth() {
    let http_addr = alloc_port().await;
    let quic_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = include_str!("../test_cert.pem").into();
    remote_cfg.tls_key = include_str!("../test_key.pem").into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.cert_address = Some("127.0.0.1:0".parse().unwrap());
    remote_cfg.http_address = Some(http_addr);
    remote_cfg.set_default_group(
        "secure",
        vec!["localhost".into()],
        sirang::remote::groups::AuthConfig {
            basic: Some(sirang::remote::groups::BasicAuth {
                username: "user".into(),
                password: "pass".into(),
            }),
            bearer: None,
        },
    );

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut local_cfg = LocalConfig::new(&TunnelType::Reverse);
    local_cfg.remote_host = "localhost".into();
    local_cfg.remote_quic_server_addr = quic_addr;
    local_cfg.tls_cert = include_str!("../test_cert.pem").into();
    local_cfg.local_tcp_server_addr = "127.0.0.1:9".parse().unwrap();
    local_cfg.tunnel_group = Some("secure".into());
    local_cfg.authorization = Some("Basic dXNlcjp3cm9uZw==".into()); // user:wrong

    let result = local::start_local(local_cfg).await;
    assert!(result.is_err(), "expected registration failure");
    let msg = format!("{}", result.err().unwrap());
    assert!(
        msg.to_ascii_lowercase().contains("unauthor") || msg.contains("rejected"),
        "msg={msg}"
    );
}

async fn http_get_raw(addr: SocketAddr, raw_req: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(raw_req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, text)
}

async fn spawn_echo_headers_http() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let body = &buf[..n];
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn reverse_group_unknown_host_does_not_leak_into_metrics() {
    let http_addr = alloc_port().await;
    let mgmt_addr = alloc_port().await;
    let quic_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = include_str!("../test_cert.pem").into();
    remote_cfg.tls_key = include_str!("../test_key.pem").into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.http_address = Some(http_addr);
    remote_cfg.management_address = Some(mgmt_addr);
    remote_cfg.set_default_group("localhost", vec!["localhost".into()], AuthConfig::default());

    tokio::spawn(async move {
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    for i in 0..10 {
        let (status, _) = http_get(http_addr, &format!("attacker-{i}.evil.invalid"), "/").await;
        assert_eq!(status, 502);
    }

    let (st, metrics_text) =
        http_get_raw(mgmt_addr, "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await;
    assert_eq!(st, 200);
    assert!(
        metrics_text.contains("host=\"_unknown\""),
        "expected _unknown bucket in metrics:\n{metrics_text}"
    );
    assert!(
        !metrics_text.contains("evil.invalid"),
        "attacker hostname must not appear in metrics:\n{metrics_text}"
    );
}

#[tokio::test]
async fn reverse_group_x_forwarded_host_respects_trusted_proxies() {
    let svc = spawn_echo_headers_http().await;

    // 1. Default (untrusted): X-Forwarded-Host must be ignored & stripped, X-Forwarded-For overwritten.
    let http_untrusted = alloc_port().await;
    let quic_untrusted = alloc_port().await;

    let mut r1 = RemoteConfig::new(&TunnelType::Reverse);
    r1.tls_cert = include_str!("../test_cert.pem").into();
    r1.tls_key = include_str!("../test_key.pem").into();
    r1.quic_address = quic_untrusted;
    r1.http_address = Some(http_untrusted);
    r1.set_default_group("localhost", vec!["localhost".into()], AuthConfig::default());

    tokio::spawn(async move {
        let _ = remote::start_remote(r1).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut l1 = LocalConfig::new(&TunnelType::Reverse);
    l1.remote_host = "localhost".into();
    l1.remote_quic_server_addr = quic_untrusted;
    l1.tls_cert = include_str!("../test_cert.pem").into();
    l1.local_tcp_server_addr = svc;
    l1.tunnel_group = Some("localhost".into());
    tokio::spawn(async move {
        let _ = local::start_local(l1).await;
    });
    tokio::time::sleep(Duration::from_millis(350)).await;

    // Spoofed X-Forwarded-Host from untrusted peer must NOT route to localhost.
    let (status, _) = http_get_raw(
        http_untrusted,
        "GET / HTTP/1.1\r\nHost: spoofed.invalid\r\nX-Forwarded-Host: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 502);

    // Valid Host from untrusted peer gets spoofed X-Forwarded-For replaced with 127.0.0.1.
    let (status, body) = http_get_raw(
        http_untrusted,
        "GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "body={body}");
    let lower = body.to_ascii_lowercase();
    assert!(lower.contains("x-forwarded-for: 127.0.0.1"), "body={body}");
    assert!(!lower.contains("1.2.3.4"), "body={body}");

    // 2. Trusted proxy (127.0.0.1/32): X-Forwarded-Host is honored & X-Forwarded-For appended.
    let http_trusted = alloc_port().await;
    let quic_trusted = alloc_port().await;

    let mut r2 = RemoteConfig::new(&TunnelType::Reverse);
    r2.tls_cert = include_str!("../test_cert.pem").into();
    r2.tls_key = include_str!("../test_key.pem").into();
    r2.quic_address = quic_trusted;
    r2.http_address = Some(http_trusted);
    r2.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    r2.set_default_group("localhost", vec!["localhost".into()], AuthConfig::default());

    tokio::spawn(async move {
        let _ = remote::start_remote(r2).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut l2 = LocalConfig::new(&TunnelType::Reverse);
    l2.remote_host = "localhost".into();
    l2.remote_quic_server_addr = quic_trusted;
    l2.tls_cert = include_str!("../test_cert.pem").into();
    l2.local_tcp_server_addr = svc;
    l2.tunnel_group = Some("localhost".into());
    tokio::spawn(async move {
        let _ = local::start_local(l2).await;
    });
    tokio::time::sleep(Duration::from_millis(350)).await;

    let (status, body) = http_get_raw(
        http_trusted,
        "GET / HTTP/1.1\r\nHost: internal.edge\r\nX-Forwarded-Host: localhost\r\nX-Forwarded-For: 203.0.113.5\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "body={body}");
    assert!(
        body.to_ascii_lowercase()
            .contains("x-forwarded-for: 203.0.113.5, 127.0.0.1"),
        "body={body}"
    );
}

#[tokio::test]
async fn reverse_group_failover_and_max_clients_limit() {
    let svc1 = spawn_tiny_http(b"backend-1").await;
    let svc2 = spawn_tiny_http(b"backend-2").await;

    let http_addr = alloc_port().await;
    let quic_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = include_str!("../test_cert.pem").into();
    remote_cfg.tls_key = include_str!("../test_key.pem").into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.http_address = Some(http_addr);
    remote_cfg.max_clients_per_group = 2;
    remote_cfg.set_default_group("localhost", vec!["localhost".into()], AuthConfig::default());

    tokio::spawn(async move {
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let make_local = |svc: SocketAddr| {
        let mut cfg = LocalConfig::new(&TunnelType::Reverse);
        cfg.remote_host = "localhost".into();
        cfg.remote_quic_server_addr = quic_addr;
        cfg.tls_cert = include_str!("../test_cert.pem").into();
        cfg.local_tcp_server_addr = svc;
        cfg.tunnel_group = Some("localhost".into());
        cfg.reconnect = false;
        cfg
    };

    let c1 = tokio::spawn(local::start_local(make_local(svc1)));
    let _c2 = tokio::spawn(local::start_local(make_local(svc2)));
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Third client exceeds max_clients_per_group = 2 and is rejected.
    let c3 = tokio::time::timeout(Duration::from_secs(3), local::start_local(make_local(svc2)))
        .await
        .expect("max clients rejection should not hang");
    assert!(c3.is_err(), "third client should exceed max_clients_per_group");

    // Kill client 1 abruptly; failover should keep serving 200 OK from client 2.
    c1.abort();
    let _ = c1.await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    for _ in 0..4 {
        let (status, body) = http_get(http_addr, "localhost", "/").await;
        assert_eq!(status, 200, "body={}", String::from_utf8_lossy(&body));
        assert!(body.windows(b"backend-2".len()).any(|w| w == b"backend-2"));
    }
}

#[tokio::test]
async fn reverse_group_local_auto_reconnects_after_remote_restart() {
    let svc = spawn_tiny_http(b"reconnected-ok").await;
    let http_addr = alloc_port().await;
    let quic_addr = alloc_port().await;

    let make_remote = || {
        let mut cfg = RemoteConfig::new(&TunnelType::Reverse);
        cfg.tls_cert = include_str!("../test_cert.pem").into();
        cfg.tls_key = include_str!("../test_key.pem").into();
        cfg.quic_address = quic_addr;
        cfg.http_address = Some(http_addr);
        cfg.keepalive_interval = Duration::from_millis(200);
        cfg.keepalive_timeout = Duration::from_millis(500);
        cfg.set_default_group("localhost", vec!["localhost".into()], AuthConfig::default());
        cfg
    };

    let (shutdown_tx1, shutdown_rx1) = tokio::sync::watch::channel(false);
    let remote1 = tokio::spawn(remote::start_remote_with_shutdown(
        make_remote(),
        shutdown_rx1,
    ));
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut local_cfg = LocalConfig::new(&TunnelType::Reverse);
    local_cfg.remote_host = "localhost".into();
    local_cfg.remote_quic_server_addr = quic_addr;
    local_cfg.tls_cert = include_str!("../test_cert.pem").into();
    local_cfg.local_tcp_server_addr = svc;
    local_cfg.tunnel_group = Some("localhost".into());
    local_cfg.reconnect = true;
    local_cfg.reconnect_initial_delay = Duration::from_millis(100);
    local_cfg.reconnect_max_delay = Duration::from_millis(300);
    local_cfg.connect_timeout = Duration::from_millis(500);
    local_cfg.keepalive_timeout = Duration::from_secs(2);

    let _local = tokio::spawn(local::start_local(local_cfg));
    tokio::time::sleep(Duration::from_millis(400)).await;

    let (status, body) = http_get(http_addr, "localhost", "/").await;
    assert_eq!(status, 200, "body={}", String::from_utf8_lossy(&body));

    // Gracefully shut down remote1 (frees both HTTP and QUIC sockets and signals client).
    let _ = shutdown_tx1.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), remote1)
        .await
        .expect("remote1 should shut down cleanly");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (_shutdown_tx2, shutdown_rx2) = tokio::sync::watch::channel(false);
    let remote2_cfg = make_remote();
    let _remote2 = tokio::spawn(async move {
        if let Err(e) = remote::start_remote_with_shutdown(remote2_cfg, shutdown_rx2).await {
            panic!("remote2 failed to start: {e}");
        }
    });

    // Local client should reconnect automatically and serve traffic again.
    let mut ok = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        if let Ok(mut s) = TcpStream::connect(http_addr).await {
            let _ = s
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await;
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            if buf.windows(b"reconnected-ok".len()).any(|w| w == b"reconnected-ok") {
                ok = true;
                break;
            }
        }
    }
    assert!(ok, "expected local client to auto-reconnect after remote restart");
}

#[tokio::test]
async fn reverse_group_request_timeout_returns_504() {
    // Slow backend that holds open for 2 seconds before replying.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_svc = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow")
                .await;
        }
    });

    let http_addr = alloc_port().await;
    let quic_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = include_str!("../test_cert.pem").into();
    remote_cfg.tls_key = include_str!("../test_key.pem").into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.http_address = Some(http_addr);
    remote_cfg.request_timeout = Duration::from_millis(250);
    remote_cfg.set_default_group("localhost", vec!["localhost".into()], AuthConfig::default());

    tokio::spawn(async move {
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut local_cfg = LocalConfig::new(&TunnelType::Reverse);
    local_cfg.remote_host = "localhost".into();
    local_cfg.remote_quic_server_addr = quic_addr;
    local_cfg.tls_cert = include_str!("../test_cert.pem").into();
    local_cfg.local_tcp_server_addr = slow_svc;
    local_cfg.tunnel_group = Some("localhost".into());

    tokio::spawn(async move {
        let _ = local::start_local(local_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(350)).await;

    let (status, _) = http_get(http_addr, "localhost", "/slow").await;
    assert_eq!(status, 504);
}
