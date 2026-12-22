//! Integration tests for certificate serving and caching.

use std::net::SocketAddr;
use std::str::FromStr;

use sirang::cert::{cert_addr_from_quic, fetch_cert, load_or_fetch_cert, serve_cert, CERT_PORT_OFFSET};

#[tokio::test]
async fn integration_serve_fetch_multiple_clients() {
    let pem = include_str!("../test_cert.pem").to_string();
    let addr = serve_cert("127.0.0.1:0".parse().unwrap(), pem.clone())
        .await
        .unwrap();

    let mut handles = Vec::new();
    for _ in 0..4 {
        let a = addr;
        handles.push(tokio::spawn(async move { fetch_cert(a).await.unwrap() }));
    }
    for h in handles {
        let got = h.await.unwrap();
        assert!(got.contains("BEGIN CERTIFICATE"));
        assert_eq!(got, pem);
    }
}

#[tokio::test]
async fn integration_load_or_fetch_roundtrip() {
    let pem = include_str!("../test_cert.pem").to_string();
    let cert_addr = serve_cert("127.0.0.1:0".parse().unwrap(), pem.clone())
        .await
        .unwrap();

    let quic = SocketAddr::new(
        cert_addr.ip(),
        cert_addr.port().saturating_sub(CERT_PORT_OFFSET),
    );
    assert_eq!(cert_addr_from_quic(quic), cert_addr);

    let dir = std::env::temp_dir().join(format!("sirang_it_cert_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cache = dir.join("c.pem");

    let first = load_or_fetch_cert("localhost", quic, &cache).await.unwrap();
    assert_eq!(first, pem);
    // Second call hits cache even if cert server is gone — stop by using existing cache
    let second = load_or_fetch_cert("localhost", quic, &cache).await.unwrap();
    assert_eq!(second, pem);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn integration_cert_addr_offset() {
    let a = SocketAddr::from_str("0.0.0.0:4433").unwrap();
    assert_eq!(cert_addr_from_quic(a).port(), 4434);
}

#[tokio::test]
async fn integration_fetch_cert_rejects_oversized_payload() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let chunk = vec![b'A'; 64 * 1024];
            for _ in 0..20 {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        }
    });

    let err = fetch_cert(addr).await;
    assert!(err.is_err(), "oversized cert payload should be rejected");
}
