//! End-to-end release benchmark harness for sirang.
//!
//! Run with: `cargo run --release --example bench`
//!
//! Benchmarks:
//! 1. `http_latency_c1`    — sequential HTTP/1.1 keep-alive latency (1 client, 64B body)
//! 2. `http_throughput_c64`— concurrent HTTP/1.1 throughput on 1 remote (64 clients, 3s)
//! 3. `http_large_c8_256k` — large payload HTTP/1.1 throughput (8 clients, 256 KiB body, 3s)
//! 4. `tcp_rtt_c1`         — sequential 64B TCP ping-pong RTT over forward tunnel
//! 5. `tcp_bulk_64mb`      — 64 MiB bulk stream throughput over forward tunnel

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_http1;
use hyper::header::HOST;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sirang::common::TunnelType;
use sirang::local;
use sirang::local::config::LocalConfig;
use sirang::remote;
use sirang::remote::config::RemoteConfig;
use sirang::remote::groups::AuthConfig;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CERT_PEM: &str = include_str!("../test_cert.pem");
const KEY_PEM: &str = include_str!("../test_key.pem");

async fn alloc_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

/// Fast keep-alive HTTP/1.1 backend serving either 64B (`/small`) or 256 KiB (`/large`).
async fn spawn_http_backend(small: Bytes, large: Bytes) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            let small = small.clone();
            let large = large.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let small = small.clone();
                    let large = large.clone();
                    async move {
                        let body = if req.uri().path() == "/large" {
                            large
                        } else {
                            small
                        };
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header(hyper::header::CONTENT_LENGTH, body.len())
                            .body(Full::new(body))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = server_http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    addr
}

async fn start_reverse_http_pair(backend_addr: SocketAddr) -> (SocketAddr, Vec<tokio::task::JoinHandle<()>>) {
    let http_addr = alloc_port().await;
    let quic_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Reverse);
    remote_cfg.tls_cert = CERT_PEM.into();
    remote_cfg.tls_key = KEY_PEM.into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.cert_address = Some("127.0.0.1:0".parse().unwrap());
    remote_cfg.http_address = Some(http_addr);
    remote_cfg.set_default_group(
        "localhost",
        vec!["localhost".into(), "127.0.0.1".into()],
        AuthConfig::default(),
    );

    let mut handles = Vec::new();
    handles.push(tokio::spawn(async move {
        let _ = remote::start_remote(remote_cfg).await;
    }));
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut local_cfg = LocalConfig::new(&TunnelType::Reverse);
    local_cfg.remote_host = "localhost".into();
    local_cfg.remote_quic_server_addr = quic_addr;
    local_cfg.tls_cert = CERT_PEM.into();
    local_cfg.local_tcp_server_addr = backend_addr;
    local_cfg.tunnel_group = Some("localhost".into());

    handles.push(tokio::spawn(async move {
        let _ = local::start_local(local_cfg).await;
    }));

    // Wait until the tunnel responds 200 OK
    for _ in 0..50 {
        if let Ok(mut sender) = connect_http1(http_addr).await {
            if send_get(&mut sender, "/small").await.is_ok() {
                return (http_addr, handles);
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("reverse HTTP tunnel failed to become ready");
}

async fn connect_http1(addr: SocketAddr) -> Result<client_http1::SendRequest<Empty<Bytes>>, String> {
    let stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (sender, conn) = client_http1::handshake(io)
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

async fn send_get(
    sender: &mut client_http1::SendRequest<Empty<Bytes>>,
    path: &'static str,
) -> Result<usize, String> {
    let req = Request::builder()
        .uri(path)
        .header(HOST, "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
    if resp.status() != StatusCode::OK {
        return Err(format!("unexpected status {}", resp.status()));
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok(body.len())
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

async fn bench_http_latency(http_addr: SocketAddr) {
    let mut sender = connect_http1(http_addr).await.unwrap();
    for _ in 0..200 {
        send_get(&mut sender, "/small").await.unwrap();
    }

    let n = 1500usize;
    let mut samples_us = Vec::with_capacity(n);
    let wall = Instant::now();
    for _ in 0..n {
        let t = Instant::now();
        let bytes = send_get(&mut sender, "/small").await.unwrap();
        assert_eq!(bytes, 64);
        samples_us.push(t.elapsed().as_micros() as u64);
    }
    let elapsed = wall.elapsed();
    samples_us.sort_unstable();
    let mean = samples_us.iter().sum::<u64>() as f64 / n as f64;
    let rps = n as f64 / elapsed.as_secs_f64();
    println!(
        "http_latency_c1     | rps={:>9.1} | p50={:>6} us | p95={:>6} us | p99={:>6} us | mean={:>7.1} us",
        rps,
        percentile(&samples_us, 0.50),
        percentile(&samples_us, 0.95),
        percentile(&samples_us, 0.99),
        mean
    );
}

async fn bench_http_throughput(
    name: &str,
    http_addr: SocketAddr,
    concurrency: usize,
    path: &'static str,
    expected_bytes: usize,
    duration: Duration,
) {
    // Warmup
    let mut w = connect_http1(http_addr).await.unwrap();
    for _ in 0..20 {
        let _ = send_get(&mut w, path).await;
    }

    let stop = Arc::new(AtomicBool::new(false));
    let total_reqs = Arc::new(AtomicU64::new(0));
    let total_errs = Arc::new(AtomicU64::new(0));
    let total_bytes = Arc::new(AtomicU64::new(0));

    let start = Instant::now();
    let mut tasks = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let stop = stop.clone();
        let total_reqs = total_reqs.clone();
        let total_errs = total_errs.clone();
        let total_bytes = total_bytes.clone();
        tasks.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(4096);
            let mut sender = match connect_http1(http_addr).await {
                Ok(s) => s,
                Err(_) => return lats,
            };
            while !stop.load(Ordering::Relaxed) {
                let t = Instant::now();
                match send_get(&mut sender, path).await {
                    Ok(n) if n == expected_bytes => {
                        lats.push(t.elapsed().as_micros() as u64);
                        total_reqs.fetch_add(1, Ordering::Relaxed);
                        total_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    _ => {
                        total_errs.fetch_add(1, Ordering::Relaxed);
                        if let Ok(s) = connect_http1(http_addr).await {
                            sender = s;
                        }
                    }
                }
            }
            lats
        }));
    }

    tokio::time::sleep(duration).await;
    stop.store(true, Ordering::Relaxed);

    let mut all_lats = Vec::new();
    for t in tasks {
        if let Ok(mut v) = t.await {
            all_lats.append(&mut v);
        }
    }
    let elapsed = start.elapsed();
    all_lats.sort_unstable();

    let reqs = total_reqs.load(Ordering::Relaxed);
    let errs = total_errs.load(Ordering::Relaxed);
    let bytes = total_bytes.load(Ordering::Relaxed);
    let rps = reqs as f64 / elapsed.as_secs_f64();
    let mb_s = (bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    println!(
        "{name:<19} | rps={rps:>9.1} | MB/s={mb_s:>8.2} | p50={:>6} us | p99={:>6} us | errs={errs}",
        percentile(&all_lats, 0.50),
        percentile(&all_lats, 0.99),
    );
}

async fn bench_tcp_rtt_and_bulk() {
    // 1) TCP echo server for RTT
    let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo_l.accept().await else {
                break;
            };
            let _ = s.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let quic_addr = alloc_port().await;
    let local_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Forward);
    remote_cfg.tls_cert = CERT_PEM.into();
    remote_cfg.tls_key = KEY_PEM.into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.cert_address = Some("127.0.0.1:0".parse().unwrap());
    remote_cfg.tcp_forward_address = Some(echo_addr);
    let h1 = tokio::spawn(async move {
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut local_cfg = LocalConfig::new(&TunnelType::Forward);
    local_cfg.remote_host = "localhost".into();
    local_cfg.remote_quic_server_addr = quic_addr;
    local_cfg.tls_cert = CERT_PEM.into();
    local_cfg.local_tcp_server_addr = local_addr;
    let h2 = tokio::spawn(async move {
        let _ = local::start_local(local_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut stream = TcpStream::connect(local_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let payload = [b'x'; 64];
    let mut recv = [0u8; 64];

    for _ in 0..100 {
        stream.write_all(&payload).await.unwrap();
        stream.read_exact(&mut recv).await.unwrap();
    }

    let n = 1000usize;
    let mut rtts = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        stream.write_all(&payload).await.unwrap();
        stream.read_exact(&mut recv).await.unwrap();
        rtts.push(t.elapsed().as_micros() as u64);
    }
    rtts.sort_unstable();
    let mean = rtts.iter().sum::<u64>() as f64 / n as f64;
    println!(
        "tcp_rtt_c1          | p50={:>6} us | p95={:>6} us | p99={:>6} us | mean={:>7.1} us",
        percentile(&rtts, 0.50),
        percentile(&rtts, 0.95),
        percentile(&rtts, 0.99),
        mean
    );
    drop(stream);
    h2.abort();
    h1.abort();

    // 2) TCP sink server for 64 MiB bulk throughput
    const TOTAL_BYTES: usize = 64 * 1024 * 1024;
    let sink_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = sink_l.accept().await else {
                break;
            };
            let _ = s.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 256 * 1024];
                let mut total = 0usize;
                while total < TOTAL_BYTES {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => total += n,
                    }
                }
                let _ = s.write_all(b"DONE").await;
            });
        }
    });

    let quic_addr = alloc_port().await;
    let local_addr = alloc_port().await;

    let mut remote_cfg = RemoteConfig::new(&TunnelType::Forward);
    remote_cfg.tls_cert = CERT_PEM.into();
    remote_cfg.tls_key = KEY_PEM.into();
    remote_cfg.quic_address = quic_addr;
    remote_cfg.cert_address = Some("127.0.0.1:0".parse().unwrap());
    remote_cfg.tcp_forward_address = Some(sink_addr);
    let h3 = tokio::spawn(async move {
        let _ = remote::start_remote(remote_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut local_cfg = LocalConfig::new(&TunnelType::Forward);
    local_cfg.remote_host = "localhost".into();
    local_cfg.remote_quic_server_addr = quic_addr;
    local_cfg.tls_cert = CERT_PEM.into();
    local_cfg.local_tcp_server_addr = local_addr;
    let h4 = tokio::spawn(async move {
        let _ = local::start_local(local_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut stream = TcpStream::connect(local_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let chunk = vec![0xABu8; 256 * 1024];

    let start = Instant::now();
    let mut sent = 0usize;
    while sent < TOTAL_BYTES {
        let to_send = chunk.len().min(TOTAL_BYTES - sent);
        stream.write_all(&chunk[..to_send]).await.unwrap();
        sent += to_send;
    }
    let mut done = [0u8; 4];
    stream.read_exact(&mut done).await.unwrap();
    assert_eq!(&done, b"DONE");
    let elapsed = start.elapsed();
    let mb_s = (TOTAL_BYTES as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    println!(
        "tcp_bulk_64mb       | MB/s={mb_s:>8.2} | elapsed={:.1} ms",
        elapsed.as_secs_f64() * 1000.0
    );

    h4.abort();
    h3.abort();
}

#[tokio::main]
async fn main() {
    println!("=== sirang performance benchmark (release) ===");

    let small = Bytes::from(vec![b'a'; 64]);
    let large = Bytes::from(vec![b'b'; 256 * 1024]);
    let backend = spawn_http_backend(small, large).await;
    let (http_addr, handles) = start_reverse_http_pair(backend).await;

    bench_http_latency(http_addr).await;
    bench_http_throughput(
        "http_throughput_c64",
        http_addr,
        64,
        "/small",
        64,
        Duration::from_secs(3),
    )
    .await;
    bench_http_throughput(
        "http_large_c8_256k",
        http_addr,
        8,
        "/large",
        256 * 1024,
        Duration::from_secs(3),
    )
    .await;

    for h in handles {
        h.abort();
    }

    bench_tcp_rtt_and_bulk().await;
    println!("==============================================");
}
