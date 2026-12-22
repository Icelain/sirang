//! Lightweight Prometheus-text metrics for the reverse remote instance.
//!
//! Hot-path proxy updates use shared `RwLock::read()` lookups with zero heap
//! allocations and `AtomicU64` counters so concurrent requests never contend on
//! a global mutex.

use crate::common::proto;
use crate::remote::groups::{GroupConfig, TunnelGroups};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Label used for unrecognized hosts/groups to prevent metric cardinality DoS.
pub const UNKNOWN_LABEL: &str = "_unknown";
/// Fallback label when tracked metric cardinality reaches the safety cap.
pub const OVERFLOW_LABEL: &str = "_other";

/// Maximum distinct `(host, group)` series tracked in `MetricsInner::proxy`.
const MAX_TRACKED_HOST_GROUPS: usize = 4096;
/// Maximum distinct `(group, result)` registration series tracked.
const MAX_TRACKED_REGISTRATIONS: usize = 1024;
/// Maximum JSON request body accepted by `/admin/*` endpoints (64 KiB).
const MAX_ADMIN_BODY_BYTES: usize = 64 * 1024;

/// Prometheus latency histogram upper bounds in nanoseconds.
const LATENCY_BUCKETS_NS: [u64; 14] = [
    500_000,        // 0.0005s (500 us)
    1_000_000,      // 0.001s  (1 ms)
    2_500_000,      // 0.0025s
    5_000_000,      // 0.005s
    10_000_000,     // 0.01s
    25_000_000,     // 0.025s
    50_000_000,     // 0.05s
    100_000_000,    // 0.1s
    250_000_000,    // 0.25s
    500_000_000,    // 0.5s
    1_000_000_000,  // 1s
    2_500_000_000,  // 2.5s
    5_000_000_000,  // 5s
    10_000_000_000, // 10s
];

const LATENCY_BUCKET_LABELS: [&str; 14] = [
    "0.0005", "0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1",
    "2.5", "5", "10",
];

/// Optional authenticated Admin API context attached to the management server.
#[derive(Clone)]
pub struct AdminContext {
    pub groups: TunnelGroups,
    pub groups_path: Option<PathBuf>,
    pub admin_token: String,
}

/// Per-(host, group) proxy counters and latency histogram updated via atomics under a read lock.
struct HostGroupStats {
    latency_count: AtomicU64,
    latency_nanos: AtomicU64,
    /// Non-cumulative per-bucket counts (cumulative sum computed lazily on scrape).
    buckets: [AtomicU64; 15],
    /// Direct O(1) lock-free slots for standard HTTP status codes 0..600.
    status_counts: Box<[AtomicU64; 600]>,
}

impl HostGroupStats {
    fn new() -> Self {
        let v: Vec<AtomicU64> = (0..600).map(|_| AtomicU64::new(0)).collect();
        let boxed: Box<[AtomicU64; 600]> = v.into_boxed_slice().try_into().ok().unwrap();
        Self {
            latency_count: AtomicU64::new(0),
            latency_nanos: AtomicU64::new(0),
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            status_counts: boxed,
        }
    }

    #[inline]
    fn record(&self, status: u16, elapsed: std::time::Duration) {
        if (status as usize) < self.status_counts.len() {
            self.status_counts[status as usize].fetch_add(1, Ordering::Relaxed);
        }
        let nanos = elapsed.as_nanos() as u64;
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        self.latency_nanos.fetch_add(nanos, Ordering::Relaxed);

        let idx = if nanos <= 500_000 {
            0
        } else if nanos <= 1_000_000 {
            1
        } else if nanos <= 2_500_000 {
            2
        } else if nanos <= 5_000_000 {
            3
        } else if nanos <= 10_000_000 {
            4
        } else {
            let mut slot = LATENCY_BUCKETS_NS.len();
            for (i, &bound) in LATENCY_BUCKETS_NS.iter().enumerate().skip(5) {
                if nanos <= bound {
                    slot = i;
                    break;
                }
            }
            slot
        };
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
    }
}

/// Cold-path registration & active-client maps.
#[derive(Default)]
struct RegistrationInner {
    /// (group, result) -> count  result = ok|unauthorized|not_found|error
    registrations: HashMap<(String, String), u64>,
    /// group -> active clients
    active_clients: HashMap<String, i64>,
}

struct MetricsInner {
    reg: Mutex<RegistrationInner>,
    /// host -> group -> atomic stats (zero-alloc read-lock hot path)
    proxy: RwLock<HashMap<String, HashMap<String, Arc<HostGroupStats>>>>,
    proxy_entries: AtomicUsize,
    quic_accepts: AtomicU64,
    proxy_errors: AtomicU64,
    requests_inflight: Arc<AtomicI64>,
    ready: AtomicBool,
    started: Instant,
}

#[derive(Clone)]
pub struct Metrics {
    inner: Arc<MetricsInner>,
}

/// RAII guard that increments `sirang_proxy_requests_inflight` on creation and
/// decrements it on drop.
pub struct InflightGuard {
    counter: Arc<AtomicI64>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(MetricsInner {
                reg: Mutex::new(RegistrationInner::default()),
                proxy: RwLock::new(HashMap::new()),
                proxy_entries: AtomicUsize::new(0),
                quic_accepts: AtomicU64::new(0),
                proxy_errors: AtomicU64::new(0),
                requests_inflight: Arc::new(AtomicI64::new(0)),
                ready: AtomicBool::new(true),
                started: Instant::now(),
            }),
        }
    }

    #[inline]
    pub fn set_ready(&self, ready: bool) {
        self.inner.ready.store(ready, Ordering::Release);
    }

    #[inline]
    pub fn is_ready(&self) -> bool {
        self.inner.ready.load(Ordering::Acquire)
    }

    #[inline]
    pub fn inflight(&self) -> i64 {
        self.inner.requests_inflight.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn track_inflight(&self) -> InflightGuard {
        self.inner.requests_inflight.fetch_add(1, Ordering::Relaxed);
        InflightGuard {
            counter: self.inner.requests_inflight.clone(),
        }
    }

    #[inline]
    pub fn quic_accepted(&self) {
        self.inner.quic_accepts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn registration(&self, group: &str, result: &str) {
        let mut g = self.inner.reg.lock().unwrap();
        let key = (group.to_string(), result.to_string());
        if g.registrations.contains_key(&key) || g.registrations.len() < MAX_TRACKED_REGISTRATIONS {
            *g.registrations.entry(key).or_insert(0) += 1;
        } else {
            *g.registrations
                .entry((OVERFLOW_LABEL.to_string(), result.to_string()))
                .or_insert(0) += 1;
        }
    }

    pub fn client_registered(&self, group: &str) {
        let mut g = self.inner.reg.lock().unwrap();
        *g.active_clients.entry(group.to_string()).or_insert(0) += 1;
    }

    pub fn client_unregistered(&self, group: &str) {
        let mut g = self.inner.reg.lock().unwrap();
        let e = g.active_clients.entry(group.to_string()).or_insert(0);
        *e = (*e - 1).max(0);
    }

    #[inline]
    pub fn proxy_request(
        &self,
        host: &str,
        group: &str,
        status: u16,
        elapsed: std::time::Duration,
    ) {
        // Fast path: shared read lock + zero allocations + atomic increments.
        {
            let map = self.inner.proxy.read().unwrap();
            if let Some(stats) = map.get(host).and_then(|g| g.get(group)) {
                stats.record(status, elapsed);
                return;
            }
        }

        // Cold path: first time seeing this (host, group) pair.
        let mut map = self.inner.proxy.write().unwrap();
        if let Some(stats) = map.get(host).and_then(|g| g.get(group)) {
            stats.record(status, elapsed);
            return;
        }

        let (h_key, g_key) =
            if self.inner.proxy_entries.load(Ordering::Relaxed) < MAX_TRACKED_HOST_GROUPS {
                self.inner.proxy_entries.fetch_add(1, Ordering::Relaxed);
                (host.to_string(), group.to_string())
            } else {
                (OVERFLOW_LABEL.to_string(), OVERFLOW_LABEL.to_string())
            };

        let stats = map
            .entry(h_key)
            .or_default()
            .entry(g_key)
            .or_insert_with(|| Arc::new(HostGroupStats::new()));
        stats.record(status, elapsed);
    }

    #[inline]
    pub fn proxy_error(&self) {
        self.inner.proxy_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Render Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();

        out.push_str("# HELP sirang_up Sirang remote process is up\n");
        out.push_str("# TYPE sirang_up gauge\n");
        out.push_str("sirang_up 1\n");

        out.push_str("# HELP sirang_ready Sirang remote process is ready for traffic\n");
        out.push_str("# TYPE sirang_ready gauge\n");
        out.push_str(if self.is_ready() {
            "sirang_ready 1\n"
        } else {
            "sirang_ready 0\n"
        });

        out.push_str("# HELP sirang_uptime_seconds Seconds since remote process start\n");
        out.push_str("# TYPE sirang_uptime_seconds gauge\n");
        out.push_str(&format!(
            "sirang_uptime_seconds {}\n",
            self.inner.started.elapsed().as_secs_f64()
        ));

        out.push_str("# HELP sirang_quic_connections_accepted_total QUIC connections accepted\n");
        out.push_str("# TYPE sirang_quic_connections_accepted_total counter\n");
        out.push_str(&format!(
            "sirang_quic_connections_accepted_total {}\n",
            self.inner.quic_accepts.load(Ordering::Relaxed)
        ));

        {
            let g = self.inner.reg.lock().unwrap();
            out.push_str(
                "# HELP sirang_tunnel_group_registrations_total Tunnel group registration attempts\n",
            );
            out.push_str("# TYPE sirang_tunnel_group_registrations_total counter\n");
            let mut regs: Vec<_> = g.registrations.iter().collect();
            regs.sort_by(|a, b| a.0.cmp(b.0));
            for ((group, result), n) in regs {
                out.push_str(&format!(
                    "sirang_tunnel_group_registrations_total{{group=\"{}\",result=\"{}\"}} {}\n",
                    escape(group),
                    escape(result),
                    n
                ));
            }

            out.push_str(
                "# HELP sirang_tunnel_group_active_clients Active registered clients per group\n",
            );
            out.push_str("# TYPE sirang_tunnel_group_active_clients gauge\n");
            let mut clients: Vec<_> = g.active_clients.iter().collect();
            clients.sort_by(|a, b| a.0.cmp(b.0));
            for (group, n) in clients {
                out.push_str(&format!(
                    "sirang_tunnel_group_active_clients{{group=\"{}\"}} {}\n",
                    escape(group),
                    n
                ));
            }
        }

        {
            let proxy = self.inner.proxy.read().unwrap();
            let mut pairs: Vec<(&str, &str, &Arc<HostGroupStats>)> = Vec::new();
            for (host, groups) in proxy.iter() {
                for (group, stats) in groups.iter() {
                    pairs.push((host.as_str(), group.as_str(), stats));
                }
            }
            pairs.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));

            out.push_str(
                "# HELP sirang_proxy_requests_total Proxied HTTP requests by host, group, status\n",
            );
            out.push_str("# TYPE sirang_proxy_requests_total counter\n");
            for (host, group, stats) in &pairs {
                for (status, counter) in stats.status_counts.iter().enumerate() {
                    let n = counter.load(Ordering::Relaxed);
                    if n > 0 {
                        out.push_str(&format!(
                            "sirang_proxy_requests_total{{host=\"{}\",group=\"{}\",status=\"{}\"}} {}\n",
                            escape(host),
                            escape(group),
                            status,
                            n
                        ));
                    }
                }
            }

            out.push_str(
                "# HELP sirang_proxy_request_duration_seconds Proxy request latency in seconds\n",
            );
            out.push_str("# TYPE sirang_proxy_request_duration_seconds histogram\n");
            for (host, group, stats) in &pairs {
                let h_esc = escape(host);
                let g_esc = escape(group);
                let mut cumulative = 0u64;
                for (i, label) in LATENCY_BUCKET_LABELS.iter().enumerate() {
                    cumulative += stats.buckets[i].load(Ordering::Relaxed);
                    out.push_str(&format!(
                        "sirang_proxy_request_duration_seconds_bucket{{host=\"{h_esc}\",group=\"{g_esc}\",le=\"{label}\"}} {cumulative}\n"
                    ));
                }
                cumulative += stats.buckets[LATENCY_BUCKETS_NS.len()].load(Ordering::Relaxed);
                let count = stats.latency_count.load(Ordering::Relaxed).max(cumulative);
                let secs = stats.latency_nanos.load(Ordering::Relaxed) as f64 / 1e9;
                out.push_str(&format!(
                    "sirang_proxy_request_duration_seconds_bucket{{host=\"{h_esc}\",group=\"{g_esc}\",le=\"+Inf\"}} {count}\n"
                ));
                out.push_str(&format!(
                    "sirang_proxy_request_duration_seconds_sum{{host=\"{h_esc}\",group=\"{g_esc}\"}} {secs}\n"
                ));
                out.push_str(&format!(
                    "sirang_proxy_request_duration_seconds_count{{host=\"{h_esc}\",group=\"{g_esc}\"}} {count}\n"
                ));
            }
        }

        out.push_str("# HELP sirang_proxy_errors_total Proxy/framing errors\n");
        out.push_str("# TYPE sirang_proxy_errors_total counter\n");
        out.push_str(&format!(
            "sirang_proxy_errors_total {}\n",
            self.inner.proxy_errors.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP sirang_proxy_requests_inflight Currently in-flight HTTP proxy requests\n",
        );
        out.push_str("# TYPE sirang_proxy_requests_inflight gauge\n");
        out.push_str(&format!(
            "sirang_proxy_requests_inflight {}\n",
            self.inner.requests_inflight.load(Ordering::Relaxed)
        ));

        out
    }
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Start a background task serving Prometheus metrics and health on the management address.
/// Returns the actual bound address (useful when binding to port 0 in tests).
pub async fn serve_management(
    addr: std::net::SocketAddr,
    metrics: Metrics,
) -> Result<std::net::SocketAddr, Box<dyn std::error::Error + Send + Sync + 'static>> {
    serve_management_with_admin(addr, metrics, None).await
}

/// Start the management HTTP server with optional Bearer-authenticated `/admin/*` endpoints.
pub async fn serve_management_with_admin(
    addr: std::net::SocketAddr,
    metrics: Metrics,
    admin: Option<AdminContext>,
) -> Result<std::net::SocketAddr, Box<dyn std::error::Error + Send + Sync + 'static>> {
    use http_body_util::{BodyExt, Full, Limited};
    use hyper::body::Bytes;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Method, Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;
    if admin.is_some() {
        log::info!(
            "Management / metrics listening on {bound_addr} (GET /metrics, /healthz, /health, /readyz; Bearer-auth /admin/* enabled)"
        );
    } else {
        log::info!(
            "Management / metrics listening on {bound_addr} (GET /metrics, GET /healthz, GET /health, GET /readyz)"
        );
    }

    fn json_response(status: StatusCode, body: String) -> Response<Full<Bytes>> {
        Response::builder()
            .status(status)
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    }

    fn json_error(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
        let body = serde_json::json!({ "error": msg }).to_string();
        json_response(status, body)
    }

    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let metrics = metrics.clone();
                    let admin = admin.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let metrics = metrics.clone();
                            let admin = admin.clone();
                            async move {
                                let method = req.method().clone();
                                let path = req.uri().path().to_string();

                                if path.starts_with("/admin/") || path == "/admin" {
                                    let Some(ctx) = admin else {
                                        return Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(StatusCode::NOT_FOUND)
                                                .body(Full::new(Bytes::from_static(b"not found")))
                                                .unwrap(),
                                        );
                                    };

                                    // Verify Bearer admin token in constant time.
                                    let authorized = req
                                        .headers()
                                        .get(hyper::header::AUTHORIZATION)
                                        .and_then(|v| v.to_str().ok())
                                        .and_then(|h| h.split_once(' '))
                                        .is_some_and(|(scheme, tok)| {
                                            scheme.eq_ignore_ascii_case("Bearer")
                                                && proto::passwords_equal(
                                                    &ctx.admin_token,
                                                    tok.trim(),
                                                )
                                        });
                                    if !authorized {
                                        return Ok(json_error(
                                            StatusCode::UNAUTHORIZED,
                                            "unauthorized",
                                        ));
                                    }

                                    let res = match (method, path.as_str()) {
                                        (Method::GET, "/admin/groups") => {
                                            let list = ctx.groups.list_groups_snapshot();
                                            let body = serde_json::to_string(&list)
                                                .unwrap_or_else(|_| "[]".into());
                                            json_response(StatusCode::OK, body)
                                        }
                                        (Method::POST, "/admin/reload") => {
                                            if let Some(ref p) = ctx.groups_path {
                                                match ctx.groups.reload_from_file_with_counts(p) {
                                                    Ok((summary, removed_counts)) => {
                                                        for (grp, n) in removed_counts {
                                                            for _ in 0..n {
                                                                metrics.client_unregistered(&grp);
                                                            }
                                                        }
                                                        json_response(
                                                            StatusCode::OK,
                                                            serde_json::to_string(&summary)
                                                                .unwrap(),
                                                        )
                                                    }
                                                    Err(e) => json_error(
                                                        StatusCode::INTERNAL_SERVER_ERROR,
                                                        &e,
                                                    ),
                                                }
                                            } else {
                                                json_error(
                                                    StatusCode::BAD_REQUEST,
                                                    "no --groups file configured",
                                                )
                                            }
                                        }
                                        (Method::PUT, p) if p.starts_with("/admin/groups/") => {
                                            let name = p.trim_start_matches("/admin/groups/");
                                            if name.is_empty() || name.contains('/') {
                                                json_error(
                                                    StatusCode::BAD_REQUEST,
                                                    "invalid group name",
                                                )
                                            } else {
                                                // Enforce hard 64 KiB limit BEFORE buffering into memory.
                                                let limited = Limited::new(
                                                    req.into_body(),
                                                    MAX_ADMIN_BODY_BYTES,
                                                );
                                                match limited.collect().await {
                                                    Ok(b) => {
                                                        let bytes = b.to_bytes();
                                                        match serde_json::from_slice::<GroupConfig>(
                                                            &bytes,
                                                        ) {
                                                            Ok(cfg) => match ctx
                                                                .groups
                                                                .upsert_group(
                                                                    name.to_string(),
                                                                    cfg,
                                                                ) {
                                                                Ok(existed) => {
                                                                    let st = if existed {
                                                                        StatusCode::OK
                                                                    } else {
                                                                        StatusCode::CREATED
                                                                    };
                                                                    json_response(
                                                                        st,
                                                                        serde_json::json!({
                                                                            "status": "ok",
                                                                            "group": name,
                                                                            "created": !existed,
                                                                        })
                                                                        .to_string(),
                                                                    )
                                                                }
                                                                Err(e) => json_error(
                                                                    StatusCode::CONFLICT,
                                                                    &e,
                                                                ),
                                                            },
                                                            Err(e) => json_error(
                                                                StatusCode::BAD_REQUEST,
                                                                &format!("invalid json: {e}"),
                                                            ),
                                                        }
                                                    }
                                                    Err(_) => json_error(
                                                        StatusCode::PAYLOAD_TOO_LARGE,
                                                        "body too large or unreadable",
                                                    ),
                                                }
                                            }
                                        }
                                        (Method::DELETE, p)
                                            if p.starts_with("/admin/groups/")
                                                && p.ends_with("/clients") =>
                                        {
                                            let inner = p
                                                .trim_start_matches("/admin/groups/")
                                                .trim_end_matches("/clients");
                                            if inner.is_empty() || inner.contains('/') {
                                                json_error(
                                                    StatusCode::BAD_REQUEST,
                                                    "invalid group name",
                                                )
                                            } else {
                                                match ctx.groups.kick_group_clients(inner) {
                                                    Ok(kicked) => {
                                                        for _ in 0..kicked {
                                                            metrics.client_unregistered(inner);
                                                        }
                                                        json_response(
                                                            StatusCode::OK,
                                                            serde_json::json!({
                                                                "group": inner,
                                                                "kicked": kicked,
                                                            })
                                                            .to_string(),
                                                        )
                                                    }
                                                    Err(e) => {
                                                        json_error(StatusCode::NOT_FOUND, &e)
                                                    }
                                                }
                                            }
                                        }
                                        (Method::DELETE, p) if p.starts_with("/admin/groups/") => {
                                            let name = p.trim_start_matches("/admin/groups/");
                                            if name.is_empty() || name.contains('/') {
                                                json_error(
                                                    StatusCode::BAD_REQUEST,
                                                    "invalid group name",
                                                )
                                            } else if let Some(kicked) =
                                                ctx.groups.remove_group_and_count(name)
                                            {
                                                for _ in 0..kicked {
                                                    metrics.client_unregistered(name);
                                                }
                                                json_response(
                                                    StatusCode::OK,
                                                    serde_json::json!({
                                                        "status": "deleted",
                                                        "group": name,
                                                        "kicked": kicked,
                                                    })
                                                    .to_string(),
                                                )
                                            } else {
                                                json_error(
                                                    StatusCode::NOT_FOUND,
                                                    "group not found",
                                                )
                                            }
                                        }
                                        _ => json_error(StatusCode::NOT_FOUND, "not found"),
                                    };
                                    return Ok(res);
                                }

                                let res = match (method, path.as_str()) {
                                    (Method::GET, "/metrics") => {
                                        let body = metrics.render_prometheus();
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header(
                                                hyper::header::CONTENT_TYPE,
                                                "text/plain; version=0.0.4",
                                            )
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap()
                                    }
                                    (Method::GET, "/healthz") | (Method::GET, "/health") => {
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header(hyper::header::CONTENT_TYPE, "text/plain")
                                            .body(Full::new(Bytes::from_static(b"ok")))
                                            .unwrap()
                                    }
                                    (Method::GET, "/readyz") => {
                                        let (status, body) = if metrics.is_ready() {
                                            (StatusCode::OK, Bytes::from_static(b"ready"))
                                        } else {
                                            (
                                                StatusCode::SERVICE_UNAVAILABLE,
                                                Bytes::from_static(b"draining"),
                                            )
                                        };
                                        Response::builder()
                                            .status(status)
                                            .header(hyper::header::CONTENT_TYPE, "text/plain")
                                            .body(Full::new(body))
                                            .unwrap()
                                    }
                                    _ => Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from_static(b"not found")))
                                        .unwrap(),
                                };
                                Ok::<_, std::convert::Infallible>(res)
                            }
                        });
                        let _ = http1::Builder::new()
                            .timer(hyper_util::rt::TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(10))
                            .serve_connection(io, svc)
                            .await;
                    });
                }
                Err(e) => {
                    log::warn!("Management server accept error: {e}");
                }
            }
        }
    });

    Ok(bound_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_metrics_counters_and_prometheus_render() {
        let m = Metrics::new();
        m.quic_accepted();
        m.quic_accepted();
        m.registration("localhost", "ok");
        m.registration("localhost", "unauthorized");
        m.client_registered("localhost");
        m.client_registered("localhost");
        m.client_unregistered("localhost");
        {
            let _guard = m.track_inflight();
            let during = m.render_prometheus();
            assert!(during.contains("sirang_proxy_requests_inflight 1"));
        }
        m.proxy_request("localhost", "localhost", 200, Duration::from_millis(5));
        m.proxy_request("localhost", "localhost", 502, Duration::from_millis(1));
        m.proxy_error();

        let text = m.render_prometheus();
        assert!(text.contains("sirang_up 1"));
        assert!(text.contains("sirang_quic_connections_accepted_total 2"));
        assert!(text.contains("sirang_tunnel_group_registrations_total{group=\"localhost\",result=\"ok\"} 1"));
        assert!(text.contains("sirang_tunnel_group_active_clients{group=\"localhost\"} 1"));
        assert!(text.contains("status=\"200\""));
        assert!(text.contains("sirang_proxy_errors_total 1"));
        assert!(text.contains("# TYPE sirang_proxy_request_duration_seconds histogram"));
        assert!(text.contains("sirang_proxy_request_duration_seconds_bucket{host=\"localhost\",group=\"localhost\",le=\"0.005\"} 2"));
        assert!(text.contains("sirang_proxy_request_duration_seconds_bucket{host=\"localhost\",group=\"localhost\",le=\"+Inf\"} 2"));
        assert!(text.contains("sirang_proxy_request_duration_seconds_sum"));
        assert!(text.contains("sirang_proxy_request_duration_seconds_count"));
        assert!(text.contains("sirang_proxy_requests_inflight 0"));
    }

    #[test]
    fn test_escape_in_labels() {
        let m = Metrics::new();
        m.registration("a\"b\\c\nd", "ok");
        let text = m.render_prometheus();
        assert!(text.contains("group=\"a\\\"b\\\\c\\nd\""));
    }

    #[tokio::test]
    async fn test_management_endpoints() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let m = Metrics::new();
        m.registration("g", "ok");
        let addr = serve_management("127.0.0.1:0".parse().unwrap(), m.clone())
            .await
            .unwrap();

        async fn http_get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            s.write_all(req.as_bytes()).await.unwrap();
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

        let (st, body) = http_get(addr, "/metrics").await;
        assert_eq!(st, 200);
        assert!(body.contains("sirang_up 1"));
        assert!(body.contains("text/plain"));

        let (st, body) = http_get(addr, "/healthz").await;
        assert_eq!(st, 200);
        assert!(body.contains("ok"));

        let (st, body) = http_get(addr, "/health").await;
        assert_eq!(st, 200);
        assert!(body.contains("ok"));

        let (st, body) = http_get(addr, "/readyz").await;
        assert_eq!(st, 200);
        assert!(body.contains("ready"));

        m.set_ready(false);
        let (st, body) = http_get(addr, "/readyz").await;
        assert_eq!(st, 503);
        assert!(body.contains("draining"));

        let (st, _) = http_get(addr, "/nope").await;
        assert_eq!(st, 404);
    }

    #[test]
    fn test_proxy_metrics_cardinality_cap() {
        let m = Metrics::new();
        for i in 0..(MAX_TRACKED_HOST_GROUPS + 25) {
            m.proxy_request(&format!("h{i}.example.com"), "g", 200, Duration::from_millis(1));
        }
        let map = m.inner.proxy.read().unwrap();
        let total_series: usize = map.values().map(|g| g.len()).sum();
        // At most MAX_TRACKED_HOST_GROUPS + 1 overflow bucket.
        assert!(
            total_series <= MAX_TRACKED_HOST_GROUPS + 1,
            "total_series={total_series}"
        );
        let overflow = map
            .get(OVERFLOW_LABEL)
            .and_then(|g| g.get(OVERFLOW_LABEL))
            .expect("expected overflow bucket");
        assert_eq!(overflow.latency_count.load(Ordering::Relaxed), 25);
    }
}
