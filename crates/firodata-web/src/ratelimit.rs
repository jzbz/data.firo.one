//! Lightweight, bounded per-IP token-bucket rate limiter middleware for Axum.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, Response, StatusCode, header};
use axum::middleware::Next;

/// Maximum distinct client buckets tracked in memory.
const MAX_TRACKED_IPS: usize = 32_768;

/// Idle duration after which a bucket is eligible for pruning.
const STALE_BUCKET_SECS: u64 = 120;

/// Minimum interval between full-table stale-bucket pruning sweeps.
const PRUNE_INTERVAL_SECS: u64 = 10;

/// Rate-limit configuration for HTTP, API, and broadcast endpoints.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// Sustained requests/second for standard HTML & static routes.
    pub web_rps: f64,
    /// Burst capacity for standard routes.
    pub web_burst: f64,
    /// Sustained requests/second for `/api/v1/*`.
    pub api_rps: f64,
    /// Burst capacity for API routes.
    pub api_burst: f64,
    /// Sustained requests/second for `/download/*` CSV exports.
    pub download_rps: f64,
    /// Burst capacity for `/download/*` CSV exports.
    pub download_burst: f64,
    /// Maximum concurrent `/download/*` CSV exports across all clients.
    pub max_concurrent_downloads: usize,
    /// Sustained requests/second for `POST /api/v1/tools/broadcast`.
    pub broadcast_rps: f64,
    /// Burst capacity for broadcast requests.
    pub broadcast_burst: f64,
    /// Whether to trust `X-Real-IP` / `X-Forwarded-For` from a reverse proxy (e.g. Caddy).
    pub trust_proxy: bool,
    /// Maximum concurrent active `/ws` WebSocket connections.
    pub max_ws_connections: usize,
    /// Per-frame write timeout for `/ws` WebSocket sends.
    pub ws_send_timeout: Duration,
    /// Interval between server-initiated WebSocket `Ping` keepalive frames on `/ws`.
    pub ws_ping_interval: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            web_rps: 25.0,
            web_burst: 80.0,
            api_rps: 10.0,
            api_burst: 30.0,
            download_rps: 0.5,
            download_burst: 2.0,
            max_concurrent_downloads: 4,
            broadcast_rps: 0.5,
            broadcast_burst: 3.0,
            trust_proxy: false,
            max_ws_connections: 1_024,
            ws_send_timeout: Duration::from_secs(10),
            ws_ping_interval: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

struct BucketTable {
    buckets: HashMap<(IpAddr, u8), Bucket>,
    last_prune: Instant,
}

/// Shared per-IP token-bucket limiter state.
#[derive(Clone)]
pub struct RateLimiter {
    cfg: RateLimitConfig,
    table: Arc<Mutex<BucketTable>>,
}

impl RateLimiter {
    /// Creates a new [`RateLimiter`].
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            table: Arc::new(Mutex::new(BucketTable {
                buckets: HashMap::new(),
                last_prune: Instant::now(),
            })),
        }
    }

    fn allow(&self, ip: IpAddr, tier: u8, rps: f64, burst: f64) -> bool {
        let Ok(mut table) = self.table.lock() else {
            return true;
        };
        let now = Instant::now();
        let key = (normalize_ip(ip), tier);

        if table.buckets.len() >= MAX_TRACKED_IPS
            && now.duration_since(table.last_prune).as_secs() >= PRUNE_INTERVAL_SECS
        {
            table
                .buckets
                .retain(|_, b| now.duration_since(b.last_refill).as_secs() < STALE_BUCKET_SECS);
            table.last_prune = now;
        }

        if let Some(entry) = table.buckets.get_mut(&key) {
            let elapsed = now.duration_since(entry.last_refill).as_secs_f64();
            entry.tokens = (entry.tokens + elapsed * rps).min(burst);
            entry.last_refill = now;
            if entry.tokens >= 1.0 {
                entry.tokens -= 1.0;
                return true;
            }
            return false;
        }

        if table.buckets.len() >= MAX_TRACKED_IPS {
            return false;
        }

        let mut bucket = Bucket {
            tokens: burst,
            last_refill: now,
        };
        let allowed = if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        };
        table.buckets.insert(key, bucket);
        allowed
    }

    fn client_ip(&self, req: &Request<Body>) -> IpAddr {
        if self.cfg.trust_proxy {
            if let Some(ip) = req
                .headers()
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            {
                return ip;
            }
            if let Some(ip) = req
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            {
                return ip;
            }
        }
        req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |ci| ci.0.ip())
    }
}

/// Axum middleware enforcing tiered per-IP token-bucket rate limits.
pub async fn rate_limit_middleware(
    axum::extract::State(limiter): axum::extract::State<RateLimiter>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    let path = req.uri().path();
    let ip = limiter.client_ip(&req);

    let (tier, rps, burst) = if path == "/api/v1/tools/broadcast" {
        (2u8, limiter.cfg.broadcast_rps, limiter.cfg.broadcast_burst)
    } else if path.starts_with("/download/") {
        (3u8, limiter.cfg.download_rps, limiter.cfg.download_burst)
    } else if path.starts_with("/api/") {
        (1u8, limiter.cfg.api_rps, limiter.cfg.api_burst)
    } else {
        (0u8, limiter.cfg.web_rps, limiter.cfg.web_burst)
    };

    if !limiter.allow(ip, tier, rps, burst) {
        return Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header(header::RETRY_AFTER, HeaderValue::from_static("2"))
            .body(Body::from("rate limit exceeded"))
            .expect("valid 429 response");
    }

    next.run(req).await
}

/// Collapses IPv6 clients to their `/64` subnet prefix and unwraps IPv4-mapped IPv6
/// addresses so a single IPv6 allocation cannot create unbounded rate-limit buckets.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let prefix = u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;
                IpAddr::V6(Ipv6Addr::from(prefix))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn rate_limiter_bounds_tracked_buckets_and_groups_ipv6_slash_64() {
        let limiter = RateLimiter::new(RateLimitConfig::default());
        for i in 0..MAX_TRACKED_IPS {
            let ip = IpAddr::V4(Ipv4Addr::from((i as u32) + 1));
            assert!(limiter.allow(ip, 0, 25.0, 80.0));
        }
        // Further distinct IPs within the active window must fail closed without growing the map.
        for i in MAX_TRACKED_IPS..(MAX_TRACKED_IPS + 256) {
            let ip = IpAddr::V4(Ipv4Addr::from((i as u32) + 1));
            assert!(!limiter.allow(ip, 0, 25.0, 80.0));
        }
        let len = limiter.table.lock().unwrap().buckets.len();
        assert!(
            len <= MAX_TRACKED_IPS,
            "rate limiter grew past MAX_TRACKED_IPS ({MAX_TRACKED_IPS}): got {len}"
        );

        let v6_limiter = RateLimiter::new(RateLimitConfig {
            web_rps: 0.0,
            web_burst: 1.0,
            ..RateLimitConfig::default()
        });
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0, 0, 0, 2));
        assert!(v6_limiter.allow(a, 0, 0.0, 1.0));
        assert!(
            !v6_limiter.allow(b, 0, 0.0, 1.0),
            "hosts in the same IPv6 /64 should share one rate-limit bucket"
        );
    }
}
