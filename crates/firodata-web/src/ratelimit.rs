//! Lightweight, bounded per-IP token-bucket rate limiter middleware for Axum.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, Response, StatusCode, header};
use axum::middleware::Next;

/// Maximum distinct client IPs tracked in memory before pruning stale entries.
const MAX_TRACKED_IPS: usize = 32_768;

/// Rate-limit configuration for HTTP, API, and broadcast endpoints.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// Sustained requests/second for standard HTML & static routes.
    pub web_rps: f64,
    /// Burst capacity for standard routes.
    pub web_burst: f64,
    /// Sustained requests/second for `/api/v1/*` and `/download/*`.
    pub api_rps: f64,
    /// Burst capacity for API routes.
    pub api_burst: f64,
    /// Sustained requests/second for `POST /api/v1/tools/broadcast`.
    pub broadcast_rps: f64,
    /// Burst capacity for broadcast requests.
    pub broadcast_burst: f64,
    /// Whether to trust `X-Real-IP` / `X-Forwarded-For` from a reverse proxy (e.g. Caddy).
    pub trust_proxy: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            web_rps: 25.0,
            web_burst: 80.0,
            api_rps: 10.0,
            api_burst: 30.0,
            broadcast_rps: 0.5,
            broadcast_burst: 3.0,
            trust_proxy: false,
        }
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Shared per-IP token-bucket limiter state.
#[derive(Clone)]
pub struct RateLimiter {
    cfg: RateLimitConfig,
    buckets: Arc<Mutex<HashMap<(IpAddr, u8), Bucket>>>,
}

impl RateLimiter {
    /// Creates a new [`RateLimiter`].
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn allow(&self, ip: IpAddr, tier: u8, rps: f64, burst: f64) -> bool {
        let Ok(mut map) = self.buckets.lock() else {
            return true;
        };
        let now = Instant::now();
        if map.len() >= MAX_TRACKED_IPS {
            map.retain(|_, b| now.duration_since(b.last_refill).as_secs() < 120);
        }
        let entry = map.entry((ip, tier)).or_insert(Bucket {
            tokens: burst,
            last_refill: now,
        });
        let elapsed = now.duration_since(entry.last_refill).as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * rps).min(burst);
        entry.last_refill = now;
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            true
        } else {
            false
        }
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
    } else if path.starts_with("/api/") || path.starts_with("/download/") {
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
