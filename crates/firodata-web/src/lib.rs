//! Unified Axum web server for `data.firo.one` (Block Explorer + Network Map + API + WS).

pub mod api;
pub mod assets;
pub mod pages;
pub mod ratelimit;
pub mod state;

use axum::Router;
use axum::http::{HeaderName, HeaderValue, header};
use axum::middleware;
use axum::routing::{get, post};
use tower_http::compression::CompressionLayer;
use tower_http::set_header::SetResponseHeaderLayer;

pub use ratelimit::{RateLimitConfig, RateLimiter};
pub use state::{AppState, Chrome};

/// Builds the complete `data.firo.one` Axum [`Router`] with default rate limiting,
/// CSP/security headers, and gzip compression.
pub fn build_router(state: AppState) -> Router {
    build_router_with_config(state, RateLimitConfig::default())
}

/// Builds the complete `data.firo.one` Axum [`Router`] with explicit [`RateLimitConfig`].
pub fn build_router_with_config(state: AppState, rate_limit: RateLimitConfig) -> Router {
    let limiter = RateLimiter::new(rate_limit);
    Router::new()
        // Static assets embedded at compile time
        .route("/public/{*path}", get(assets::serve_asset))
        // HTML Explorer + Network Map routes
        .route("/", get(pages::dashboard))
        .route("/blocks", get(pages::blocks_list))
        .route("/block/{id}", get(pages::block_detail))
        .route("/mempool", get(pages::mempool_page))
        .route("/tx/{txid}", get(pages::tx_detail))
        .route("/address/{addr}", get(pages::address_page))
        .route("/download/address/{addr_csv}", get(pages::address_csv))
        .route("/names", get(pages::spark_names_page))
        .route("/masternodes", get(pages::masternodes_page))
        .route("/map", get(pages::map_page))
        .route("/map/nodes", get(pages::map_nodes_page))
        .route("/map/node/{key}", get(pages::map_node_detail))
        .route("/charts", get(pages::charts_page))
        .route("/tools", get(pages::tools_page))
        .route("/api", get(pages::api_docs_page))
        .route("/search", get(pages::search))
        // REST JSON API (/api/v1)
        .route("/api/v1", get(api::api_index))
        .route("/api/v1/status", get(api::api_status))
        .route("/api/v1/blocks", get(api::api_blocks))
        .route("/api/v1/block/{id}", get(api::api_block))
        .route("/api/v1/tx/{txid}", get(api::api_tx))
        .route("/api/v1/address/{addr}", get(api::api_address))
        .route("/api/v1/mempool", get(api::api_mempool))
        .route("/api/v1/spark/names", get(api::api_spark_names))
        .route("/api/v1/masternodes", get(api::api_masternodes))
        .route("/api/v1/quorums", get(api::api_quorums))
        .route("/api/v1/map/summary", get(api::api_map_summary))
        .route("/api/v1/map/nodes", get(api::api_map_nodes))
        .route("/api/v1/charts", get(api::api_charts))
        .route("/api/v1/tools/decode", post(api::api_tool_decode))
        .route("/api/v1/tools/broadcast", post(api::api_tool_broadcast))
        .route("/api/v1/tools/verify-message", post(api::api_tool_verify_message))
        // Live WebSocket feed
        .route("/ws", get(api::ws_handler))
        .with_state(state)
        .layer(middleware::from_fn_with_state(
            limiter,
            ratelimit::rate_limit_middleware,
        ))
        .layer(CompressionLayer::new())
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'",
            ),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arc_swap::ArcSwap;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use firo::{Block, Network};
    use firodata_crawler::NetworkSnapshot;
    use firodata_db::ChainStore;
    use firodata_sync::{Mempool, SyncStatus, TxBroadcaster};
    use tempfile::tempdir;
    use tokio::sync::broadcast;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn core_html_and_api_routes_respond_ok() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Mainnet);
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();

        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus {
                network: "main".into(),
                header_height: 0,
                indexed_height: 0,
                ..Default::default()
            })),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            events_tx,
            network: Network::Mainnet,
        };
        let app = build_router(state);

        for path in [
            "/",
            "/blocks",
            "/block/0",
            "/mempool",
            "/names",
            "/masternodes",
            "/map",
            "/map/nodes",
            "/charts",
            "/tools",
            "/api",
            "/api/v1",
            "/api/v1/status",
            "/api/v1/blocks",
            "/api/v1/block/0",
            "/api/v1/map/summary",
            "/public/css/main.css",
            "/public/js/worldmap.js",
            "/public/images/firo.svg",
            "/public/images/og-card.png",
        ] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "route {path} failed");
        }

        let resp = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("<title>Firo Dashboard · data.firo.one</title>"));
        assert!(html.contains(r#"property="og:title" content="Firo Dashboard · data.firo.one""#));
        assert!(html.contains(
            r#"property="og:image" content="https://data.firo.one/public/images/og-card.png?v="#
        ));
        assert!(html.contains(r#"name="twitter:card" content="summary_large_image""#));
    }
}
