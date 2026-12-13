//! `firodata` — pure-Rust Firo block explorer and network mapper binary.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use firo::{Amount, BlockHash, Network};
use firodata_crawler::{CrawlerConfig, NetworkCrawler};
use firodata_db::{ChainStore, CrawlerStore};
use firodata_sync::{
    BlockSyncConfig, LiveEvent, Mempool, SyncConfig, SyncEngine, TxBroadcaster,
    discover_candidates, run_live_peer,
};
use firodata_web::{AppState, RateLimitConfig, build_router_with_config};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "firodata",
    version,
    about = "Pure-Rust Firo block explorer and P2P network mapper (no firod required)"
)]
struct Cli {
    /// Target Firo network (`main`, `test`, `dev`, `regtest`).
    #[arg(long, env = "FIRODATA_NETWORK", default_value = "main")]
    network: Network,

    /// Data directory holding `chain.redb`, `crawler.redb`, and `blocks/`.
    #[arg(long, env = "FIRODATA_DATA_DIR")]
    data_dir: PathBuf,

    /// `redb` cache size in MiB (larger speeds up initial block download).
    #[arg(long, env = "FIRODATA_CACHE_MB", default_value_t = 512)]
    cache_mb: usize,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the unified web server (Block Explorer + Network Map + API + WS) alongside
    /// background P2P syncing, live mempool/ChainLock streaming, and network crawling.
    Serve {
        /// HTTP listen address (`ip:port`).
        #[arg(long, env = "FIRODATA_LISTEN", default_value = "127.0.0.1:7777")]
        listen: SocketAddr,

        /// Optional explicit peer `ip:port` addresses to prioritize before DNS seeds.
        #[arg(long = "connect")]
        connect_peers: Vec<SocketAddr>,

        /// Number of parallel P2P block-download workers.
        #[arg(long, default_value_t = 6)]
        workers: usize,

        /// Maximum simultaneous clearnet crawler probes.
        #[arg(long, default_value_t = 256)]
        crawl_concurrency: usize,

        /// Optional external SOCKS5 proxy (e.g. `127.0.0.1:9050`) for `.onion` peers
        /// (overrides the built-in Arti Tor client).
        #[arg(long)]
        socks5: Option<SocketAddr>,

        /// Disable Tor `.onion` probing (skip bootstrapping the built-in Arti client).
        #[arg(long, env = "FIRODATA_NO_TOR")]
        no_tor: bool,

        /// Optional local `.mmdb` City database path (overrides `ip-api.com`).
        #[arg(long)]
        geoip_city: Option<PathBuf>,

        /// Optional local `.mmdb` ASN database path (overrides `ip-api.com`).
        #[arg(long)]
        geoip_asn: Option<PathBuf>,

        /// Trust `X-Real-IP` / `X-Forwarded-For` headers when behind a reverse proxy (e.g. Caddy).
        #[arg(long, env = "FIRODATA_TRUST_PROXY")]
        trust_proxy: bool,

        /// Disable background blockchain syncing (serve existing `chain.redb` only).
        #[arg(long)]
        no_sync: bool,

        /// Disable background network map crawling (serve existing `crawler.redb` only).
        #[arg(long)]
        no_crawl: bool,
    },
    /// Sync headers and blocks directly from the Firo P2P network into `chain.redb`.
    Sync {
        /// Optional explicit peer `ip:port` addresses to prioritize before DNS seeds.
        #[arg(long = "connect")]
        connect_peers: Vec<SocketAddr>,

        /// Number of parallel P2P block-download worker connections.
        #[arg(long, default_value_t = 6)]
        workers: usize,

        /// Number of blocks per `getdata` request chunk (Firo Core caps at 16).
        #[arg(long, default_value_t = 16)]
        chunk_size: usize,

        /// Number of blocks committed per `redb` transaction during IBD.
        #[arg(long, default_value_t = 512)]
        batch_size: usize,

        /// Optional maximum height to sync up to (useful for smoke tests).
        #[arg(long)]
        max_height: Option<u32>,

        /// Only sync and verify headers without downloading full blocks.
        #[arg(long)]
        headers_only: bool,

        /// Exit after a single sync cycle instead of following the chain tip continuously.
        #[arg(long)]
        once: bool,
    },
    /// Crawl the Firo P2P network, geolocate reachable nodes, and persist to `crawler.redb`.
    Crawl {
        /// Maximum simultaneous clearnet TCP probes.
        #[arg(long, default_value_t = 256)]
        concurrency: usize,

        /// Optional cap on probes per crawl cycle (useful for quick smoke checks).
        #[arg(long)]
        max_probes: Option<usize>,

        /// Optional external SOCKS5 proxy (e.g. `127.0.0.1:9050`) for `.onion` peers
        /// (overrides the built-in Arti Tor client).
        #[arg(long)]
        socks5: Option<SocketAddr>,

        /// Disable Tor `.onion` probing (skip bootstrapping the built-in Arti client).
        #[arg(long, env = "FIRODATA_NO_TOR")]
        no_tor: bool,

        /// Optional local `.mmdb` City database path (overrides `ip-api.com`).
        #[arg(long)]
        geoip_city: Option<PathBuf>,

        /// Optional local `.mmdb` ASN database path (overrides `ip-api.com`).
        #[arg(long)]
        geoip_asn: Option<PathBuf>,

        /// Skip IP geolocation lookups.
        #[arg(long)]
        skip_geo: bool,

        /// Run a single crawl cycle and print the summary.
        #[arg(long)]
        once: bool,
    },
    /// Print current database sync status and chain statistics.
    Status,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cache_bytes = cli.cache_mb.saturating_mul(1024 * 1024);

    let store = match ChainStore::open(&cli.data_dir, cli.network, cache_bytes) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            error!(
                "failed opening ChainStore at {}: {e}",
                cli.data_dir.display()
            );
            std::process::exit(1);
        }
    };

    match store.backfill_spark_names() {
        Ok(0) => {}
        Ok(n) => info!("backfilled {n} Spark Name update(s) from indexed Spark blocks"),
        Err(e) => error!("failed backfilling Spark Names: {e}"),
    }

    match cli.command {
        Command::Serve {
            listen,
            connect_peers,
            workers,
            crawl_concurrency,
            socks5,
            no_tor,
            geoip_city,
            geoip_asn,
            trust_proxy,
            no_sync,
            no_crawl,
        } => {
            let crawler_store = match CrawlerStore::open(&cli.data_dir) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    error!("failed opening CrawlerStore: {e}");
                    std::process::exit(1);
                }
            };

            let mut sync_cfg = SyncConfig::for_network(cli.network);
            sync_cfg.connect_peers.clone_from(&connect_peers);
            sync_cfg.blocks.workers = workers.max(1);
            let (sync_engine, sync_status) = SyncEngine::new(Arc::clone(&store), sync_cfg);

            let mut crawl_cfg = CrawlerConfig::for_network(cli.network);
            crawl_cfg.max_concurrent_clearnet = crawl_concurrency.max(1);
            crawl_cfg.socks5_proxy = socks5;
            crawl_cfg.arti_dir = (!no_tor && socks5.is_none()).then(|| cli.data_dir.join("arti"));
            crawl_cfg.geo_city_mmdb = geoip_city;
            crawl_cfg.geo_asn_mmdb = geoip_asn;
            let (crawler, crawler_snap) =
                match NetworkCrawler::new(crawl_cfg, crawler_store, Some(Arc::clone(&store))) {
                    Ok(pair) => pair,
                    Err(e) => {
                        error!("failed initializing NetworkCrawler: {e}");
                        std::process::exit(1);
                    }
                };

            let mempool = Arc::new(Mempool::new());
            let broadcaster = Arc::new(TxBroadcaster::new());
            let (events_tx, _) = broadcast::channel::<LiveEvent>(256);
            let (tip_notify_tx, tip_notify_rx) = watch::channel(0u64);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            let sync_engine = sync_engine
                .with_mempool(Arc::clone(&mempool))
                .with_events(events_tx.clone())
                .with_tip_notify(tip_notify_rx);

            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    info!("received Ctrl-C, shutting down gracefully...");
                    let _ = shutdown_tx.send(true);
                }
            });

            if !no_sync {
                let rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    sync_engine.run_forever(rx).await;
                });

                // Spawn 2 long-lived P2P listeners for live mempool, clsig, islock & broadcasts.
                let net = cli.network;
                let live_store = Arc::clone(&store);
                let live_mp = Arc::clone(&mempool);
                let live_bc = Arc::clone(&broadcaster);
                let live_ev = events_tx.clone();
                let live_rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    let peers = discover_candidates(net, &connect_peers, 8).await;
                    for addr in peers.into_iter().take(2) {
                        tokio::spawn(run_live_peer(
                            addr,
                            Arc::clone(&live_store),
                            Arc::clone(&live_mp),
                            Arc::clone(&live_bc),
                            live_ev.clone(),
                            tip_notify_tx.clone(),
                            live_rx.clone(),
                        ));
                    }
                });
            }

            if !no_crawl {
                let rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    crawler.run_forever(rx).await;
                });
            }

            let state = AppState {
                store,
                sync_status,
                mempool,
                broadcaster,
                crawler_snap,
                events_tx,
                network: cli.network,
            };
            let rl_cfg = RateLimitConfig {
                trust_proxy,
                ..RateLimitConfig::default()
            };
            let app = build_router_with_config(state, rl_cfg);

            let listener = match TcpListener::bind(listen).await {
                Ok(l) => l,
                Err(e) => {
                    error!("failed binding HTTP listener on {listen}: {e}");
                    std::process::exit(1);
                }
            };
            info!("data.firo.one listening on http://{listen}/");

            let mut stop_rx = shutdown_rx.clone();
            if let Err(e) = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = stop_rx.changed().await;
            })
            .await
            {
                error!("HTTP server exited with error: {e}");
                std::process::exit(1);
            }
        }
        Command::Status => match store.chain_summary() {
            Ok(s) => {
                println!("network:        {}", cli.network);
                println!(
                    "headers:        {} ({})",
                    s.header_height
                        .map_or_else(|| "none".into(), |h| h.to_string()),
                    BlockHash::from_bytes(s.header_hash)
                );
                println!(
                    "indexed:        {} ({})",
                    s.indexed_height
                        .map_or_else(|| "none".into(), |h| h.to_string()),
                    BlockHash::from_bytes(s.indexed_hash)
                );
                println!("total_txs:      {}", s.total_txs);
                println!("total_issued:   {}", Amount::from_sat(s.total_issued_sat));
                println!(
                    "spark:          {} mints / {} spends",
                    s.total_spark_mints, s.total_spark_spends
                );
                println!(
                    "masternodes:    {}/{} valid (at height {})",
                    s.mn_valid,
                    s.mn_total,
                    s.mn_list_height
                        .map_or_else(|| "none".into(), |h| h.to_string())
                );
            }
            Err(e) => {
                error!("failed reading chain summary: {e}");
                std::process::exit(1);
            }
        },
        Command::Sync {
            connect_peers,
            workers,
            chunk_size,
            batch_size,
            max_height,
            headers_only,
            once,
        } => {
            let mut cfg = SyncConfig::for_network(cli.network);
            cfg.connect_peers = connect_peers;
            cfg.max_height = max_height;
            cfg.headers_only = headers_only;
            cfg.blocks = BlockSyncConfig {
                workers: workers.max(1),
                chunk_size: chunk_size.max(1),
                ibd_batch_size: batch_size.max(1),
                max_buffered_blocks: (batch_size.max(1) * 2).max(256),
                peer_timeout: Duration::from_secs(20),
            };

            let (engine, _status) = SyncEngine::new(store, cfg);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    info!("received Ctrl-C, shutting down gracefully...");
                    let _ = shutdown_tx.send(true);
                }
            });

            if once {
                match engine.sync_once(&shutdown_rx).await {
                    Ok(snap) => {
                        info!(
                            "sync finished: headers={} indexed={} mns={}/{}",
                            snap.header_height, snap.indexed_height, snap.mn_valid, snap.mn_total
                        );
                    }
                    Err(e) => {
                        error!("sync failed: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                engine.run_forever(shutdown_rx).await;
            }
        }
        Command::Crawl {
            concurrency,
            max_probes,
            socks5,
            no_tor,
            geoip_city,
            geoip_asn,
            skip_geo,
            once,
        } => {
            let crawler_store = match CrawlerStore::open(&cli.data_dir) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    error!("failed opening CrawlerStore: {e}");
                    std::process::exit(1);
                }
            };
            let mut cfg = CrawlerConfig::for_network(cli.network);
            cfg.max_concurrent_clearnet = concurrency.max(1);
            cfg.max_probes_per_cycle = max_probes;
            cfg.socks5_proxy = socks5;
            cfg.arti_dir = (!no_tor && socks5.is_none()).then(|| cli.data_dir.join("arti"));
            cfg.geo_city_mmdb = geoip_city;
            cfg.geo_asn_mmdb = geoip_asn;
            cfg.skip_geo = skip_geo;

            let (crawler, _snap) = match NetworkCrawler::new(cfg, crawler_store, Some(store)) {
                Ok(pair) => pair,
                Err(e) => {
                    error!("failed initializing NetworkCrawler: {e}");
                    std::process::exit(1);
                }
            };

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    info!("received Ctrl-C, stopping crawler...");
                    let _ = shutdown_tx.send(true);
                }
            });

            if once {
                let snap = crawler.crawl_once(&shutdown_rx).await;
                println!("reachable:      {}", snap.summary.total_reachable);
                println!("discovered:     {}", snap.summary.total_discovered);
                println!(
                    "networks:       v4={} v6={} onion={} masternodes={}",
                    snap.summary.ipv4_count,
                    snap.summary.ipv6_count,
                    snap.summary.onion_count,
                    snap.summary.masternode_reachable
                );
                if !snap.summary.countries.is_empty() {
                    println!("top_countries:");
                    for c in snap.summary.countries.iter().take(5) {
                        println!("  {:20} {} ({}%)", c.value, c.count, c.abs_percent);
                    }
                }
                if !snap.summary.user_agents.is_empty() {
                    println!("top_versions:");
                    for ua in snap.summary.user_agents.iter().take(5) {
                        println!("  {:28} {} ({}%)", ua.value, ua.count, ua.abs_percent);
                    }
                }
            } else {
                crawler.run_forever(shutdown_rx).await;
            }
        }
    }
}
