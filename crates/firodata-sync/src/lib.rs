//! Pure-Rust Firo P2P sync engine (headers, FiroPoW, parallel blocks, reorgs, and Evo MN list).

pub mod blocks;
pub mod checkpoints;
pub mod error;
pub mod headers;
pub mod live;
pub mod mempool;
pub mod peer_pool;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use firo::evo::{CbTx, SimplifiedMnList};
use firo::p2p::{NetworkMessage, PeerConnection};
use firo::primitives::encoding::deserialize;
use firo::{BlockHash, Network};
use firodata_db::ChainStore;
use serde::Serialize;
use tokio::sync::watch;
use tracing::{info, warn};

pub use blocks::{BlockSyncConfig, ensure_genesis_block, reconcile_reorg, sync_blocks_to_height};
pub use checkpoints::{
    Checkpoint, MAINNET_CHECKPOINTS, add_u256_be, block_work_from_bits, checkpoints_for,
    last_checkpoint_height, verify_checkpoint,
};
pub use error::{Result, SyncError};
pub use headers::{HeaderSyncReport, PowVerifier, ensure_genesis_header, sync_headers_from_peer};
pub use live::{
    LiveEvent, TxBroadcaster, run_live_peer, verify_clsig_against_store,
    verify_islock_against_store,
};
pub use mempool::{Mempool, MempoolEntry, MempoolSnapshot, MempoolSummary};
pub use peer_pool::{ConnectedPeerInfo, connect_best_full_node, connect_peer, discover_candidates};

/// Live status snapshot exposed lock-free to the web/API layer and CLI.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncStatus {
    /// Target network name (`main`, `test`, `dev`, `regtest`).
    pub network: String,
    /// Highest synced header height.
    pub header_height: u32,
    /// Highest fully indexed block height.
    pub indexed_height: u32,
    /// Whether IBD / catch-up syncing is still in progress.
    pub syncing: bool,
    /// Number of candidate peers discovered.
    pub candidate_peers: usize,
    /// Active primary sync peer address (if connected).
    pub primary_peer: Option<String>,
    /// Verified masternode count (valid / total).
    pub mn_valid: u32,
    /// Total masternodes in the verified deterministic list.
    pub mn_total: u32,
}

/// Top-level configuration for [`SyncEngine`].
#[derive(Debug, Clone)]
pub struct SyncConfig {
    /// Target Firo network.
    pub network: Network,
    /// Optional explicit peer addresses to connect to ahead of DNS seeds.
    pub connect_peers: Vec<SocketAddr>,
    /// Block download / batching configuration.
    pub blocks: BlockSyncConfig,
    /// Optional ceiling on blocks to index (`None` = sync all the way to tip).
    pub max_height: Option<u32>,
    /// If `true`, sync headers only (useful for fast smoke checks).
    pub headers_only: bool,
    /// Interval between tip-follow polls once caught up.
    pub poll_interval: Duration,
}

impl SyncConfig {
    /// Creates a sensible default configuration for `network`.
    pub fn for_network(network: Network) -> Self {
        Self {
            network,
            connect_peers: Vec::new(),
            blocks: BlockSyncConfig::default(),
            max_height: None,
            headers_only: false,
            poll_interval: Duration::from_secs(15),
        }
    }
}

/// Orchestrates header sync, parallel block indexing, Evo masternode sync, and tip following.
pub struct SyncEngine {
    store: Arc<ChainStore>,
    cfg: SyncConfig,
    status: Arc<ArcSwap<SyncStatus>>,
    pow_verifier: Arc<PowVerifier>,
}

impl SyncEngine {
    /// Creates a new [`SyncEngine`] sharing `store` and returning a lock-free [`SyncStatus`] handle.
    pub fn new(store: Arc<ChainStore>, cfg: SyncConfig) -> (Self, Arc<ArcSwap<SyncStatus>>) {
        let initial = store.chain_summary().unwrap_or_default();
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus {
            network: cfg.network.network_id().to_string(),
            header_height: initial.header_height.unwrap_or(0),
            indexed_height: initial.indexed_height.unwrap_or(0),
            syncing: true,
            candidate_peers: 0,
            primary_peer: None,
            mn_valid: initial.mn_valid,
            mn_total: initial.mn_total,
        }));
        let engine = Self {
            store,
            cfg,
            status: Arc::clone(&status),
            pow_verifier: Arc::new(PowVerifier::new()),
        };
        (engine, status)
    }

    /// Executes a single sync cycle (discover peers -> sync headers -> sync blocks -> sync MN list).
    pub async fn sync_once(&self, shutdown: &watch::Receiver<bool>) -> Result<SyncStatus> {
        let mut candidates =
            discover_candidates(self.cfg.network, &self.cfg.connect_peers, 64).await;
        if candidates.is_empty() {
            return Err(SyncError::NoPeers);
        }

        let start_h = self.store.chain_summary()?.header_height.unwrap_or(0);
        let (mut primary, peer_info) = connect_best_full_node(
            &candidates,
            self.cfg.network,
            start_h,
            self.cfg.blocks.peer_timeout,
        )
        .await?;

        self.update_status(|s| {
            s.candidate_peers = candidates.len();
            s.primary_peer = Some(peer_info.addr.to_string());
        });

        let verify_pow_from = last_checkpoint_height(self.cfg.network);
        let max_new_headers = self.cfg.max_height.map(|cap| cap.saturating_sub(start_h));
        let hdr_report = sync_headers_from_peer(
            &self.store,
            &mut primary,
            &self.pow_verifier,
            verify_pow_from,
            max_new_headers,
            shutdown,
        )
        .await?;

        // Fold newly harvested clearnet peers into the download candidate list.
        for addr in hdr_report.discovered_peers {
            if !candidates.contains(&addr) && candidates.len() < 128 {
                candidates.push(addr);
            }
        }

        self.update_status(|s| {
            s.header_height = hdr_report.tip_height;
            s.candidate_peers = candidates.len();
        });

        if !self.cfg.headers_only && !*shutdown.borrow() {
            let target = self
                .cfg
                .max_height
                .map_or(hdr_report.tip_height, |cap| cap.min(hdr_report.tip_height));

            sync_blocks_to_height(
                Arc::clone(&self.store),
                candidates,
                target,
                &self.cfg.blocks,
                Arc::clone(&self.status),
                shutdown.clone(),
            )
            .await?;

            // Once caught up to a modern Evo height, refresh the Deterministic Masternode List.
            if !*shutdown.borrow()
                && let Some(tip_h) = self.store.chain_summary()?.indexed_height
                && tip_h >= self.cfg.network.params().progpow_start_block
            {
                if let Err(e) = sync_masternode_list(&self.store, &mut primary, tip_h).await {
                    warn!("masternode list refresh at height {tip_h} skipped: {e}");
                } else if let Ok(sum) = self.store.chain_summary() {
                    self.update_status(|s| {
                        s.mn_total = sum.mn_total;
                        s.mn_valid = sum.mn_valid;
                    });
                }
            }
        }

        let summary = self.store.chain_summary()?;
        self.update_status(|s| {
            s.header_height = summary.header_height.unwrap_or(0);
            s.indexed_height = summary.indexed_height.unwrap_or(0);
            s.syncing = s.indexed_height < s.header_height && !self.cfg.headers_only;
        });

        Ok((**self.status.load()).clone())
    }

    /// Runs continuously until `shutdown` transitions to `true`.
    pub async fn run_forever(&self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            match self.sync_once(&shutdown).await {
                Ok(snap) => {
                    info!(
                        "sync cycle complete: headers={} indexed={} mns={}/{}",
                        snap.header_height, snap.indexed_height, snap.mn_valid, snap.mn_total
                    );
                }
                Err(e) => {
                    warn!("sync cycle error: {e}; retrying after backoff");
                }
            }

            tokio::select! {
                () = tokio::time::sleep(self.cfg.poll_interval) => {}
                _ = shutdown.changed() => {}
            }
        }
    }

    fn update_status(&self, f: impl FnOnce(&mut SyncStatus)) {
        let mut next = (**self.status.load()).clone();
        f(&mut next);
        self.status.store(Arc::new(next));
    }
}

/// Fetches and cryptographically verifies the full Deterministic Masternode List
/// and active LLMQ quorums at `target_height` via DIP4 `getmnlistd` -> `mnlistdiff`.
pub async fn sync_masternode_list(
    store: &ChainStore,
    peer: &mut PeerConnection,
    target_height: u32,
) -> Result<()> {
    let block_meta = store.get_block_meta(target_height)?.ok_or_else(|| {
        SyncError::Protocol(format!("missing indexed block at height {target_height}"))
    })?;
    let genesis_hash = store.network().params().genesis_hash;
    let target_hash = BlockHash::from_bytes(block_meta.hash);

    peer.request_mnlist_diff(genesis_hash, target_hash).await?;
    let diff = loop {
        match peer.recv().await? {
            NetworkMessage::MnListDiff(d) => break d,
            NetworkMessage::Ping(n) => peer.send(&NetworkMessage::Pong(n)).await?,
            _ => {}
        }
    };

    if diff.block_hash != target_hash {
        return Err(SyncError::Protocol(format!(
            "mnlistdiff block_hash mismatch: expected {target_hash}, got {}",
            diff.block_hash
        )));
    }

    let (pmt_root, pmt_matches) = diff.cb_tx_merkle_tree.extract_matches()?;
    if *pmt_root.as_bytes() != block_meta.merkle_root
        || pmt_matches.len() != 1
        || pmt_matches[0].as_bytes() != diff.cb_tx.txid().as_bytes()
    {
        return Err(SyncError::Protocol(
            "mnlistdiff partial merkle tree proof did not verify against block merkle root".into(),
        ));
    }

    let cbtx: CbTx = deserialize(&diff.cb_tx.extra_payload)
        .map_err(|e| SyncError::Protocol(format!("failed decoding CbTx: {e}")))?;
    let mn_list = SimplifiedMnList::new(BlockHash::ZERO).apply_diff(&diff)?;
    let (mn_root, mutated) = mn_list.calc_merkle_root();
    if mutated || mn_root != cbtx.merkle_root_mn_list {
        return Err(SyncError::Protocol(
            "computed MN list merkle root did not match CbTx.merkle_root_mn_list".into(),
        ));
    }

    store.update_masternodes(target_height, &mn_list, &diff.new_quorums)?;
    info!(
        "verified and persisted {} masternodes and {} LLMQ quorums at height {target_height}",
        mn_list.len(),
        diff.new_quorums.len()
    );
    Ok(())
}
