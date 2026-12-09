//! Live P2P event stream: mempool announcements, ChainLock (`clsig`) &
//! InstantSend (`islock`) verification, and raw transaction broadcasting.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use firo::crypto::bls::{BlsPublicKey, BlsScheme};
use firo::evo::{ChainLockSig, LlmqType};
use firo::p2p::{InvType, Inventory, NetworkMessage};
use firo::{BlockHash, Network, Transaction, Txid};
use firodata_db::ChainStore;
use serde::Serialize;
use tokio::sync::{broadcast, watch};
use tracing::{debug, info, warn};

use crate::mempool::{Mempool, MempoolSummary};
use crate::peer_pool::connect_peer;

/// Real-time events pushed to WebSocket subscribers (`/ws`) and internal coordinators.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveEvent {
    /// A new block was indexed onto the main chain.
    NewBlock {
        /// Block height.
        height: u32,
        /// Block hash hex.
        hash: String,
        /// Number of transactions.
        tx_count: u32,
    },
    /// A new unconfirmed transaction entered the mempool.
    MempoolTx(MempoolSummary),
    /// A ChainLock signature (`clsig`) arrived for a block.
    ChainLock {
        /// Locked block height.
        height: u32,
        /// Locked block hash hex.
        hash: String,
        /// Whether the BLS12-381 signature verified against a synced `LLMQ_400_60` quorum.
        verified: bool,
    },
    /// An InstantSend lock (`islock`) arrived for a transaction.
    InstantSendLock {
        /// Locked transaction ID hex.
        txid: String,
    },
}

/// Coordinates user-submitted raw transaction broadcasts across connected live P2P peers.
pub struct TxBroadcaster {
    pending: RwLock<HashMap<Txid, Transaction>>,
    announce_tx: broadcast::Sender<Txid>,
}

impl Default for TxBroadcaster {
    fn default() -> Self {
        Self::new()
    }
}

impl TxBroadcaster {
    /// Creates a new [`TxBroadcaster`].
    pub fn new() -> Self {
        let (announce_tx, _) = broadcast::channel(128);
        Self {
            pending: RwLock::new(HashMap::new()),
            announce_tx,
        }
    }

    /// Queues `tx` for P2P announcement (`inv`) to all connected live peers and returns its [`Txid`].
    pub fn queue_broadcast(&self, tx: Transaction) -> Txid {
        let txid = tx.txid();
        if let Ok(mut guard) = self.pending.write() {
            if guard.len() > 256 {
                guard.clear();
            }
            guard.insert(txid, tx);
        }
        let _ = self.announce_tx.send(txid);
        txid
    }

    /// Looks up a queued broadcast transaction when a peer responds with `getdata`.
    pub fn get_queued(&self, txid: &Txid) -> Option<Transaction> {
        self.pending.read().ok().and_then(|g| g.get(txid).cloned())
    }

    /// Subscribes a live peer task to broadcast announcements.
    pub fn subscribe(&self) -> broadcast::Receiver<Txid> {
        self.announce_tx.subscribe()
    }
}

/// Verifies a [`ChainLockSig`] against the synced `LLMQ_400_60` quorums stored in `store`.
pub fn verify_clsig_against_store(clsig: &ChainLockSig, store: &ChainStore) -> bool {
    let Ok(quorums) = store.list_quorums() else {
        return false;
    };
    let llmq_type = match store.network() {
        Network::Mainnet => LlmqType::Llmq400_60,
        Network::Testnet => LlmqType::Llmq10_70,
        Network::Devnet | Network::Regtest => LlmqType::Llmq5_60,
    };
    for q in quorums {
        if q.llmq_type != llmq_type.to_u8() || q.quorum_pubkey.len() != 48 {
            continue;
        }
        let Ok(pk_bytes): std::result::Result<[u8; 48], _> = q.quorum_pubkey.try_into() else {
            continue;
        };
        let q_hash = BlockHash::from_bytes(q.quorum_hash);
        // Try both Legacy and Basic schemes (Firo uses Legacy on older activations, Basic after HF).
        for scheme in [BlsScheme::Legacy, BlsScheme::Basic] {
            if let Ok(pk) = BlsPublicKey::from_bytes(&pk_bytes, scheme)
                && clsig
                    .verify(llmq_type, &q_hash, &pk, scheme)
                    .unwrap_or(false)
            {
                return true;
            }
        }
    }
    false
}

/// Runs a long-lived P2P listener on `addr` that ingests mempool `inv`/`tx`, `clsig`,
/// `islock`, and serves queued user broadcasts until `shutdown` triggers.
pub async fn run_live_peer(
    addr: SocketAddr,
    store: Arc<ChainStore>,
    mempool: Arc<Mempool>,
    broadcaster: Arc<TxBroadcaster>,
    events_tx: broadcast::Sender<LiveEvent>,
    tip_notify: watch::Sender<u64>,
    mut shutdown: watch::Receiver<bool>,
) {
    let network = store.network();
    let mut bcast_rx = broadcaster.subscribe();
    let mut backoff = Duration::from_secs(2);

    while !*shutdown.borrow() {
        let tip_h = store
            .chain_summary()
            .ok()
            .and_then(|s| s.indexed_height)
            .unwrap_or(0);

        let Ok((mut peer, info)) =
            connect_peer(addr, network, tip_h, Duration::from_secs(15)).await
        else {
            tokio::select! {
                () = tokio::time::sleep(backoff) => {}
                _ = shutdown.changed() => break,
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
            continue;
        };

        backoff = Duration::from_secs(2);
        info!(
            "live stream connected to {addr} ({}, bloom={})",
            info.user_agent,
            info.supports_bloom()
        );

        // Only send `mempool` if the peer advertises NODE_BLOOM (`firod` disconnects otherwise).
        if info.supports_bloom()
            && let Err(e) = peer.request_mempool().await
        {
            warn!("live peer {addr} mempool request failed: {e}");
            continue;
        }

        // Use a short read timeout so we can multiplex broadcast announcements and shutdown cleanly.
        peer.set_timeout(Duration::from_secs(3));
        let mut ping_nonce: u64 = 1;
        let mut ticks_since_ping = 0u32;

        while !*shutdown.borrow() {
            // Drain any pending user tx broadcast announcements first.
            while let Ok(txid) = bcast_rx.try_recv() {
                if let Err(e) = peer
                    .send(&NetworkMessage::Inv(vec![Inventory::tx(txid)]))
                    .await
                {
                    warn!("live peer {addr} failed announcing broadcast tx {txid}: {e}");
                    break;
                }
            }

            match peer.recv().await {
                Ok(NetworkMessage::Ping(n)) => {
                    if peer.send(&NetworkMessage::Pong(n)).await.is_err() {
                        break;
                    }
                }
                Ok(NetworkMessage::Inv(items)) => {
                    let mut to_fetch = Vec::new();
                    let mut saw_block = false;
                    for item in items {
                        match item.inv_type {
                            InvType::Tx | InvType::WitnessTx | InvType::DandelionTx => {
                                let txid = Txid::from_bytes(item.hash.to_bytes());
                                if !mempool.contains(&txid)
                                    && store.get_tx_loc(&txid).ok().flatten().is_none()
                                {
                                    to_fetch.push(item);
                                }
                            }
                            InvType::ChainLockSig | InvType::InstantSendLock => {
                                to_fetch.push(item);
                            }
                            InvType::Block | InvType::WitnessBlock => {
                                saw_block = true;
                            }
                            _ => {}
                        }
                    }
                    if saw_block {
                        tip_notify.send_modify(|v| *v = v.wrapping_add(1));
                    }
                    if !to_fetch.is_empty() && peer.request_data(to_fetch).await.is_err() {
                        break;
                    }
                }
                Ok(NetworkMessage::Headers(h)) if !h.headers.is_empty() => {
                    tip_notify.send_modify(|v| *v = v.wrapping_add(1));
                }
                Ok(NetworkMessage::Tx(tx) | NetworkMessage::DandelionTx(tx)) => {
                    if let Some(summary) = mempool.insert_tx(tx, &store) {
                        let _ = events_tx.send(LiveEvent::MempoolTx(summary));
                    }
                }
                Ok(NetworkMessage::ChainLockSig(clsig)) => {
                    if let Ok(height) = u32::try_from(clsig.height) {
                        let verified = verify_clsig_against_store(&clsig, &store);
                        if verified {
                            let _ = store.mark_chainlocked(height);
                        }
                        debug!(
                            "received clsig height={height} hash={} verified={verified}",
                            clsig.block_hash
                        );
                        let _ = events_tx.send(LiveEvent::ChainLock {
                            height,
                            hash: clsig.block_hash.to_string(),
                            verified,
                        });
                    }
                }
                Ok(NetworkMessage::InstantSendLock(islock)) => {
                    let txid = islock.txid;
                    let _ = mempool.mark_islock(txid);
                    let _ = store.mark_tx_islocked(&txid);
                    let _ = events_tx.send(LiveEvent::InstantSendLock {
                        txid: txid.to_string(),
                    });
                }
                Ok(NetworkMessage::GetData(items)) => {
                    for item in items {
                        if matches!(item.inv_type, InvType::Tx | InvType::WitnessTx) {
                            let txid = Txid::from_bytes(item.hash.to_bytes());
                            if let Some(tx) = broadcaster.get_queued(&txid)
                                && peer.send(&NetworkMessage::Tx(tx)).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
                Ok(NetworkMessage::Reject(r)) => {
                    warn!(
                        "live peer {addr} sent reject for {} ({}): {}",
                        r.message, r.code, r.reason
                    );
                }
                Ok(_) => {}
                Err(firo::p2p::P2pError::Timeout) => {
                    ticks_since_ping += 1;
                    if ticks_since_ping >= 20 {
                        ticks_since_ping = 0;
                        ping_nonce = ping_nonce.wrapping_add(1);
                        if peer.send(&NetworkMessage::Ping(ping_nonce)).await.is_err() {
                            break;
                        }
                    }
                }
                Err(e) => {
                    debug!("live peer {addr} disconnected: {e}");
                    break;
                }
            }
        }
    }
}
