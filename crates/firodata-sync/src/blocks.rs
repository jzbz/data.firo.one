//! Parallel multi-peer P2P block downloader, merkle verifier, sequential
//! indexer bridge, and reorg reconciler.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use firo::p2p::{Inventory, NetworkMessage};
use firo::{Block, BlockHash, Network};
use firodata_db::ChainStore;
use tokio::sync::{Mutex, mpsc, watch};
use tracing::{debug, info, warn};

use crate::SyncStatus;
use crate::error::{Result, SyncError};
use crate::peer_pool::connect_peer;

/// Tuning parameters for parallel block downloading and batch indexing.
#[derive(Debug, Clone)]
pub struct BlockSyncConfig {
    /// Number of concurrent P2P block-download worker tasks.
    pub workers: usize,
    /// Number of blocks requested per `getdata` message.
    pub chunk_size: usize,
    /// Number of contiguous blocks committed per `redb` transaction during IBD.
    pub ibd_batch_size: usize,
    /// Maximum out-of-order verified blocks buffered in memory ahead of the indexer.
    pub max_buffered_blocks: usize,
    /// Per-operation peer I/O timeout.
    pub peer_timeout: Duration,
}

impl Default for BlockSyncConfig {
    fn default() -> Self {
        Self {
            workers: 6,
            // Matches Firo Core's MAX_BLOCKS_IN_TRANSIT_PER_PEER (16); larger getdata
            // block batches cause mainnet peers to drop the connection.
            chunk_size: 16,
            ibd_batch_size: 512,
            max_buffered_blocks: 512,
            peer_timeout: Duration::from_secs(20),
        }
    }
}

/// Ensures genesis block (height `0`) is indexed if `chain.redb` has no blocks yet.
pub fn ensure_genesis_block(store: &ChainStore) -> Result<()> {
    let summary = store.chain_summary()?;
    if summary.indexed_height.is_some() {
        return Ok(());
    }
    let genesis = Block::genesis(store.network());
    store.connect_blocks_batch(&[(0, &genesis)])?;
    info!(
        "indexed genesis block 0 ({})",
        genesis.block_hash()
    );
    Ok(())
}

/// Reconciles the indexed chain against the verified header chain, rolling back
/// via `undo_log` if a reorg moved the canonical header tip onto a different branch.
pub fn reconcile_reorg(store: &ChainStore) -> Result<Option<u32>> {
    let summary = store.chain_summary()?;
    let (Some(indexed_h), Some(header_h)) = (summary.indexed_height, summary.header_height) else {
        return Ok(None);
    };

    let check_h = indexed_h.min(header_h);
    let indexed_matches = match (store.get_block_meta(check_h)?, store.get_header(check_h)?) {
        (Some(b), Some(h)) => b.hash == h.hash,
        _ => false,
    };
    if indexed_h <= header_h && indexed_matches {
        return Ok(None);
    }

    // Walk backwards to locate the highest common ancestor between indexed blocks and headers.
    let mut ancestor = check_h;
    loop {
        if let (Some(b), Some(h)) = (store.get_block_meta(ancestor)?, store.get_header(ancestor)?)
            && b.hash == h.hash
        {
            break;
        }
        if ancestor == 0 {
            return Err(SyncError::Protocol(
                "genesis block hash mismatch between indexed blocks and headers".into(),
            ));
        }
        ancestor -= 1;
    }

    warn!(
        "reorg detected: rolling back indexed chain from height {indexed_h} to common ancestor {ancestor}"
    );
    store.rollback_to_height(ancestor)?;
    Ok(Some(ancestor))
}

/// Downloads and sequentially indexes blocks up to `target_height` using parallel
/// P2P workers, updating `status` on every committed batch.
pub async fn sync_blocks_to_height(
    store: Arc<ChainStore>,
    candidates: Vec<SocketAddr>,
    target_height: u32,
    cfg: &BlockSyncConfig,
    status: Arc<ArcSwap<SyncStatus>>,
    shutdown: watch::Receiver<bool>,
) -> Result<u32> {
    ensure_genesis_block(&store)?;
    let _ = reconcile_reorg(&store)?;

    let summary = store.chain_summary()?;
    let start_height = summary.indexed_height.map_or(0, |h| h + 1);
    if start_height > target_height {
        return Ok(0);
    }
    if candidates.is_empty() {
        return Err(SyncError::NoPeers);
    }

    // Build chunked download queue from verified headers.
    let mut chunks: VecDeque<Vec<(u32, BlockHash)>> = VecDeque::new();
    let mut cur_chunk = Vec::with_capacity(cfg.chunk_size);
    for h in start_height..=target_height {
        let hdr = store.get_header(h)?.ok_or_else(|| {
            SyncError::Protocol(format!("missing header at height {h} during block sync"))
        })?;
        cur_chunk.push((h, BlockHash::from_bytes(hdr.hash)));
        if cur_chunk.len() >= cfg.chunk_size {
            chunks.push_back(std::mem::take(&mut cur_chunk));
            cur_chunk = Vec::with_capacity(cfg.chunk_size);
        }
    }
    if !cur_chunk.is_empty() {
        chunks.push_back(cur_chunk);
    }

    let total_needed = target_height - start_height + 1;
    let total_chunks = chunks.len();
    info!(
        "downloading {total_needed} blocks ({start_height}..={target_height}) across {} workers ({total_chunks} chunks)",
        cfg.workers.min(candidates.len()).max(1)
    );

    let queue = Arc::new(Mutex::new(chunks));
    let buffered_count = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::channel::<(u32, Block)>(cfg.max_buffered_blocks.max(64));

    let worker_count = cfg.workers.min(candidates.len()).max(1);
    let network = store.network();
    let mut handles = Vec::with_capacity(worker_count);

    for worker_id in 0..worker_count {
        let queue = Arc::clone(&queue);
        let candidates = candidates.clone();
        let tx = tx.clone();
        let buffered_count = Arc::clone(&buffered_count);
        let shutdown = shutdown.clone();
        let peer_timeout = cfg.peer_timeout;
        let max_buffered = cfg.max_buffered_blocks;

        handles.push(tokio::spawn(async move {
            download_worker(
                worker_id,
                network,
                candidates,
                queue,
                tx,
                buffered_count,
                max_buffered,
                peer_timeout,
                shutdown,
            )
            .await;
        }));
    }
    drop(tx);

    // Sequential indexer loop: reorder incoming blocks and commit contiguous batches.
    let mut next_height = start_height;
    let mut pending: BTreeMap<u32, Block> = BTreeMap::new();
    let mut indexed_count = 0u32;
    let started = Instant::now();

    while let Some((height, block)) = rx.recv().await {
        if *shutdown.borrow() {
            break;
        }
        if height >= next_height {
            pending.insert(height, block);
        }

        // Flush contiguous blocks whenever we have enough for a batch or reached the target.
        let mut ready: Vec<(u32, Block)> = Vec::new();
        while let Some(blk) = pending.remove(&next_height) {
            ready.push((next_height, blk));
            next_height += 1;
            if ready.len() >= cfg.ibd_batch_size {
                break;
            }
        }

        let should_commit = !ready.is_empty()
            && (ready.len() >= cfg.ibd_batch_size
                || next_height > target_height
                || target_height.saturating_sub(next_height) < 16);

        if should_commit {
            let batch_len = ready.len();
            let refs: Vec<(u32, &Block)> = ready.iter().map(|(h, b)| (*h, b)).collect();
            let new_summary = store.connect_blocks_batch(&refs)?;
            buffered_count.fetch_sub(batch_len, Ordering::Relaxed);
            indexed_count = indexed_count.saturating_add(batch_len as u32);

            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            let bps = f64::from(indexed_count) / elapsed;
            info!(
                "indexed block {}/{} ({:.1} blk/s, total_txs={})",
                new_summary.indexed_height.unwrap_or(0),
                target_height,
                bps,
                new_summary.total_txs
            );

            let mut snap = (**status.load()).clone();
            snap.indexed_height = new_summary.indexed_height.unwrap_or(0);
            snap.header_height = new_summary.header_height.unwrap_or(0);
            snap.syncing = snap.indexed_height < snap.header_height;
            status.store(Arc::new(snap));
        } else if !ready.is_empty() {
            // Put back into `pending` until a full batch accumulates.
            for (h, b) in ready.into_iter().rev() {
                next_height -= 1;
                pending.insert(h, b);
            }
        }

        if next_height > target_height {
            break;
        }
    }

    // Flush any tail blocks left in `pending` if the loop exited cleanly.
    let mut tail: Vec<(u32, Block)> = Vec::new();
    while let Some(blk) = pending.remove(&next_height) {
        tail.push((next_height, blk));
        next_height += 1;
    }
    if !tail.is_empty() {
        let batch_len = tail.len();
        let refs: Vec<(u32, &Block)> = tail.iter().map(|(h, b)| (*h, b)).collect();
        let new_summary = store.connect_blocks_batch(&refs)?;
        buffered_count.fetch_sub(batch_len, Ordering::Relaxed);
        indexed_count = indexed_count.saturating_add(batch_len as u32);

        let mut snap = (**status.load()).clone();
        snap.indexed_height = new_summary.indexed_height.unwrap_or(0);
        snap.header_height = new_summary.header_height.unwrap_or(0);
        snap.syncing = snap.indexed_height < snap.header_height;
        status.store(Arc::new(snap));
    }

    for h in handles {
        let _ = h.await;
    }

    Ok(indexed_count)
}

type BlockChunk = Vec<(u32, BlockHash)>;
type ChunkQueue = Arc<Mutex<VecDeque<BlockChunk>>>;

#[allow(clippy::too_many_arguments)]
async fn download_worker(
    worker_id: usize,
    network: Network,
    candidates: Vec<SocketAddr>,
    queue: ChunkQueue,
    tx: mpsc::Sender<(u32, Block)>,
    buffered_count: Arc<AtomicUsize>,
    max_buffered: usize,
    peer_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) {
    let mut peer_idx = worker_id % candidates.len();
    let mut conn = None;

    loop {
        if *shutdown.borrow() {
            break;
        }

        // Backpressure so out-of-order workers do not blow up memory.
        while buffered_count.load(Ordering::Relaxed) >= max_buffered {
            if *shutdown.borrow() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let chunk = {
            let mut q = queue.lock().await;
            q.pop_front()
        };
        let Some(chunk) = chunk else {
            break;
        };

        // Ensure we have an active full-node connection, rotating across candidates on error.
        if conn.is_none() {
            let mut attempts = 0usize;
            while attempts < candidates.len() && !*shutdown.borrow() {
                let addr = candidates[peer_idx % candidates.len()];
                peer_idx = peer_idx.wrapping_add(1);
                attempts += 1;
                match connect_peer(addr, network, 0, peer_timeout).await {
                    Ok((c, info)) if info.is_full_node() => {
                        debug!("worker {worker_id} connected to {addr}");
                        conn = Some((addr, c));
                        break;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        debug!("worker {worker_id} failed dialing {addr}: {e}");
                    }
                }
            }
        }

        let Some((peer_addr, ref mut peer)) = conn else {
            // Re-queue chunk and back off briefly if no peer was reachable.
            queue.lock().await.push_front(chunk);
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        };

        let mut remaining: HashMap<BlockHash, u32> =
            chunk.iter().map(|&(h, hash)| (hash, h)).collect();
        let inv: Vec<Inventory> = chunk.iter().map(|&(_, h)| Inventory::block(h)).collect();

        let fetch_ok = async {
            peer.request_data(inv).await?;
            let chunk_deadline = Instant::now() + peer_timeout * 3;
            while !remaining.is_empty() && Instant::now() < chunk_deadline {
                if *shutdown.borrow() {
                    return Ok::<(), SyncError>(());
                }
                match peer.recv().await? {
                    NetworkMessage::Block(blk) => {
                        let got_hash = blk.block_hash();
                        if let Some(height) = remaining.remove(&got_hash) {
                            let (merkle, mutated) = blk.compute_merkle_root();
                            if mutated || merkle != blk.header.merkle_root {
                                return Err(SyncError::InvalidMerkleRoot { height });
                            }
                            buffered_count.fetch_add(1, Ordering::Relaxed);
                            if tx.send((height, blk)).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                    NetworkMessage::Ping(n) => {
                        peer.send(&NetworkMessage::Pong(n)).await?;
                    }
                    NetworkMessage::NotFound(items) if !items.is_empty() => {
                        return Err(SyncError::Protocol(format!(
                            "peer {peer_addr} returned notfound for {} blocks",
                            items.len()
                        )));
                    }
                    _ => {}
                }
            }
            if !remaining.is_empty() {
                return Err(SyncError::Protocol(format!(
                    "peer {peer_addr} timed out with {} blocks remaining in chunk",
                    remaining.len()
                )));
            }
            Ok(())
        }
        .await;

        if let Err(e) = fetch_ok {
            warn!("worker {worker_id} ({peer_addr}) chunk error: {e}; rotating peer");
            conn = None;
            if !remaining.is_empty() {
                let mut requeue: Vec<(u32, BlockHash)> =
                    remaining.into_iter().map(|(hash, h)| (h, hash)).collect();
                requeue.sort_unstable_by_key(|&(h, _)| h);
                queue.lock().await.push_front(requeue);
            }
        }
    }
}
