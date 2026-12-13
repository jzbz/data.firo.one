//! Parallel multi-peer P2P block downloader, merkle verifier, sequential
//! indexer bridge, and reorg reconciler.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use firo::p2p::{Inventory, NetworkMessage};
use firo::{Block, BlockHash, Network};
use firodata_db::ChainStore;
use tokio::sync::{Mutex, broadcast, mpsc, watch};
use tracing::{debug, info, warn};

use crate::SyncStatus;
use crate::error::{Result, SyncError};
use crate::live::LiveEvent;
use crate::mempool::Mempool;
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
    info!("indexed genesis block 0 ({})", genesis.block_hash());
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
    sync_blocks_to_height_with_hooks(
        store,
        candidates,
        target_height,
        cfg,
        status,
        shutdown,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn sync_blocks_to_height_with_hooks(
    store: Arc<ChainStore>,
    candidates: Vec<SocketAddr>,
    target_height: u32,
    cfg: &BlockSyncConfig,
    status: Arc<ArcSwap<SyncStatus>>,
    shutdown: watch::Receiver<bool>,
    mempool: Option<Arc<Mempool>>,
    events_tx: Option<broadcast::Sender<LiveEvent>>,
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

    // Build chunked download queue from verified headers in a single redb read transaction.
    let header_hashes = store.list_header_hashes(start_height, target_height)?;
    let mut header_iter = header_hashes.into_iter();
    let mut chunks: VecDeque<Vec<(u32, BlockHash)>> = VecDeque::new();
    let mut cur_chunk = Vec::with_capacity(cfg.chunk_size);
    for expected in start_height..=target_height {
        let Some((h, hash)) = header_iter.next() else {
            return Err(SyncError::Protocol(format!(
                "missing header at height {expected} during block sync"
            )));
        };
        if h != expected {
            return Err(SyncError::Protocol(format!(
                "missing header at height {expected} during block sync"
            )));
        }
        cur_chunk.push((h, hash));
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
    let next_needed = Arc::new(AtomicU32::new(start_height));
    let (tx, mut rx) = mpsc::channel::<(u32, Block)>(cfg.max_buffered_blocks.max(64));

    let worker_count = cfg.workers.min(candidates.len()).max(1);
    let network = store.network();
    let mut handles = Vec::with_capacity(worker_count);

    for worker_id in 0..worker_count {
        let queue = Arc::clone(&queue);
        let candidates = candidates.clone();
        let tx = tx.clone();
        let buffered_count = Arc::clone(&buffered_count);
        let next_needed = Arc::clone(&next_needed);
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
                next_needed,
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
        if height < next_height || pending.insert(height, block).is_some() {
            buffered_count.fetch_sub(1, Ordering::Relaxed);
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
            if let Some(mp) = &mempool {
                let confirmed_txids: Vec<_> = ready
                    .iter()
                    .flat_map(|(_, b)| b.transactions.iter().map(firo::Transaction::txid))
                    .collect();
                mp.evict_confirmed(&confirmed_txids);
            }
            if let Some(ev_tx) = &events_tx {
                emit_committed_blocks(ev_tx, &ready);
            }
            buffered_count.fetch_sub(batch_len, Ordering::Relaxed);
            next_needed.store(next_height, Ordering::Release);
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
            next_needed.store(next_height, Ordering::Release);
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
        if let Some(mp) = &mempool {
            let confirmed_txids: Vec<_> = tail
                .iter()
                .flat_map(|(_, b)| b.transactions.iter().map(firo::Transaction::txid))
                .collect();
            mp.evict_confirmed(&confirmed_txids);
        }
        if let Some(ev_tx) = &events_tx {
            emit_committed_blocks(ev_tx, &tail);
        }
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

fn emit_committed_blocks(events_tx: &broadcast::Sender<LiveEvent>, batch: &[(u32, Block)]) {
    if batch.len() <= 16 {
        for (height, blk) in batch {
            let _ = events_tx.send(LiveEvent::NewBlock {
                height: *height,
                hash: blk.block_hash().to_string(),
                tx_count: blk.transactions.len() as u32,
            });
        }
    } else if let Some((height, blk)) = batch.last() {
        let _ = events_tx.send(LiveEvent::NewBlock {
            height: *height,
            hash: blk.block_hash().to_string(),
            tx_count: blk.transactions.len() as u32,
        });
    }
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
    next_needed: Arc<AtomicU32>,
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

        // Backpressure ahead-of-window chunks without starving chunks containing `next_needed`.
        let chunk = loop {
            if *shutdown.borrow() {
                return;
            }
            let popped = {
                let mut q = queue.lock().await;
                if q.is_empty() {
                    return;
                }
                if buffered_count.load(Ordering::Relaxed) >= max_buffered {
                    let needed = next_needed.load(Ordering::Acquire);
                    q.iter()
                        .position(|c| c.iter().any(|&(h, _)| h <= needed))
                        .and_then(|idx| q.remove(idx))
                } else {
                    q.pop_front()
                }
            };
            if let Some(chunk) = popped {
                break chunk;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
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
                                buffered_count.fetch_sub(1, Ordering::Relaxed);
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use firo::p2p::{PeerConnection, ServiceFlags};
    use firo::primitives::block::compute_merkle_root;
    use firo::primitives::transaction::{OutPoint, TxIn, TxOut};
    use firo::{Amount, BlockHeader, HeaderPow, ScriptBuf, Transaction, TxType};
    use firodata_db::{HeaderMeta, PowEra};
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    use super::*;

    fn make_chain(count: u32) -> Vec<(u32, Block)> {
        let genesis = Block::genesis(Network::Regtest);
        let mut out = vec![(0u32, genesis)];
        for h in 1..=count {
            let prev = &out.last().unwrap().1;
            let mut sig = ScriptBuf::new();
            sig.push_int(i64::from(h));
            let cb = Transaction {
                version: 1,
                tx_type: TxType::Normal,
                inputs: vec![TxIn::new(OutPoint::NULL, sig)],
                outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
                lock_time: 0,
                extra_payload: Vec::new(),
            };
            let (mr, _) = compute_merkle_root(&[cb.txid()]);
            let blk = Block {
                header: BlockHeader {
                    version: 2,
                    prev_blockhash: prev.block_hash(),
                    merkle_root: mr,
                    time: prev.header.time + 150,
                    bits: 0x207f_ffff,
                    pow: HeaderPow::Legacy { nonce: h },
                },
                transactions: vec![cb],
            };
            out.push((h, blk));
        }
        out
    }

    async fn spawn_mock_block_peer(
        blocks: Arc<HashMap<BlockHash, Block>>,
        fail_hash_once: Option<(BlockHash, Arc<AtomicBool>)>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let blocks = Arc::clone(&blocks);
                let fail_hash_once = fail_hash_once.clone();
                tokio::spawn(async move {
                    let mut peer =
                        PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
                    // Perform inbound handshake (wait Version, reply Version + Verack).
                    let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                        return;
                    };
                    v.services = ServiceFlags::NETWORK;
                    v.nonce = v.nonce.wrapping_add(1);
                    v.start_height = 10;
                    if peer.send(&NetworkMessage::Version(v)).await.is_err()
                        || peer.send(&NetworkMessage::Verack).await.is_err()
                    {
                        return;
                    }
                    while let Ok(msg) = peer.recv().await {
                        match msg {
                            NetworkMessage::GetData(items) => {
                                if let Some((fh, ref failed_once)) = fail_hash_once
                                    && items.iter().any(|i| i.hash.to_bytes() == *fh.as_bytes())
                                    && !failed_once.swap(true, Ordering::SeqCst)
                                {
                                    // Delay so sibling worker fills max_buffered_blocks before retry.
                                    tokio::time::sleep(Duration::from_millis(200)).await;
                                    let _ = peer.send(&NetworkMessage::NotFound(items)).await;
                                    return;
                                }
                                for item in items {
                                    let bh = BlockHash::from_bytes(item.hash.to_bytes());
                                    if let Some(blk) = blocks.get(&bh)
                                        && peer
                                            .send(&NetworkMessage::Block(blk.clone()))
                                            .await
                                            .is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                            NetworkMessage::Ping(n)
                                if peer.send(&NetworkMessage::Pong(n)).await.is_err() =>
                            {
                                return;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn sync_blocks_does_not_deadlock_when_early_chunk_retries_at_buffer_cap() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let chain = make_chain(4);
        let headers: Vec<(u32, HeaderMeta)> = chain
            .iter()
            .map(|(h, b)| {
                (
                    *h,
                    HeaderMeta {
                        hash: *b.block_hash().as_bytes(),
                        prev_hash: *b.header.prev_blockhash.as_bytes(),
                        merkle_root: *b.header.merkle_root.as_bytes(),
                        version: b.header.version,
                        time: b.header.time,
                        bits: b.header.bits,
                        pow_era: PowEra::Legacy,
                        chain_work: [0u8; 32],
                        pow_verified: true,
                    },
                )
            })
            .collect();
        store.put_headers_batch(&headers).unwrap();

        let block_map: Arc<HashMap<BlockHash, Block>> = Arc::new(
            chain
                .iter()
                .map(|(_, b)| (b.block_hash(), b.clone()))
                .collect(),
        );
        let h1_hash = chain[1].1.block_hash();
        let fail_once = Arc::new(AtomicBool::new(false));
        let peer0 = spawn_mock_block_peer(
            Arc::clone(&block_map),
            Some((h1_hash, Arc::clone(&fail_once))),
        )
        .await;
        let peer1 = spawn_mock_block_peer(Arc::clone(&block_map), Some((h1_hash, fail_once))).await;

        let cfg = BlockSyncConfig {
            workers: 2,
            chunk_size: 1,
            ibd_batch_size: 4,
            max_buffered_blocks: 2,
            peer_timeout: Duration::from_secs(2),
        };
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus::default()));
        let (stop_tx, stop_rx) = watch::channel(false);

        let res = tokio::time::timeout(
            Duration::from_secs(3),
            sync_blocks_to_height(
                Arc::clone(&store),
                vec![peer0, peer1],
                4,
                &cfg,
                status,
                stop_rx,
            ),
        )
        .await;
        let _ = stop_tx.send(true);

        let indexed = res
            .expect(
                "sync_blocks_to_height deadlocked when buffer cap filled ahead of retried chunk",
            )
            .expect("sync_blocks_to_height should succeed");
        assert_eq!(indexed, 4);
        assert_eq!(store.chain_summary().unwrap().indexed_height, Some(4));
    }
}
