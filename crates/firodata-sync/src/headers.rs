//! Header-first P2P sync, checkpoint validation, chainwork comparison, and
//! cached FiroPoW header verification.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use firo::p2p::{AddrV2, MAX_HEADERS_RESULTS, NetworkMessage, PeerConnection};
use firo::pow::{EpochContext, clamped_epoch_number, verify_header};
use firo::{Block, BlockHash, BlockHeader, HeaderPow, Network};
use firodata_db::{ChainStore, HeaderMeta, PowEra};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::checkpoints::{
    add_u256_be, block_work_from_bits, highest_checkpoint_at_or_below, is_checkpoint_height,
    next_checkpoint_above, verify_checkpoint,
};
use crate::error::{Result, SyncError};

/// Maximum number of clearnet peers harvested into [`HeaderSyncReport::discovered_peers`].
const MAX_DISCOVERED_PEERS: usize = 256;
/// Overall wall-clock deadline while waiting for a single `Headers` reply.
const HEADER_REPLY_DEADLINE: Duration = Duration::from_secs(60);
/// Maximum non-`Headers` frames tolerated while waiting for a single `Headers` reply.
const MAX_NON_MATCHING_FRAMES: usize = 256;
/// Maximum unverified pre-checkpoint headers buffered in memory awaiting the next checkpoint
/// (largest Mainnet pre-ProgPoW gap is `121_378..=341_100` = 219,722 headers).
const MAX_UNANCHORED_BUFFER_HEADERS: usize = 250_000;

/// Caches up to two FiroPoW [`EpochContext`]s so repeated header verification
/// in the clamped mainnet epoch (`650`) runs in ~1 ms per header.
#[derive(Default)]
pub struct PowVerifier {
    cache: Mutex<HashMap<u32, Arc<EpochContext>>>,
}

impl PowVerifier {
    /// Creates an empty verifier cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Verifies a FiroPoW header if it uses [`HeaderPow::ProgPow`]; returns `Ok(true)` if
    /// FiroPoW was verified or `Ok(false)` for pre-FiroPoW eras.
    pub fn verify_header(&self, header: &BlockHeader, network: Network) -> Result<bool> {
        let HeaderPow::ProgPow { height, .. } = header.pow else {
            return Ok(false);
        };
        let epoch = clamped_epoch_number(height, network);
        let ctx = {
            let mut guard = self
                .cache
                .lock()
                .map_err(|_| SyncError::Protocol("PowVerifier mutex poisoned".into()))?;
            if let Some(existing) = guard.get(&epoch) {
                Arc::clone(existing)
            } else {
                if guard.len() >= 2 {
                    guard.clear();
                }
                info!("building FiroPoW EpochContext for epoch {epoch} (height {height})");
                let built = Arc::new(EpochContext::new(epoch));
                guard.insert(epoch, Arc::clone(&built));
                built
            }
        };
        verify_header(header, network, &ctx)?;
        Ok(true)
    }

    /// Verifies a header expected at `expected_height`, rejecting non-`ProgPow` headers
    /// or mismatched embedded heights once FiroPoW is active on `network`.
    pub fn verify_header_at_height(
        &self,
        header: &BlockHeader,
        expected_height: u32,
        network: Network,
    ) -> Result<bool> {
        if expected_height >= network.params().progpow_start_block {
            match header.pow {
                HeaderPow::ProgPow { height, .. } if height == expected_height => {}
                HeaderPow::ProgPow { height, .. } => {
                    return Err(SyncError::Protocol(format!(
                        "ProgPow header height mismatch: expected {expected_height}, got {height}"
                    )));
                }
                _ => {
                    return Err(SyncError::Protocol(format!(
                        "expected ProgPow header at height {expected_height}, got {}",
                        PowEra::from_header(header).label()
                    )));
                }
            }
        }
        self.verify_header(header, network)
    }
}

/// Ensures height `0` (the canonical genesis header) is present in `headers_by_height`.
pub fn ensure_genesis_header(store: &ChainStore) -> Result<()> {
    if store.get_header(0)?.is_some() {
        return Ok(());
    }
    let network = store.network();
    let genesis = Block::genesis(network);
    let hdr = &genesis.header;
    let hash = hdr.block_hash();
    let meta = HeaderMeta {
        hash: *hash.as_bytes(),
        prev_hash: *hdr.prev_blockhash.as_bytes(),
        merkle_root: *hdr.merkle_root.as_bytes(),
        version: hdr.version,
        time: hdr.time,
        bits: hdr.bits,
        pow_era: PowEra::from_header(hdr),
        chain_work: block_work_from_bits(hdr.bits),
        pow_verified: true,
    };
    store.put_headers_batch(&[(0, meta)])?;
    Ok(())
}

/// Outcome of a `sync_headers_from_peer` run.
#[derive(Debug, Default)]
pub struct HeaderSyncReport {
    /// Total new headers accepted and persisted.
    pub headers_added: u32,
    /// Resulting header tip height.
    pub tip_height: u32,
    /// Additional clearnet peer addresses harvested from trickled `addr`/`addrv2` frames.
    pub discovered_peers: Vec<SocketAddr>,
}

/// Pulls headers from `peer` via `getheaders` until the peer is caught up, `max_headers`
/// is reached (when `Some`), or `shutdown` triggers.
pub async fn sync_headers_from_peer(
    store: &ChainStore,
    peer: &mut PeerConnection,
    pow_verifier: &PowVerifier,
    verify_pow_from: u32,
    max_headers: Option<u32>,
    shutdown: &watch::Receiver<bool>,
) -> Result<HeaderSyncReport> {
    ensure_genesis_header(store)?;
    let network = store.network();
    let mut report = HeaderSyncReport {
        tip_height: store.chain_summary()?.header_height.unwrap_or(0),
        ..Default::default()
    };

    // Pipeline `getaddr` once so we harvest more clearnet peers for parallel block downloads.
    let _ = peer.request_addr().await;
    let mut stop_rx = shutdown.clone();
    let mut pending_anchor_height: Option<u32> = None;
    let mut pending_unanchored: Vec<(u32, HeaderMeta)> = Vec::new();
    let mut stopped_by_cap_or_shutdown = false;

    loop {
        if *stop_rx.borrow_and_update() {
            stopped_by_cap_or_shutdown = true;
            break;
        }
        if let Some(cap) = max_headers
            && report
                .headers_added
                .saturating_add(pending_unanchored.len() as u32)
                >= cap
        {
            stopped_by_cap_or_shutdown = true;
            break;
        }

        let locator = build_locator_with_pending(store, &pending_unanchored)?;
        peer.request_headers(locator, BlockHash::ZERO).await?;

        let deadline = Instant::now() + HEADER_REPLY_DEADLINE;
        let mut non_matching_frames = 0usize;
        let batch = loop {
            if *stop_rx.borrow_and_update() {
                return Ok(report);
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(SyncError::Protocol(
                    "timed out waiting for headers reply".into(),
                ));
            };
            let msg = tokio::select! {
                biased;
                () = crate::wait_for_shutdown(&mut stop_rx) => return Ok(report),
                res = tokio::time::timeout(remaining, peer.recv()) => {
                    res.map_err(|_| SyncError::Protocol("timed out waiting for headers reply".into()))??
                }
            };
            match msg {
                NetworkMessage::Headers(h) => break h.headers,
                other => {
                    non_matching_frames += 1;
                    if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                        return Err(SyncError::Protocol(
                            "peer sent too many non-headers frames while waiting for headers"
                                .into(),
                        ));
                    }
                    match other {
                        NetworkMessage::Ping(n) => {
                            peer.send(&NetworkMessage::Pong(n)).await?;
                        }
                        NetworkMessage::Addr(addrs) => {
                            for a in addrs {
                                if report.discovered_peers.len() >= MAX_DISCOVERED_PEERS {
                                    break;
                                }
                                let sock = a.addr.addr.to_socket_addr();
                                if sock.port() > 0 && firodata_db::is_routable_ip(sock.ip()) {
                                    report.discovered_peers.push(sock);
                                }
                            }
                        }
                        NetworkMessage::AddrV2(addrs) => {
                            for a in addrs {
                                if report.discovered_peers.len() >= MAX_DISCOVERED_PEERS {
                                    break;
                                }
                                if let Some(sock) = a.addr.to_socket_addr(a.port)
                                    && sock.port() > 0
                                    && firodata_db::is_routable_ip(sock.ip())
                                {
                                    report.discovered_peers.push(sock);
                                } else if matches!(a.addr, AddrV2::TorV3(_) | AddrV2::I2p(_)) {
                                    // Handled by crawler; ignored by clearnet sync engine.
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        };

        if batch.is_empty() {
            break;
        }

        let first_prev = batch[0].prev_blockhash;
        let (batch_parent_height, batch_parent_work) = if let Some(&(last_h, ref last_meta)) =
            pending_unanchored.last()
        {
            if *first_prev.as_bytes() != last_meta.hash {
                return Err(SyncError::Protocol(format!(
                    "peer interrupted pre-checkpoint header stream at height {last_h}"
                )));
            }
            (last_h, last_meta.chain_work)
        } else {
            let Some(anchor_height) = store.get_header_height_by_hash(&first_prev)? else {
                return Err(SyncError::Protocol(format!(
                    "received disconnected headers starting from unknown parent {first_prev}"
                )));
            };
            let anchor = store.get_header(anchor_height)?.ok_or_else(|| {
                SyncError::Protocol(format!("missing anchor header at height {anchor_height}"))
            })?;

            let current_tip_height = store.chain_summary()?.header_height.unwrap_or(0);
            if anchor_height < current_tip_height
                && let Some(cp_h) = highest_checkpoint_at_or_below(network, current_tip_height)
                && anchor_height < cp_h
            {
                return Err(SyncError::Protocol(format!(
                    "rejecting header fork at height {anchor_height} below reached checkpoint {cp_h}"
                )));
            }
            (anchor_height, anchor.chain_work)
        };

        let mut prev_hash = first_prev;
        let mut work = batch_parent_work;
        let mut ready_to_persist: Vec<(u32, HeaderMeta)> = Vec::new();
        let mut ready_anchor_height: Option<u32> = None;
        let mut hit_cap = false;

        for (i, hdr) in batch.iter().enumerate() {
            if hdr.prev_blockhash != prev_hash {
                return Err(SyncError::Protocol(format!(
                    "non-contiguous header batch at offset {i}"
                )));
            }
            let height = batch_parent_height.saturating_add(1 + i as u32);
            let hash = hdr.block_hash();

            // Verify hardcoded checkpoints along the chain.
            verify_checkpoint(network, height, hash)?;

            // Verify FiroPoW on headers at/above `verify_pow_from`.
            let pow_verified = if height >= verify_pow_from {
                pow_verifier.verify_header_at_height(hdr, height, network)?
            } else {
                false
            };

            work = add_u256_be(work, block_work_from_bits(hdr.bits));
            let meta = HeaderMeta {
                hash: *hash.as_bytes(),
                prev_hash: *hdr.prev_blockhash.as_bytes(),
                merkle_root: *hdr.merkle_root.as_bytes(),
                version: hdr.version,
                time: hdr.time,
                bits: hdr.bits,
                pow_era: PowEra::from_header(hdr),
                chain_work: work,
                pow_verified,
            };

            // Buffer unverified-PoW headers that lie below a future hardcoded checkpoint
            // until the segment reaches and passes that checkpoint hash.
            let needs_checkpoint_anchor =
                !pow_verified && next_checkpoint_above(network, height.saturating_sub(1)).is_some();

            if needs_checkpoint_anchor || !pending_unanchored.is_empty() {
                if pending_unanchored.is_empty() {
                    pending_anchor_height = Some(
                        ready_to_persist
                            .last()
                            .map_or(batch_parent_height, |(h, _)| *h),
                    );
                }
                pending_unanchored.push((height, meta));
                if pending_unanchored.len() > MAX_UNANCHORED_BUFFER_HEADERS {
                    return Err(SyncError::Protocol(
                        "unanchored pre-checkpoint header buffer exceeded limit".into(),
                    ));
                }
                if is_checkpoint_height(network, height) {
                    if ready_to_persist.is_empty() {
                        ready_anchor_height = pending_anchor_height.take();
                    } else {
                        pending_anchor_height = None;
                    }
                    ready_to_persist.append(&mut pending_unanchored);
                }
            } else {
                if ready_to_persist.is_empty() {
                    ready_anchor_height = Some(batch_parent_height);
                }
                ready_to_persist.push((height, meta));
            }
            prev_hash = hash;

            if let Some(cap) = max_headers
                && report
                    .headers_added
                    .saturating_add(ready_to_persist.len() as u32)
                    .saturating_add(pending_unanchored.len() as u32)
                    >= cap
            {
                hit_cap = true;
                break;
            }
        }

        if !ready_to_persist.is_empty() {
            let seg_anchor = ready_anchor_height.unwrap_or(batch_parent_height);
            let current_tip_height = store.chain_summary()?.header_height.unwrap_or(0);
            if seg_anchor < current_tip_height {
                if let Some(cp_h) = highest_checkpoint_at_or_below(network, current_tip_height)
                    && seg_anchor < cp_h
                {
                    return Err(SyncError::Protocol(format!(
                        "rejecting header fork at height {seg_anchor} below reached checkpoint {cp_h}"
                    )));
                }
                let all_pow_verified = ready_to_persist.iter().all(|(_, m)| m.pow_verified);
                if current_tip_height >= verify_pow_from && !all_pow_verified {
                    return Err(SyncError::Protocol(format!(
                        "rejecting unverified-PoW header fork from height {seg_anchor}"
                    )));
                }
                let current_tip_work = store
                    .get_header(current_tip_height)?
                    .map_or([0u8; 32], |h| h.chain_work);
                let new_tip_work = ready_to_persist
                    .last()
                    .map_or([0u8; 32], |(_, m)| m.chain_work);
                if new_tip_work <= current_tip_work {
                    warn!(
                        "ignoring shorter/lower-work header fork from height {seg_anchor} (tip={current_tip_height})"
                    );
                    pending_unanchored.clear();
                    break;
                }
                warn!(
                    "switching header chain at fork height {seg_anchor} (old tip={current_tip_height}, new tip={})",
                    ready_to_persist.last().map_or(seg_anchor, |(h, _)| *h)
                );
                store.truncate_headers_above(seg_anchor)?;
            }

            let added = ready_to_persist.len() as u32;
            if let Some((last_h, _)) = ready_to_persist.last() {
                report.tip_height = *last_h;
            }
            store.put_headers_batch(&ready_to_persist)?;
            report.headers_added = report.headers_added.saturating_add(added);

            info!(
                "synced headers to height {} (+{} in batch)",
                report.tip_height, added
            );
        }

        if hit_cap {
            stopped_by_cap_or_shutdown = true;
            break;
        }
        if batch.len() < MAX_HEADERS_RESULTS {
            break;
        }
    }

    if !pending_unanchored.is_empty() && !stopped_by_cap_or_shutdown && !*stop_rx.borrow() {
        let last_h = pending_unanchored.last().map_or(0, |(h, _)| *h);
        let next_cp = next_checkpoint_above(network, last_h).map_or(0, |c| c.height);
        return Err(SyncError::Protocol(format!(
            "peer header stream ended at unanchored height {last_h} before next checkpoint {next_cp}"
        )));
    }

    Ok(report)
}

fn build_locator_with_pending(
    store: &ChainStore,
    pending: &[(u32, HeaderMeta)],
) -> Result<Vec<BlockHash>> {
    let base = store.build_header_locator()?;
    if pending.is_empty() {
        return Ok(base);
    }
    let mut locator = Vec::with_capacity(base.len() + 24);
    let mut idx = pending.len() - 1;
    let mut step = 1usize;
    loop {
        locator.push(BlockHash::from_bytes(pending[idx].1.hash));
        if idx == 0 {
            break;
        }
        if locator.len() >= 10 {
            step = step.saturating_mul(2);
        }
        idx = idx.saturating_sub(step);
    }
    for h in base {
        if locator.last() != Some(&h) {
            locator.push(h);
        }
    }
    Ok(locator)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use firo::p2p::{HeadersMessage, NetAddr, ServiceFlags, TimestampedNetAddr};
    use tempfile::tempdir;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::checkpoints::{MAINNET_CHECKPOINTS, last_checkpoint_height};

    async fn mock_peer_pair(reply_headers: Vec<BlockHeader>) -> PeerConnection {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Mainnet, Duration::from_secs(5));
            while let Ok(msg) = server.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    let _ = server
                        .send(&NetworkMessage::Headers(HeadersMessage {
                            headers: reply_headers.clone(),
                        }))
                        .await;
                    break;
                }
            }
        });
        let client_sock = TcpStream::connect(addr).await.unwrap();
        PeerConnection::from_stream(client_sock, Network::Mainnet, Duration::from_secs(5))
    }

    #[tokio::test]
    async fn header_sync_rejects_fork_below_checkpoint_and_non_progpow_at_progpow_height() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        ensure_genesis_header(&store).unwrap();

        let cp1 = MAINNET_CHECKPOINTS[1]; // height 1
        let cp_last = *MAINNET_CHECKPOINTS.last().unwrap(); // height 1_426_174
        let genesis_hash = *Network::Mainnet.params().genesis_hash.as_bytes();
        let work_one = block_work_from_bits(0x1e0f_fff0);
        let work_tip = add_u256_be(work_one, work_one);

        store
            .put_headers_batch(&[
                (
                    cp1.height,
                    HeaderMeta {
                        hash: *cp1.hash.as_bytes(),
                        prev_hash: genesis_hash,
                        merkle_root: [0u8; 32],
                        version: 2,
                        time: 1_475_020_800,
                        bits: 0x1e0f_fff0,
                        pow_era: PowEra::Legacy,
                        chain_work: work_one,
                        pow_verified: false,
                    },
                ),
                (
                    cp_last.height,
                    HeaderMeta {
                        hash: *cp_last.hash.as_bytes(),
                        prev_hash: *cp1.hash.as_bytes(),
                        merkle_root: [0u8; 32],
                        version: 4,
                        time: 1_750_000_000,
                        bits: 0x1c00_9e77,
                        pow_era: PowEra::FiroPow,
                        chain_work: work_tip,
                        pow_verified: true,
                    },
                ),
            ])
            .unwrap();

        let pow = PowVerifier::new();
        let (_tx, shutdown) = watch::channel(false);

        // Attack 1: high-work 1-header fork anchored at height 1 (below checkpoint 1,426,174).
        let forged_below_cp = BlockHeader {
            version: 2,
            prev_blockhash: cp1.hash,
            merkle_root: firo::MerkleRoot::from_bytes([0x11; 32]),
            time: 1_475_021_000,
            bits: 0x0300_0001, // huge claimed chainwork
            pow: HeaderPow::Legacy { nonce: 7 },
        };
        let mut peer1 = mock_peer_pair(vec![forged_below_cp]).await;
        let res1 = sync_headers_from_peer(
            &store,
            &mut peer1,
            &pow,
            last_checkpoint_height(Network::Mainnet),
            None,
            &shutdown,
        )
        .await;
        assert!(
            res1.is_err(),
            "fork anchored below reached checkpoint must be rejected"
        );
        assert_eq!(
            store.chain_summary().unwrap().header_height,
            Some(cp_last.height),
            "verified checkpointed header chain must not be truncated"
        );

        // Attack 2: Legacy header presented at FiroPoW height (1_426_175 >= progpow_start_block).
        let forged_legacy_above_cp = BlockHeader {
            version: 2,
            prev_blockhash: cp_last.hash,
            merkle_root: firo::MerkleRoot::from_bytes([0x22; 32]),
            time: 1_750_000_150,
            bits: 0x1c00_9e77,
            pow: HeaderPow::Legacy { nonce: 9 },
        };
        let mut peer2 = mock_peer_pair(vec![forged_legacy_above_cp]).await;
        let res2 = sync_headers_from_peer(
            &store,
            &mut peer2,
            &pow,
            last_checkpoint_height(Network::Mainnet),
            None,
            &shutdown,
        )
        .await;
        assert!(
            res2.is_err(),
            "non-ProgPow header at FiroPoW height must be rejected"
        );
        assert_eq!(
            store.chain_summary().unwrap().header_height,
            Some(cp_last.height)
        );
    }

    #[tokio::test]
    async fn header_sync_bounds_discovered_peers_and_aborts_on_non_matching_flood() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        ensure_genesis_header(&store).unwrap();
        let pow = PowVerifier::new();
        let (_tx, shutdown) = watch::channel(false);

        // Peer 1: sends 500 addresses in `Addr` before an empty `Headers` reply.
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = listener1.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener1.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Mainnet, Duration::from_secs(5));
            while let Ok(msg) = server.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    let addrs: Vec<TimestampedNetAddr> = (0u16..500)
                        .map(|i| TimestampedNetAddr {
                            timestamp: 1_750_000_000,
                            addr: NetAddr::from_socket_addr(
                                ServiceFlags::NETWORK,
                                SocketAddr::new(
                                    IpAddr::V4(Ipv4Addr::new(
                                        198,
                                        51,
                                        (i / 250) as u8,
                                        (i % 250) as u8 + 1,
                                    )),
                                    8168,
                                ),
                            ),
                        })
                        .collect();
                    let _ = server.send(&NetworkMessage::Addr(addrs)).await;
                    let _ = server
                        .send(&NetworkMessage::Headers(HeadersMessage {
                            headers: Vec::new(),
                        }))
                        .await;
                    break;
                }
            }
        });
        let mut peer1 = PeerConnection::from_stream(
            TcpStream::connect(addr1).await.unwrap(),
            Network::Mainnet,
            Duration::from_secs(5),
        );
        let report = sync_headers_from_peer(&store, &mut peer1, &pow, 0, None, &shutdown)
            .await
            .unwrap();
        assert!(
            report.discovered_peers.len() <= 256,
            "discovered_peers must be capped at 256, got {}",
            report.discovered_peers.len()
        );

        // Peer 2: responds to `GetHeaders` with continuous `Ping` frames and never sends `Headers`.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener2.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Mainnet, Duration::from_secs(5));
            while let Ok(msg) = server.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    for nonce in 0u64..1000 {
                        if server.send(&NetworkMessage::Ping(nonce)).await.is_err() {
                            break;
                        }
                    }
                    break;
                }
            }
        });
        let mut peer2 = PeerConnection::from_stream(
            TcpStream::connect(addr2).await.unwrap(),
            Network::Mainnet,
            Duration::from_secs(5),
        );
        let flooded = tokio::time::timeout(
            Duration::from_secs(2),
            sync_headers_from_peer(&store, &mut peer2, &pow, 0, None, &shutdown),
        )
        .await
        .expect("sync_headers_from_peer must abort promptly on non-matching frame flood");
        assert!(
            flooded.is_err(),
            "peer flooding non-Headers frames must return an error"
        );
    }

    #[tokio::test]
    async fn header_sync_rejects_unanchored_pre_checkpoint_headers_and_non_routable_gossip() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        ensure_genesis_header(&store).unwrap();

        let cp1 = MAINNET_CHECKPOINTS[1];
        let genesis_hash = *Network::Mainnet.params().genesis_hash.as_bytes();
        store
            .put_headers_batch(&[(
                cp1.height,
                HeaderMeta {
                    hash: *cp1.hash.as_bytes(),
                    prev_hash: genesis_hash,
                    merkle_root: [0u8; 32],
                    version: 2,
                    time: 1_475_020_800,
                    bits: 0x1e0f_fff0,
                    pow_era: PowEra::Legacy,
                    chain_work: block_work_from_bits(0x1e0f_fff0),
                    pow_verified: false,
                },
            )])
            .unwrap();

        // Build forged headers 2..=6 stopping well short of checkpoint 14,000.
        let mut forged = Vec::new();
        let mut prev = cp1.hash;
        for i in 2u32..=6 {
            let hdr = BlockHeader {
                version: 2,
                prev_blockhash: prev,
                merkle_root: firo::MerkleRoot::from_bytes([i as u8; 32]),
                time: 1_475_020_800 + i * 150,
                bits: 0x0300_0001,
                pow: HeaderPow::Legacy { nonce: i },
            };
            prev = hdr.block_hash();
            forged.push(hdr);
        }

        let pow = PowVerifier::new();
        let (_tx, shutdown) = watch::channel(false);
        let mut peer = mock_peer_pair(forged).await;
        let res = sync_headers_from_peer(
            &store,
            &mut peer,
            &pow,
            Network::Mainnet.params().progpow_start_block,
            None,
            &shutdown,
        )
        .await;
        assert!(
            res.is_err(),
            "unanchored pre-checkpoint header segment must be rejected"
        );
        assert_eq!(
            store.chain_summary().unwrap().header_height,
            Some(1),
            "unanchored headers must never be persisted to chain.redb"
        );

        // Verify non-routable gossip addresses are filtered out of discovered_peers.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Mainnet, Duration::from_secs(5));
            while let Ok(msg) = server.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    let addrs = vec![
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8168),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 8168),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(95, 179, 153, 189)), 8168),
                    ]
                    .into_iter()
                    .map(|sock| TimestampedNetAddr {
                        timestamp: 1_750_000_000,
                        addr: NetAddr::from_socket_addr(ServiceFlags::NETWORK, sock),
                    })
                    .collect();
                    let _ = server.send(&NetworkMessage::Addr(addrs)).await;
                    let _ = server
                        .send(&NetworkMessage::Headers(HeadersMessage {
                            headers: Vec::new(),
                        }))
                        .await;
                    break;
                }
            }
        });
        let mut peer2 = PeerConnection::from_stream(
            TcpStream::connect(addr).await.unwrap(),
            Network::Mainnet,
            Duration::from_secs(5),
        );
        let report = sync_headers_from_peer(&store, &mut peer2, &pow, 0, None, &shutdown)
            .await
            .unwrap();
        assert_eq!(
            report.discovered_peers,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(95, 179, 153, 189)),
                8168
            )]
        );
    }
}
