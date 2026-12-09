//! Header-first P2P sync, checkpoint validation, chainwork comparison, and
//! cached FiroPoW header verification.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use firo::p2p::{AddrV2, MAX_HEADERS_RESULTS, NetworkMessage, PeerConnection};
use firo::pow::{EpochContext, clamped_epoch_number, verify_header};
use firo::{Block, BlockHash, BlockHeader, HeaderPow, Network};
use firodata_db::{ChainStore, HeaderMeta, PowEra};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::checkpoints::{add_u256_be, block_work_from_bits, verify_checkpoint};
use crate::error::{Result, SyncError};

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

    loop {
        if *shutdown.borrow() {
            break;
        }
        if let Some(cap) = max_headers
            && report.headers_added >= cap
        {
            break;
        }

        let locator = store.build_header_locator()?;
        peer.request_headers(locator, BlockHash::ZERO).await?;

        let batch = loop {
            if *shutdown.borrow() {
                return Ok(report);
            }
            match peer.recv().await? {
                NetworkMessage::Headers(h) => break h.headers,
                NetworkMessage::Ping(n) => {
                    peer.send(&NetworkMessage::Pong(n)).await?;
                }
                NetworkMessage::Addr(addrs) => {
                    for a in addrs {
                        let sock = a.addr.addr.to_socket_addr();
                        if sock.port() > 0 && !sock.ip().is_unspecified() {
                            report.discovered_peers.push(sock);
                        }
                    }
                }
                NetworkMessage::AddrV2(addrs) => {
                    for a in addrs {
                        if let Some(sock) = a.addr.to_socket_addr(a.port)
                            && sock.port() > 0
                            && !sock.ip().is_unspecified()
                        {
                            report.discovered_peers.push(sock);
                        } else if matches!(a.addr, AddrV2::TorV3(_) | AddrV2::I2p(_)) {
                            // Handled by crawler; ignored by clearnet sync engine.
                        }
                    }
                }
                _ => {}
            }
        };

        if batch.is_empty() {
            break;
        }

        let first_prev = batch[0].prev_blockhash;
        let Some(anchor_height) = store.get_header_height_by_hash(&first_prev)? else {
            return Err(SyncError::Protocol(format!(
                "received disconnected headers starting from unknown parent {first_prev}"
            )));
        };
        let anchor = store.get_header(anchor_height)?.ok_or_else(|| {
            SyncError::Protocol(format!("missing anchor header at height {anchor_height}"))
        })?;

        let current_tip_height = store.chain_summary()?.header_height.unwrap_or(0);
        let current_tip_work = store
            .get_header(current_tip_height)?
            .map_or([0u8; 32], |h| h.chain_work);

        let mut prev_hash = first_prev;
        let mut work = anchor.chain_work;
        let mut to_store: Vec<(u32, HeaderMeta)> = Vec::with_capacity(batch.len());

        for (i, hdr) in batch.iter().enumerate() {
            if hdr.prev_blockhash != prev_hash {
                return Err(SyncError::Protocol(format!(
                    "non-contiguous header batch at offset {i}"
                )));
            }
            let height = anchor_height.saturating_add(1 + i as u32);
            let hash = hdr.block_hash();

            // Verify hardcoded checkpoints along the chain.
            verify_checkpoint(network, height, hash)?;

            // Verify FiroPoW on headers at/above `verify_pow_from`.
            let pow_verified = if height >= verify_pow_from {
                pow_verifier.verify_header(hdr, network)?
            } else {
                false
            };

            work = add_u256_be(work, block_work_from_bits(hdr.bits));
            to_store.push((
                height,
                HeaderMeta {
                    hash: *hash.as_bytes(),
                    prev_hash: *hdr.prev_blockhash.as_bytes(),
                    merkle_root: *hdr.merkle_root.as_bytes(),
                    version: hdr.version,
                    time: hdr.time,
                    bits: hdr.bits,
                    pow_era: PowEra::from_header(hdr),
                    chain_work: work,
                    pow_verified,
                },
            ));
            prev_hash = hash;

            if let Some(cap) = max_headers
                && report.headers_added + to_store.len() as u32 >= cap
            {
                break;
            }
        }

        // If this batch forks below our current header tip, only switch if it has strictly more work.
        if anchor_height < current_tip_height {
            if work <= current_tip_work {
                warn!(
                    "ignoring shorter/lower-work header fork from height {anchor_height} (tip={current_tip_height})"
                );
                break;
            }
            warn!(
                "switching header chain at fork height {anchor_height} (old tip={current_tip_height}, new tip={})",
                to_store.last().map_or(anchor_height, |(h, _)| *h)
            );
            store.truncate_headers_above(anchor_height)?;
        }

        let added = to_store.len() as u32;
        if let Some((last_h, _)) = to_store.last() {
            report.tip_height = *last_h;
        }
        store.put_headers_batch(&to_store)?;
        report.headers_added = report.headers_added.saturating_add(added);

        info!(
            "synced headers to height {} (+{} in batch)",
            report.tip_height, added
        );

        if batch.len() < MAX_HEADERS_RESULTS {
            break;
        }
    }

    Ok(report)
}
