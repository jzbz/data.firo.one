//! In-memory unconfirmed mempool tracker with UTXO fee resolution, InstantSend
//! lock tracking, and lock-free snapshots for the explorer web/API layer.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use firo::primitives::encoding::serialize;
use firo::spark::{Params as SparkParams, SpendTransaction, SpendTransactionVersion};
use firo::{Transaction, TxType, Txid};
use firodata_db::{ChainStore, ScriptKind};
use serde::Serialize;

/// Maximum unconfirmed transactions retained in memory to prevent memory exhaustion.
const MAX_MEMPOOL_TXS: usize = 5_000;

/// Lazily initialized default Spark cryptographic parameters (reused across mempool ingestions).
fn spark_params() -> &'static SparkParams {
    static PARAMS: OnceLock<SparkParams> = OnceLock::new();
    PARAMS.get_or_init(SparkParams::default_params)
}

/// Compact summary of one unconfirmed mempool transaction for API/UI/WebSocket views.
#[derive(Debug, Clone, Serialize)]
pub struct MempoolSummary {
    /// Transaction ID (canonical reversed hex string).
    pub txid: String,
    /// Raw serialized byte size.
    pub size: usize,
    /// Transaction type discriminant (`TxType::to_i16()`).
    pub tx_type: i16,
    /// Total transparent input value in satoshis.
    pub total_in_sat: u64,
    /// Total transparent output value in satoshis.
    pub total_out_sat: u64,
    /// Transaction fee in satoshis.
    pub fee_sat: u64,
    /// Number of Spark mint outputs.
    pub spark_mints: u32,
    /// Whether this is a Spark V1/V2 spend.
    pub is_spark_spend: bool,
    /// Whether an InstantSend lock (`ISLOCK`) was observed for this tx.
    pub is_locked: bool,
    /// Unix timestamp (seconds) when first seen.
    pub first_seen: u64,
}

/// Full in-memory unconfirmed transaction entry.
#[derive(Debug, Clone)]
pub struct MempoolEntry {
    /// Summary fields.
    pub summary: MempoolSummary,
    /// Full decoded consensus transaction.
    pub tx: Transaction,
}

/// Immutable point-in-time snapshot of the mempool served lock-free to HTTP/WS handlers.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MempoolSnapshot {
    /// Number of unconfirmed transactions.
    pub tx_count: usize,
    /// Total byte size of all unconfirmed transactions.
    pub total_bytes: usize,
    /// Sum of fees across all unconfirmed transactions (satoshis).
    pub total_fees_sat: u64,
    /// Number of InstantSend-locked unconfirmed transactions.
    pub islock_count: usize,
    /// Transactions sorted newest-first (`first_seen DESC`).
    pub txs: Vec<MempoolSummary>,
}

struct MempoolInner {
    entries: HashMap<Txid, MempoolEntry>,
    /// Recently observed `ISLOCK` txids (kept briefly even if `islock` arrives before `tx`).
    early_islocks: HashSet<Txid>,
}

/// Thread-safe live mempool tracker.
pub struct Mempool {
    inner: RwLock<MempoolInner>,
    snap: ArcSwap<MempoolSnapshot>,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new()
    }
}

impl Mempool {
    /// Creates an empty [`Mempool`].
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(MempoolInner {
                entries: HashMap::new(),
                early_islocks: HashSet::new(),
            }),
            snap: ArcSwap::from_pointee(MempoolSnapshot::default()),
        }
    }

    /// Returns the latest lock-free [`MempoolSnapshot`].
    pub fn snapshot(&self) -> Arc<MempoolSnapshot> {
        self.snap.load_full()
    }

    /// Returns `true` if `txid` is already tracked in the mempool.
    pub fn contains(&self, txid: &Txid) -> bool {
        self.inner
            .read()
            .is_ok_and(|g| g.entries.contains_key(txid))
    }

    /// Looks up a full unconfirmed [`MempoolEntry`] by `txid`.
    pub fn get(&self, txid: &Txid) -> Option<MempoolEntry> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.entries.get(txid).cloned())
    }

    /// Inserts an unconfirmed transaction, resolving transparent input values against
    /// `store` (and parent mempool txs for chained unconfirmed spends).
    ///
    /// Returns `Some(MempoolSummary)` if newly added, or `None` if already present or confirmed.
    pub fn insert_tx(&self, tx: Transaction, store: &ChainStore) -> Option<MempoolSummary> {
        let txid = tx.txid();
        if store.get_tx_loc(&txid).ok().flatten().is_some() {
            return None;
        }
        if self.contains(&txid) {
            return None;
        }

        let size = serialize(&tx).len();
        let mut total_out_sat = 0u64;
        let mut spark_mints = 0u32;
        let mut spark_smints = 0usize;

        for out in &tx.outputs {
            total_out_sat = total_out_sat.saturating_add(out.value.to_sat());
            match ScriptKind::classify(&out.script_pubkey) {
                ScriptKind::SparkMint => spark_mints = spark_mints.saturating_add(1),
                ScriptKind::SparkSMint => spark_smints += 1,
                _ => {}
            }
        }

        // Resolve confirmed UTXO inputs and decode Spark spend payloads before acquiring the
        // mempool write lock so `redb` reads and payload parsing never block concurrent readers.
        let mut confirmed_in_sat = 0u64;
        let mut unconfirmed_inputs: Vec<(Txid, u32)> = Vec::new();
        for inp in &tx.inputs {
            if inp.previous_output.is_null() {
                continue;
            }
            if let Ok(Some(utxo)) =
                store.get_utxo(&inp.previous_output.txid, inp.previous_output.vout)
            {
                confirmed_in_sat = confirmed_in_sat.saturating_add(utxo.value_sat);
            } else {
                unconfirmed_inputs.push((inp.previous_output.txid, inp.previous_output.vout));
            }
        }

        let is_spark_spend = matches!(tx.tx_type, TxType::Spark | TxType::SparkV2);
        let decoded_spark_fee = if is_spark_spend {
            let ver = if tx.tx_type == TxType::SparkV2 {
                SpendTransactionVersion::V2
            } else {
                SpendTransactionVersion::V1
            };
            let mut cursor = tx.extra_payload.as_slice();
            SpendTransaction::decode_payload(&mut cursor, spark_params(), ver, spark_smints)
                .ok()
                .map(|s| s.fee)
        } else {
            None
        };

        let mut guard = self.inner.write().ok()?;
        if guard.entries.contains_key(&txid) {
            return None;
        }

        let mut total_in_sat = confirmed_in_sat;
        for (prev_txid, prev_vout) in unconfirmed_inputs {
            if let Some(parent) = guard.entries.get(&prev_txid)
                && let Some(prev_out) = parent.tx.outputs.get(prev_vout as usize)
            {
                total_in_sat = total_in_sat.saturating_add(prev_out.value.to_sat());
            }
        }

        let fee_sat =
            decoded_spark_fee.unwrap_or_else(|| total_in_sat.saturating_sub(total_out_sat));

        let is_locked = guard.early_islocks.remove(&txid);
        let summary = MempoolSummary {
            txid: txid.to_string(),
            size,
            tx_type: tx.tx_type.to_i16(),
            total_in_sat,
            total_out_sat,
            fee_sat,
            spark_mints,
            is_spark_spend,
            is_locked,
            first_seen: unix_now(),
        };

        // Enforce hard memory cap by evicting the oldest entry if full.
        if guard.entries.len() >= MAX_MEMPOOL_TXS
            && let Some(oldest_key) = guard
                .entries
                .iter()
                .min_by_key(|(_, e)| e.summary.first_seen)
                .map(|(k, _)| *k)
        {
            guard.entries.remove(&oldest_key);
        }

        guard.entries.insert(
            txid,
            MempoolEntry {
                summary: summary.clone(),
                tx,
            },
        );
        self.publish_locked(&guard);
        Some(summary)
    }

    /// Marks `txid` as InstantSend-locked (`ISLOCK`). Returns `true` if the tx is in mempool.
    pub fn mark_islock(&self, txid: Txid) -> bool {
        let Ok(mut guard) = self.inner.write() else {
            return false;
        };
        if let Some(entry) = guard.entries.get_mut(&txid) {
            if !entry.summary.is_locked {
                entry.summary.is_locked = true;
                self.publish_locked(&guard);
            }
            true
        } else {
            if guard.early_islocks.len() < MAX_MEMPOOL_TXS {
                guard.early_islocks.insert(txid);
            }
            false
        }
    }

    /// Evicts confirmed transactions after a block is indexed.
    pub fn evict_confirmed(&self, txids: &[Txid]) -> usize {
        if txids.is_empty() {
            return 0;
        }
        let Ok(mut guard) = self.inner.write() else {
            return 0;
        };
        let mut removed = 0usize;
        for txid in txids {
            if guard.entries.remove(txid).is_some() {
                removed += 1;
            }
            guard.early_islocks.remove(txid);
        }
        if removed > 0 {
            self.publish_locked(&guard);
        }
        removed
    }

    /// Evicts entries older than `max_age_secs`.
    pub fn evict_expired(&self, max_age_secs: u64) -> usize {
        let cutoff = unix_now().saturating_sub(max_age_secs);
        let Ok(mut guard) = self.inner.write() else {
            return 0;
        };
        let before = guard.entries.len();
        guard.entries.retain(|_, e| e.summary.first_seen >= cutoff);
        let removed = before - guard.entries.len();
        if removed > 0 {
            self.publish_locked(&guard);
        }
        removed
    }

    fn publish_locked(&self, guard: &MempoolInner) {
        let mut txs: Vec<MempoolSummary> =
            guard.entries.values().map(|e| e.summary.clone()).collect();
        txs.sort_unstable_by(|a, b| {
            b.first_seen
                .cmp(&a.first_seen)
                .then_with(|| a.txid.cmp(&b.txid))
        });

        let total_bytes = txs.iter().map(|t| t.size).sum();
        let total_fees_sat = txs.iter().map(|t| t.fee_sat).sum();
        let islock_count = txs.iter().filter(|t| t.is_locked).count();

        self.snap.store(Arc::new(MempoolSnapshot {
            tx_count: txs.len(),
            total_bytes,
            total_fees_sat,
            islock_count,
            txs,
        }));
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use firo::primitives::transaction::{OutPoint, TxIn, TxOut};
    use firo::{Amount, Block, Network, PubkeyHash, ScriptBuf, TransparentAddress};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn mempool_resolves_fees_tracks_islocks_and_evicts_confirmed() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x33; 20]), Network::Mainnet);

        let genesis = Block::genesis(Network::Mainnet);
        let mut sig = ScriptBuf::new();
        sig.push_int(1);
        let cb = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig)],
            outputs: vec![TxOut::new(
                Amount::from_sat(10_0000_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb_txid = cb.txid();
        let (mr, _) = firo::primitives::block::compute_merkle_root(&[cb_txid]);
        let blk1 = Block {
            header: firo::BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr,
                time: 1_420_000_000,
                bits: 0x207f_ffff,
                pow: firo::HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![cb],
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let mp = Mempool::new();
        let unconfirmed = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(9_9998_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let utxid = unconfirmed.txid();

        let sum = mp.insert_tx(unconfirmed, &store).unwrap();
        assert_eq!(sum.fee_sat, 20_000);
        assert!(!sum.is_locked);
        assert_eq!(mp.snapshot().tx_count, 1);

        assert!(mp.mark_islock(utxid));
        assert_eq!(mp.snapshot().islock_count, 1);

        assert_eq!(mp.evict_confirmed(&[utxid]), 1);
        assert_eq!(mp.snapshot().tx_count, 0);
    }
}
