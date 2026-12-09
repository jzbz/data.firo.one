//! Embedded `redb` + LZ4 block storage and blockchain index for `data.firo.one`.

pub mod blobs;
pub mod chain;
pub mod crawler;
pub mod error;
pub mod types;

pub use blobs::BlockBlobStore;
pub use chain::{ChainStore, MAX_UNDO_DEPTH};
pub use crawler::CrawlerStore;
pub use error::{DbError, Result};
pub use types::{
    AddrKey, AddrTotals, BlockBlobPtr, BlockMeta, BlockUndo, ChainSummary, CrawledNode, DailyStats,
    GeoRecord, HeaderMeta, MnRecord, PowEra, QuorumRecord, ScriptKind, SparkEvent, SparkEventKind,
    SparkNameRecord, TxLoc, UtxoEntry,
};

#[cfg(test)]
mod tests {
    use firo::primitives::block::compute_merkle_root;
    use firo::primitives::transaction::{OutPoint, TxIn, TxOut};
    use firo::{
        Amount, Block, BlockHeader, HeaderPow, Network, PubkeyHash, ScriptBuf, Transaction,
        TransparentAddress, TxType,
    };
    use tempfile::tempdir;

    use super::*;

    fn make_coinbase(height: u32, payout: ScriptBuf, amount_sat: u64) -> Transaction {
        let mut sig = ScriptBuf::new();
        sig.push_int(i64::from(height));
        Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig)],
            outputs: vec![TxOut::new(Amount::from_sat(amount_sat), payout)],
            lock_time: 0,
            extra_payload: Vec::new(),
        }
    }

    fn make_block(prev: &Block, time: u32, txs: Vec<Transaction>) -> Block {
        let txids: Vec<_> = txs.iter().map(Transaction::txid).collect();
        let (merkle_root, _) = compute_merkle_root(&txids);
        Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: prev.block_hash(),
                merkle_root,
                time,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: time },
            },
            transactions: txs,
        }
    }

    #[test]
    fn connect_blocks_index_utxos_addresses_and_rollback_reorg() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();

        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x11; 20]), Network::Mainnet);
        let bob =
            TransparentAddress::exchange(PubkeyHash::from_bytes([0x22; 20]), Network::Mainnet);
        let alice_key = AddrKey::from_address(&alice);
        let bob_key = AddrKey::from_address(&bob);

        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_420_000_000, vec![cb1]);

        let cb2 = make_coinbase(2, alice.script_pubkey(), 50_0000_0000);
        let spend_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![
                TxOut::new(Amount::from_sat(20_0000_0000), bob.script_pubkey()),
                TxOut::new(Amount::from_sat(29_9999_0000), alice.script_pubkey()),
            ],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let spend_txid = spend_tx.txid();
        let blk2 = make_block(&blk1, 1_420_000_150, vec![cb2, spend_tx]);

        // Connect blocks 0..=2 in one batch.
        let summary = store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();
        assert_eq!(summary.indexed_height, Some(2));
        assert_eq!(summary.total_txs, 4);

        // Verify fee, spent_by, active UTXOs, and address balances.
        let (loc, decoded_tx) = store.read_tx(&spend_txid).unwrap().unwrap();
        assert_eq!(loc.fee_sat, 10_000);
        assert_eq!(decoded_tx.txid(), spend_txid);
        assert!(store.get_utxo(&cb1_txid, 0).unwrap().is_none());
        assert_eq!(
            store.get_spent_by(&cb1_txid, 0).unwrap(),
            Some((spend_txid, 0))
        );

        let alice_tot = store.get_addr_summary(&alice_key).unwrap().unwrap();
        assert_eq!(alice_tot.balance_sat, 79_9999_0000);
        assert_eq!(alice_tot.utxo_count, 2);
        assert_eq!(alice_tot.tx_count, 3);

        let bob_tot = store.get_addr_summary(&bob_key).unwrap().unwrap();
        assert_eq!(bob_tot.balance_sat, 20_0000_0000);
        assert_eq!(bob_tot.utxo_count, 1);
        assert_eq!(bob_tot.tx_count, 1);

        // Reverse cursor pagination for Alice.
        let page1 = store.list_addr_txs(&alice_key, None, 2).unwrap();
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].0, 2);
        let page2 = store
            .list_addr_txs(&alice_key, Some((page1[1].0, page1[1].1)), 2)
            .unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].0, 1);

        // Roll back block 2 (simulating a 1-block reorg) and verify exact pre-fork state!
        let rolled = store.rollback_to_height(1).unwrap();
        assert_eq!(rolled.indexed_height, Some(1));
        assert_eq!(rolled.indexed_hash, *blk1.block_hash().as_bytes());
        assert!(store.get_tx_loc(&spend_txid).unwrap().is_none());
        assert!(store.get_utxo(&cb1_txid, 0).unwrap().is_some());
        assert!(store.get_spent_by(&cb1_txid, 0).unwrap().is_none());
        assert!(store.get_addr_summary(&bob_key).unwrap().is_none());

        let alice_after = store.get_addr_summary(&alice_key).unwrap().unwrap();
        assert_eq!(alice_after.balance_sat, 50_0000_0000);
        assert_eq!(alice_after.utxo_count, 1);
        assert_eq!(alice_after.tx_count, 1);
    }
}
