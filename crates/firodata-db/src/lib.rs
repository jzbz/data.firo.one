//! Embedded `redb` + LZ4 block storage and blockchain index for `data.firo.one`.

pub mod blobs;
pub mod chain;
pub mod crawler;
pub mod error;
pub mod types;

pub use blobs::BlockBlobStore;
pub use chain::{
    ChainStore, MAX_UNDO_DEPTH, decode_spark_spend_payload, extract_spark_name_data,
    spark_names_start_block,
};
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

    #[test]
    fn spark_spend_trailing_spark_name_indexed_and_rolled_back() {
        use std::collections::BTreeMap;

        use firo::Uint256;
        use firo::primitives::encoding::Encodable;
        use firo::spark::{
            BpPlusProof, ChaumProofV1, ChaumProofV2, SchnorrProof, SparkNameOperation,
            SparkNameTxData, SpendTransaction, SpendTransactionVersion,
        };

        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x33; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);

        let base_spend = SpendTransaction {
            version: SpendTransactionVersion::V1,
            expected_output_count: 0,
            cover_set_sizes: BTreeMap::new(),
            cover_set_representations: BTreeMap::new(),
            out_coins: Vec::new(),
            set_id_block_hash: BTreeMap::new(),
            cover_set_ids: Vec::new(),
            fee: 10_000,
            vout: 0,
            extension_commitment: Uint256::ZERO,
            s1: Vec::new(),
            c1: Vec::new(),
            tags: Vec::new(),
            grootle_proofs: Vec::new(),
            chaum_proof_v1: ChaumProofV1::default(),
            chaum_proof_v2: ChaumProofV2::default(),
            balance_proof: SchnorrProof::default(),
            range_proof: BpPlusProof::default(),
        };

        let reg = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0xaa; 32]),
            name: "FiroOne".to_string(),
            spark_address: "sm1exampleaddress".to_string(),
            address_ownership_proof: vec![1, 2, 3],
            validity_blocks: 105_120,
            additional_info: "https://data.firo.one".to_string(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Register,
            old_spark_address: String::new(),
            transfer_ownership_proof: Vec::new(),
        };

        let mut payload = Vec::new();
        base_spend.encode_payload(&mut payload).unwrap();
        reg.consensus_encode(&mut payload).unwrap();

        let spark_name_tx = Transaction {
            version: 3,
            tx_type: TxType::Spark,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(100_000_000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: payload,
        };
        let spark_txid = spark_name_tx.txid();
        assert_eq!(extract_spark_name_data(&spark_name_tx), Some(reg));

        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let blk1 = make_block(&genesis, 1_750_000_000, vec![cb1, spark_name_tx]);

        // Unregister in block 2.
        let unreg = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0xbb; 32]),
            name: "firoone".to_string(),
            spark_address: "sm1exampleaddress".to_string(),
            address_ownership_proof: vec![4, 5, 6],
            validity_blocks: 1,
            additional_info: String::new(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Unregister,
            old_spark_address: String::new(),
            transfer_ownership_proof: Vec::new(),
        };
        let mut payload2 = Vec::new();
        base_spend.encode_payload(&mut payload2).unwrap();
        unreg.consensus_encode(&mut payload2).unwrap();
        let unreg_tx = Transaction {
            version: 3,
            tx_type: TxType::Spark,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: payload2,
        };
        let cb2 = make_coinbase(2, alice.script_pubkey(), 50_0000_0000);
        let blk2 = make_block(&blk1, 1_750_000_150, vec![cb2, unreg_tx]);

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();
        let names = store.list_spark_names(10).unwrap();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].name, "firoone");
        assert_eq!(names[0].spark_address, "sm1exampleaddress");
        assert_eq!(names[0].txid, spark_txid.to_bytes());
        assert!(names[0].active);
        assert_eq!(names[0].updated_height, 1);
        assert_eq!(names[0].expires_height, 105_121);

        store.connect_blocks_batch(&[(2, &blk2)]).unwrap();
        let after_unreg = store.list_spark_names(10).unwrap();
        assert_eq!(after_unreg.len(), 1);
        assert!(!after_unreg[0].active);

        // Rolling back block 2 restores the active registration from block 1.
        store.rollback_to_height(1).unwrap();
        let after_reorg = store.list_spark_names(10).unwrap();
        assert_eq!(after_reorg.len(), 1);
        assert!(after_reorg[0].active);
        assert_eq!(after_reorg[0].txid, spark_txid.to_bytes());
    }

    #[test]
    fn rollback_intra_block_spend_leaves_no_phantom_utxos() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();

        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x11; 20]), Network::Mainnet);
        let bob = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x22; 20]), Network::Mainnet);
        let carol = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x33; 20]), Network::Mainnet);
        let alice_key = AddrKey::from_address(&alice);
        let bob_key = AddrKey::from_address(&bob);
        let carol_key = AddrKey::from_address(&carol);

        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_420_000_000, vec![cb1]);

        let cb2 = make_coinbase(2, alice.script_pubkey(), 50_0000_0000);
        let tx1 = Transaction {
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
        let tx1_txid = tx1.txid();
        let tx2 = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(tx1_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(19_9999_0000),
                carol.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let blk2 = make_block(&blk1, 1_420_000_150, vec![cb2, tx1, tx2]);

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();
        assert!(store.get_utxo(&tx1_txid, 0).unwrap().is_none());
        assert_eq!(store.list_addr_utxos(&carol_key, 10).unwrap().len(), 1);

        store.rollback_to_height(1).unwrap();

        assert!(
            store.get_utxo(&tx1_txid, 0).unwrap().is_none(),
            "intra-block UTXO created in rolled-back block must not reappear as a phantom UTXO"
        );
        assert!(
            store.list_addr_utxos(&bob_key, 10).unwrap().is_empty(),
            "Bob must have no phantom UTXOs after rolling back block 2"
        );
        assert!(store.get_spent_by(&tx1_txid, 0).unwrap().is_none());
        assert_eq!(store.list_addr_utxos(&carol_key, 10).unwrap(), Vec::new());
        assert!(store.get_utxo(&cb1_txid, 0).unwrap().is_some());
        assert_eq!(
            store
                .get_addr_summary(&alice_key)
                .unwrap()
                .unwrap()
                .balance_sat,
            50_0000_0000
        );
    }

    #[test]
    fn multi_address_block_connect_and_rollback_preserves_exact_addr_totals() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();

        let miner = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x01; 20]), Network::Mainnet);
        let miner_key = AddrKey::from_address(&miner);
        let recipients: Vec<(TransparentAddress, AddrKey)> = (0u8..32)
            .map(|i| {
                let mut hash = [0u8; 20];
                hash[0] = i + 0x10;
                hash[19] = i + 0x40;
                let addr =
                    TransparentAddress::p2pkh(PubkeyHash::from_bytes(hash), Network::Mainnet);
                let key = AddrKey::from_address(&addr);
                (addr, key)
            })
            .collect();

        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, miner.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_420_000_000, vec![cb1]);

        let cb2 = make_coinbase(2, miner.script_pubkey(), 50_0000_0000);
        let mut payout_outputs: Vec<TxOut> = recipients
            .iter()
            .enumerate()
            .map(|(idx, (addr, _))| {
                TxOut::new(
                    Amount::from_sat(1_0000_0000 + idx as u64 * 1000),
                    addr.script_pubkey(),
                )
            })
            .collect();
        // Give recipient 0 a second output in the same transaction plus an OP_RETURN output.
        payout_outputs.push(TxOut::new(
            Amount::from_sat(5000_0000),
            recipients[0].0.script_pubkey(),
        ));
        payout_outputs.push(TxOut::new(
            Amount::from_sat(0),
            ScriptBuf::from_bytes(vec![0x6a, 0x04, b'f', b'i', b'r', b'o']),
        ));
        let payout_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: payout_outputs,
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let payout_txid = payout_tx.txid();

        // Recipient 1 spends its output back to recipient 0 in the same block.
        let spend_back = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(payout_txid, 1), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(9000_0000),
                recipients[0].0.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let blk2 = make_block(&blk1, 1_420_000_150, vec![cb2, payout_tx, spend_back]);

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        let miner_after = store.get_addr_summary(&miner_key).unwrap().unwrap();
        assert_eq!(miner_after.received_sat, 100_0000_0000);
        assert_eq!(miner_after.spent_sat, 50_0000_0000);
        assert_eq!(miner_after.balance_sat, 50_0000_0000);
        assert_eq!(miner_after.tx_count, 3);
        assert_eq!(miner_after.utxo_count, 1);

        let r0 = store.get_addr_summary(&recipients[0].1).unwrap().unwrap();
        assert_eq!(r0.received_sat, 1_0000_0000 + 5000_0000 + 9000_0000);
        assert_eq!(r0.spent_sat, 0);
        assert_eq!(r0.balance_sat, r0.received_sat);
        assert_eq!(r0.tx_count, 2);
        assert_eq!(r0.utxo_count, 3);

        let r1 = store.get_addr_summary(&recipients[1].1).unwrap().unwrap();
        assert_eq!(r1.received_sat, 1_0000_1000);
        assert_eq!(r1.spent_sat, 1_0000_1000);
        assert_eq!(r1.balance_sat, 0);
        assert_eq!(r1.tx_count, 2);
        assert_eq!(r1.utxo_count, 0);

        for (idx, (_, key)) in recipients.iter().enumerate().skip(2) {
            let s = store.get_addr_summary(key).unwrap().unwrap();
            assert_eq!(s.received_sat, 1_0000_0000 + idx as u64 * 1000);
            assert_eq!(s.spent_sat, 0);
            assert_eq!(s.balance_sat, s.received_sat);
            assert_eq!(s.tx_count, 1);
            assert_eq!(s.utxo_count, 1);
        }

        // Roll back block 2 and verify every address returns to its exact block-1 totals.
        store.rollback_to_height(1).unwrap();

        let miner_rb = store.get_addr_summary(&miner_key).unwrap().unwrap();
        assert_eq!(miner_rb.received_sat, 50_0000_0000);
        assert_eq!(miner_rb.spent_sat, 0);
        assert_eq!(miner_rb.balance_sat, 50_0000_0000);
        assert_eq!(miner_rb.tx_count, 1);
        assert_eq!(miner_rb.utxo_count, 1);

        for (_, key) in &recipients {
            assert!(store.get_addr_summary(key).unwrap().is_none());
        }
    }

    #[test]
    fn list_block_metas_desc_and_header_hashes_range_scans() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();

        let miner = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x09; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);
        let blk1 = make_block(
            &genesis,
            1_420_000_000,
            vec![make_coinbase(1, miner.script_pubkey(), 50_0000_0000)],
        );
        let blk2 = make_block(
            &blk1,
            1_420_000_150,
            vec![make_coinbase(2, miner.script_pubkey(), 50_0000_0000)],
        );
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        let desc = store.list_block_metas_desc(0, 2).unwrap();
        let heights: Vec<u32> = desc.iter().map(|m| m.height).collect();
        assert_eq!(heights, vec![2, 1, 0]);
        assert_eq!(store.list_block_metas_desc(2, 1).unwrap().len(), 0);

        let headers: Vec<(u32, HeaderMeta)> = [(&genesis, 0u32), (&blk1, 1), (&blk2, 2)]
            .into_iter()
            .map(|(b, h)| {
                (
                    h,
                    HeaderMeta {
                        hash: *b.block_hash().as_bytes(),
                        prev_hash: *b.header.prev_blockhash.as_bytes(),
                        merkle_root: *b.header.merkle_root.as_bytes(),
                        version: b.header.version,
                        time: b.header.time,
                        bits: b.header.bits,
                        pow_era: PowEra::from_header(&b.header),
                        chain_work: [0u8; 32],
                        pow_verified: true,
                    },
                )
            })
            .collect();
        store.put_headers_batch(&headers).unwrap();

        let hashes = store.list_header_hashes(1, 2).unwrap();
        assert_eq!(hashes, vec![(1, blk1.block_hash()), (2, blk2.block_hash())]);
        assert_eq!(store.list_header_hashes(2, 1).unwrap(), Vec::new());
    }
}
