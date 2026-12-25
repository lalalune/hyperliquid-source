//! The integrated engine must use native RocksDB and restore its exact checkpoint contents.

use std::fs;
use std::path::PathBuf;

use evm::{EvmAccountRecord, ExecutorConfig, HyperEvmSpecId, L1Effect, Transaction, TxKind, U256};
use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine};
use node115_db::db_hub::DbKind;
use node115_db::rocks_db::{DbWriteBatchOp, RocksDbShard, ShardKvStore};
use node115_rocksdb_checkpoint::NativeShardKvStore;

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("hl-native-engine-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn put(key: &[u8], value: &[u8]) -> DbWriteBatchOp {
    DbWriteBatchOp::Put {
        cf: "default".into(),
        key: key.to_vec(),
        value: value.to_vec(),
    }
}

#[test]
fn native_layout_and_exact_checkpoint_repair_are_observable() {
    let dir = Dir::new("repair");
    let mut engine = NodeEngine::open_or_restore(ChainName::Local, &dir.0).unwrap();
    engine
        .apply_evm_kvs_pairs([(b"latest".to_vec(), 7u64.to_le_bytes().to_vec())])
        .unwrap();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    for shard in [RocksDbShard::EvmState, RocksDbShard::Exchange, RocksDbShard::Rpc] {
        assert!(
            dir.0.join(shard.dir_name()).join("CURRENT").is_file(),
            "{shard:?} did not initialize native RocksDB"
        );
        assert!(!dir.0.join(shard.dir_name()).join("default.kv").exists());
    }
    let mut native = NativeShardKvStore::open(&dir.0, RocksDbShard::EvmState).unwrap();
    native
        .write_batch(&[
            put(b"latest", b"corrupt"),
            put(b"stale", b"post-checkpoint"),
        ])
        .unwrap();
    drop(native);

    let engine = NodeEngine::open_or_restore(ChainName::Local, &dir.0).unwrap();
    assert_eq!(
        engine.persistent_evm_storage_get(b"latest"),
        Some(&7u64.to_le_bytes()[..])
    );
    assert_eq!(engine.persistent_evm_storage_get(b"stale"), None);
    drop(engine);

    let native = NativeShardKvStore::open(&dir.0, RocksDbShard::EvmState).unwrap();
    assert_eq!(native.keys("default").unwrap(), [b"latest".to_vec()]);
    assert_eq!(
        native.get("default", b"latest").unwrap(),
        Some(7u64.to_le_bytes().to_vec())
    );
}

#[test]
fn uncheckpointed_native_writes_roll_back_on_restart() {
    let dir = Dir::new("rollback");
    let mut engine = NodeEngine::open_or_restore(ChainName::Local, &dir.0).unwrap();
    engine
        .apply_evm_kvs_pairs([(b"latest".to_vec(), 1u64.to_le_bytes().to_vec())])
        .unwrap();
    engine.persist_checkpoint().unwrap();
    engine
        .apply_evm_kvs_pairs([
            (b"latest".to_vec(), 2u64.to_le_bytes().to_vec()),
            (b"only-in-2".to_vec(), b"x".to_vec()),
        ])
        .unwrap();
    drop(engine);

    let engine = NodeEngine::open_or_restore(ChainName::Local, &dir.0).unwrap();
    assert_eq!(
        engine.persistent_evm_storage_get(b"latest"),
        Some(&1u64.to_le_bytes()[..])
    );
    assert_eq!(engine.persistent_evm_storage_get(b"only-in-2"), None);
}

#[test]
fn native_shard_open_checks_the_group_before_creating_files() {
    use RocksDbShard::*;
    let dir = Dir::new("guards");
    // Isolate each case under its own parent directory so `"evmstate"` and
    // `"EvmState"` do not collide on case-insensitive filesystems (e.g. macOS APFS).
    for (idx, (shard, name, allowed)) in [
        (EvmState, "xEvmStatey", false),
        (EvmState, "evmstate", true),
        (EvmState, "Exchange", true),
        (Rpc, "xExchangey", false),
        (Exchange, "xRpcy", false),
        (Rpc, "EvmState", true),
    ]
    .into_iter()
    .enumerate()
    {
        let case_dir = dir.0.join(format!("case-{idx}"));
        fs::create_dir(&case_dir).unwrap();
        let home = case_dir.join(name);
        fs::create_dir(&home).unwrap();
        let result = NativeShardKvStore::open(&home, shard);
        if allowed {
            assert!(result.is_ok(), "{shard:?} at {name}");
            assert!(
                home.join(shard.dir_name()).join("CURRENT").is_file(),
                "{shard:?} at {name} did not initialize native RocksDB"
            );
        } else {
            assert_eq!(result.err().unwrap().kind(), std::io::ErrorKind::InvalidInput);
            assert!(!home.join(shard.dir_name()).exists());
        }
    }
}

#[test]
fn invalid_checkpoint_does_not_create_a_fresh_native_store() {
    let dir = Dir::new("corrupt");
    let row = dir.0.join("checkpoint/1");
    fs::create_dir_all(&row).unwrap();
    fs::write(row.join("CHECKPOINT_COMPLETE"), []).unwrap();
    fs::write(row.join("checkpoint.bin"), b"invalid").unwrap();
    assert!(NodeEngine::open_or_restore(ChainName::Local, &dir.0).is_err());
    for shard in [RocksDbShard::EvmState, RocksDbShard::Exchange, RocksDbShard::Rpc] {
        assert!(!dir.0.join(shard.dir_name()).join("CURRENT").exists());
    }
}

#[test]
fn engine_home_guard_rejects_reserved_shard_names_before_opening_any_store() {
    let dir = Dir::new("engine-guards");
    for name in ["xEvmStatey", "xExchangey", "xRpcy"] {
        let home = dir.0.join(name);
        fs::create_dir(&home).unwrap();
        assert!(
            NodeEngine::open_or_restore(ChainName::Local, &home).is_err(),
            "expected home `{name}` to be rejected"
        );
        for shard in [RocksDbShard::EvmState, RocksDbShard::Exchange, RocksDbShard::Rpc] {
            assert!(
                !home.join(shard.dir_name()).exists(),
                "{shard:?} directory created for rejected home `{name}`"
            );
        }
    }
}

#[test]
fn exchange_and_rpc_shards_persist_repair_and_roll_back_natively() {
    let dir = Dir::new("all-shards");
    let mut engine = NodeEngine::open_or_restore(ChainName::Local, &dir.0).unwrap();

    // Mutate Exchange state via a real block and Rpc state via a real HyperEVM block.
    engine
        .apply_block(NodeBlock {
            height: 1,
            round: 1,
            proposer_id: 0,
            tx_payload: b"exchange-tx-1".to_vec(),
            evm_kvs_writes: vec![(b"evm-k1".to_vec(), b"evm-v1".to_vec())],
        })
        .unwrap();

    let sender = [0x11u8; 20];
    let recipient = [0x22u8; 20];
    engine.evm_state_mut().set_account(
        sender,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    let mut tx = Transaction::legacy(
        sender,
        TxKind::Call(recipient),
        0,
        U256::from_u64(1_000),
        Vec::new(),
        50_000,
        U256::from_u64(200_000_000),
    );
    tx.hash = [0x41; 32];
    let mut sink: Vec<L1Effect> = Vec::new();
    engine
        .build_small_evm_block_and_apply_l1_effects(
            1_700_000_001,
            100_000_000,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[tx],
            None,
            &|_, _| false,
            &mut sink,
        )
        .unwrap();

    let block1 = engine.evm_block_at(1).unwrap().clone();
    let tx1_hash = block1.transactions[0].hash;
    let eb_key = DbKind::EvmBlocks.prefixed_key(&1u64.to_be_bytes());
    let en_key = DbKind::EvmBlockNumbers.prefixed_key(&block1.hash);
    let et_key = DbKind::EvmTxs.prefixed_key(&tx1_hash);

    assert!(engine.persistent_exchange_storage_get(b"exchange/head").is_some());
    assert!(engine.persistent_exchange_storage_get(b"exchange/ledgers").is_some());
    let block1_key = {
        let mut k = b"exchange/block/".to_vec();
        k.extend_from_slice(&1u64.to_be_bytes());
        k
    };
    assert!(engine.persistent_exchange_storage_get(&block1_key).is_some());
    let payload = engine.persistent_rpc_storage_get(&eb_key).unwrap();
    let row = node115_archive_block::checked::CheckedArchiveRow::decode(&payload).unwrap();
    let node115_archive_block::EvmBlockWire::Reth115(checked) = row.block;
    assert_eq!(checked.hash().0, block1.hash);
    assert_eq!(checked.body().transactions.len(), block1.transactions.len());
    assert_eq!(row.receipts.len(), block1.receipts.len());
    assert_eq!(engine.persistent_rpc_storage_get(&en_key), Some(vec![1]));
    let expected_et = vec![0x92, 1, 0];
    assert_eq!(
        engine.persistent_rpc_storage_get(&et_key),
        Some(expected_et.clone())
    );

    engine.persist_checkpoint().unwrap();
    let saved_head = engine
        .persistent_exchange_storage_get(b"exchange/head")
        .unwrap();
    let saved_eb = engine.persistent_rpc_storage_get(&eb_key).unwrap();
    drop(engine);

    // Tamper directly with native Exchange and Rpc RocksDB shards and add rogue keys.
    {
        let mut ex = NativeShardKvStore::open(&dir.0, RocksDbShard::Exchange).unwrap();
        ex.write_batch(&[
            put(b"exchange/head", b"corrupt-head"),
            put(b"exchange/rogue", b"stale"),
        ])
        .unwrap();
    }
    {
        let mut rpc = NativeShardKvStore::open(&dir.0, RocksDbShard::Rpc).unwrap();
        rpc.write_batch(&[
            put(&eb_key, b"corrupt-block"),
            // A previous reconstruction wrote fixed-width index values.
            put(&en_key, &1u64.to_be_bytes()),
            put(&et_key, &[1u64.to_be_bytes(), 0u64.to_be_bytes()].concat()),
            put(b"Eb-rogue", b"stale"),
        ])
        .unwrap();
    }

    // Reopening from the verified checkpoint repairs Exchange and Rpc atomically.
    let mut engine = NodeEngine::open_or_restore(ChainName::Local, &dir.0).unwrap();
    assert_eq!(
        engine.persistent_exchange_storage_get(b"exchange/head"),
        Some(saved_head.clone())
    );
    assert_eq!(engine.persistent_exchange_storage_get(b"exchange/rogue"), None);
    assert_eq!(
        engine.persistent_rpc_storage_get(&eb_key),
        Some(saved_eb.clone())
    );
    assert_eq!(engine.persistent_rpc_storage_get(&en_key), Some(vec![1]));
    assert_eq!(engine.persistent_rpc_storage_get(&et_key), Some(expected_et));
    assert_eq!(engine.persistent_rpc_storage_get(b"Eb-rogue"), None);

    // Apply uncheckpointed block 2 and EVM block 2, then drop without checkpointing.
    engine
        .apply_block(NodeBlock {
            height: 2,
            round: 2,
            proposer_id: 0,
            tx_payload: b"exchange-tx-2".to_vec(),
            evm_kvs_writes: vec![(b"evm-k2".to_vec(), b"evm-v2".to_vec())],
        })
        .unwrap();
    let block2_key = {
        let mut k = b"exchange/block/".to_vec();
        k.extend_from_slice(&2u64.to_be_bytes());
        k
    };
    assert!(engine.persistent_exchange_storage_get(&block2_key).is_some());
    let mut tx2 = Transaction::legacy(
        sender,
        TxKind::Call(recipient),
        1,
        U256::from_u64(500),
        Vec::new(),
        50_000,
        U256::from_u64(200_000_000),
    );
    tx2.hash = [0x42; 32];
    engine
        .build_small_evm_block_and_apply_l1_effects(
            1_700_000_002,
            100_000_000,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[tx2],
            None,
            &|_, _| false,
            &mut sink,
        )
        .unwrap();
    let eb2_key = DbKind::EvmBlocks.prefixed_key(&2u64.to_be_bytes());
    assert!(engine.persistent_rpc_storage_get(&eb2_key).is_some());
    drop(engine);

    // Restart rolls back uncheckpointed Exchange, Rpc, and EvmState writes to height 1.
    let reopened = NodeEngine::open_or_restore(ChainName::Local, &dir.0).unwrap();
    assert_eq!(reopened.latest_height(), 1);
    assert_eq!(reopened.persistent_evm_storage_get(b"evm-k2"), None);
    assert_eq!(
        reopened.persistent_exchange_storage_get(b"exchange/head"),
        Some(saved_head)
    );
    assert_eq!(reopened.persistent_exchange_storage_get(&block2_key), None);
    assert_eq!(reopened.persistent_rpc_storage_get(&eb_key), Some(saved_eb));
    assert_eq!(reopened.persistent_rpc_storage_get(&eb2_key), None);
}
