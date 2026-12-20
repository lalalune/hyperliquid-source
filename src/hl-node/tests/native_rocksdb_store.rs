//! The integrated engine must use native RocksDB and restore its exact checkpoint contents.

use std::fs;
use std::path::PathBuf;

use global_constants::ChainName;
use hl_node::engine::NodeEngine;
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

    assert!(dir.0.join("EvmState/CURRENT").is_file());
    assert!(!dir.0.join("EvmState/default.kv").exists());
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
    assert!(!dir.0.join("EvmState/CURRENT").exists());
}
