use node115_db::rocks_db::{DbWriteBatchOp, PersistentShardKvStore, RocksDbShard};
use std::{fs, time::{SystemTime, UNIX_EPOCH}};

#[test]
fn failed_batch_flush_keeps_live_values_consistent_with_completed_file_writes() {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("hl-batch-flush-{}-{n}", std::process::id()));
    let mut store = PersistentShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
    store.put("EvmStateAccounts", b"a".to_vec(), b"old-a".to_vec()).unwrap();
    store.put("EvmStateContracts", b"b".to_vec(), b"old-b".to_vec()).unwrap();
    let block = store.root_dir().join("EvmStateContracts.tmp");
    fs::create_dir(&block).unwrap();
    let result = store.write_batch(&[
        DbWriteBatchOp::Put { cf: "EvmStateAccounts".into(), key: b"a".to_vec(), value: b"new-a".to_vec() },
        DbWriteBatchOp::Put { cf: "EvmStateContracts".into(), key: b"b".to_vec(), value: b"new-b".to_vec() },
    ]);
    assert!(result.is_err());
    let live = (store.get("EvmStateAccounts", b"a").unwrap().to_vec(), store.get("EvmStateContracts", b"b").unwrap().to_vec());
    fs::remove_dir(&block).unwrap();
    store.put("EvmStateContracts", b"later".to_vec(), b"ok".to_vec()).unwrap();
    let reopened = PersistentShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
    let disk = (reopened.get("EvmStateAccounts", b"a").unwrap().to_vec(), reopened.get("EvmStateContracts", b"b").unwrap().to_vec());
    assert_eq!(disk, (b"new-a".to_vec(), b"old-b".to_vec()));
    assert_eq!(live, disk, "failed flush must not leave unpersisted updates in memory");
    drop(reopened); drop(store); fs::remove_dir_all(dir).unwrap();
}
