use super::{DbWriteBatchOp, PersistentShardKvStore, RocksDbShard};
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn failed_batch_flush_keeps_live_values_consistent_with_completed_file_writes() {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hl-batch-flush-{}-{n}", std::process::id()));
    let mut store = PersistentShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
    // The native EVM shard uses only the default family. Inject a second
    // family here to exercise partial persistence in the offline fixture.
    store.data.insert("synthetic".into(), Default::default());
    store
        .put("default", b"a".to_vec(), b"old-a".to_vec())
        .unwrap();
    store
        .put("synthetic", b"b".to_vec(), b"old-b".to_vec())
        .unwrap();
    let block = store.root_dir().join("synthetic.tmp");
    fs::create_dir(&block).unwrap();
    let result = store.write_batch(&[
        DbWriteBatchOp::Put {
            cf: "default".into(),
            key: b"a".to_vec(),
            value: b"new-a".to_vec(),
        },
        DbWriteBatchOp::Put {
            cf: "synthetic".into(),
            key: b"b".to_vec(),
            value: b"new-b".to_vec(),
        },
    ]);
    assert!(result.is_err());
    let live = (
        store.get("default", b"a").unwrap().to_vec(),
        store.get("synthetic", b"b").unwrap().to_vec(),
    );
    fs::remove_dir(&block).unwrap();
    store
        .put("synthetic", b"later".to_vec(), b"ok".to_vec())
        .unwrap();
    let reopened = PersistentShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
    let disk = (
        reopened.get("default", b"a").unwrap().to_vec(),
        super::read_kv_file(&reopened.root_dir().join("synthetic.kv")).unwrap()[b"b".as_slice()]
            .clone(),
    );
    assert_eq!(disk, (b"new-a".to_vec(), b"old-b".to_vec()));
    assert_eq!(
        live, disk,
        "failed flush must not leave unpersisted updates in memory"
    );
    drop(reopened);
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}
