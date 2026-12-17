use node115_db::rocks_db::{PersistentShardKvStore, RocksDbShard};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn checkpoint_retry_preserves_an_existing_typed_marker_file() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hl-markers-{}-{nanos}", std::process::id()));
    let shard = RocksDbShard::EvmState;
    let mut store = PersistentShardKvStore::open(&dir.join("local"), shard).unwrap();
    store
        .put(
            "default",
            b"fixture-key".to_vec(),
            b"fixture-value".to_vec(),
        )
        .unwrap();
    let checkpoint = dir.join("checkpoint").join("42");
    let marker = shard.checkpoint_complete_marker_path(&checkpoint);
    store.create_checkpoint(&checkpoint).unwrap();
    assert_eq!(fs::read(&marker).unwrap(), b"");

    fs::write(&marker, b"existing offline marker").unwrap();
    store.create_checkpoint(&checkpoint).unwrap();
    let observed = fs::read(&marker).unwrap();
    let opened = PersistentShardKvStore::open(&checkpoint, shard).unwrap();
    assert_eq!(
        opened.get("default", b"fixture-key").unwrap(),
        b"fixture-value"
    );
    assert!(checkpoint.join("CHECKPOINT_COMPLETE").is_file());
    drop(opened);
    drop(store);
    fs::remove_dir_all(dir).unwrap();

    assert_eq!(
        observed, b"existing offline marker",
        "retry replaced the existing typed marker"
    );
}

#[test]
fn completed_evm_retry_does_not_recopy_live_data_or_publish_a_global_marker() {
    let home = std::env::temp_dir().join(format!("db-typed-retry-{}", std::process::id()));
    fs::create_dir(&home).unwrap();
    let shard = RocksDbShard::EvmState;
    let mut store = PersistentShardKvStore::open(&home.join("live"), shard).unwrap();
    let key = b"balance";
    let checkpoint = home.join("checkpoint/123");
    let global = checkpoint.join("CHECKPOINT_COMPLETE");
    let typed = shard.checkpoint_complete_marker_path(&checkpoint);
    store.put("default", key.to_vec(), vec![1]).unwrap();
    let original = store.create_checkpoint(&checkpoint).unwrap();
    fs::remove_file(&global).unwrap();
    store.put("default", key.to_vec(), vec![2]).unwrap();
    assert_eq!(store.create_checkpoint(&checkpoint).unwrap(), original);
    let reopened = PersistentShardKvStore::open(&checkpoint, shard).unwrap();
    let contents = reopened.get("default", key).unwrap().to_vec();
    let published = global.exists();
    fs::remove_file(&typed).unwrap();
    // The node tests a regular typed marker. A global file alone cannot skip this copy.
    fs::write(&global, b"").unwrap();
    store.create_checkpoint(&checkpoint).unwrap();
    let replaced = PersistentShardKvStore::open(&checkpoint, shard).unwrap();
    assert_eq!(replaced.get("default", key).unwrap(), &[2]);
    fs::remove_dir_all(&home).unwrap();
    assert_eq!(contents, [1]);
    assert!(!published);
}
