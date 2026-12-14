use node115_db::rocks_db::{PersistentShardKvStore, RocksDbShard};
use std::{fs, time::{SystemTime, UNIX_EPOCH}};

#[test]
fn failed_shard_checkpoint_overwrite_revokes_completion_markers() {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let base = std::env::temp_dir().join(format!("hl-shard-checkpoint-{}-{n}", std::process::id()));
    let mut store = PersistentShardKvStore::open(&base.join("db"), RocksDbShard::Exchange).unwrap();
    store.put("default", b"key".to_vec(), b"old".to_vec()).unwrap();
    let checkpoint = base.join("checkpoint");
    store.create_checkpoint(&checkpoint).unwrap();
    store.put("default", b"key".to_vec(), b"new".to_vec()).unwrap();
    let blocked = checkpoint.join("Exchange/default.tmp");
    fs::create_dir(&blocked).unwrap();
    assert!(store.create_checkpoint(&checkpoint).is_err());
    assert!(!checkpoint.join("CHECKPOINT_COMPLETE").exists());
    assert!(!checkpoint.join("CHECKPOINT_COMPLETE_EXCHANGE").exists());
    fs::remove_dir(blocked).unwrap();
    store.create_checkpoint(&checkpoint).unwrap();
    assert!(checkpoint.join("CHECKPOINT_COMPLETE").is_file());
    assert!(checkpoint.join("CHECKPOINT_COMPLETE_EXCHANGE").is_file());
    fs::remove_dir_all(base).unwrap();
}
