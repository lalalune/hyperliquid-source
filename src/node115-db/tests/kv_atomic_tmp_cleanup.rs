use node115_db::rocks_db::{PersistentShardKvStore, RocksDbShard};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn failed_atomic_kv_write_removes_temporary_file() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hl-kv-tmp-leak-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let mut store = PersistentShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
    let kv_path = store.root_dir().join("default.kv");
    let tmp_path = store.root_dir().join("default.tmp");

    // Block rename by placing a directory at the target KV file path so File::create(&tmp),
    // write_all, and sync_all succeed, then fs::rename(&tmp, &kv_path) fails.
    fs::create_dir(&kv_path).unwrap();

    let err = store.put("default", b"k".to_vec(), b"v".to_vec());
    assert!(err.is_err(), "rename onto directory must fail");
    assert!(
        !tmp_path.exists(),
        "failed write_bytes_atomic leaked temporary file at {}",
        tmp_path.display()
    );
    assert_eq!(store.get("default", b"k"), None);

    drop(store);
    fs::remove_dir_all(&dir).unwrap();
}
