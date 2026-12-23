// Linux x86-64, synthetic keys only. Compiled against the repository's Rust libraries.
use node115_db::{
    db_hub::DbKind,
    rocks_db::{DbWriteBatchOp, RocksDbShard, ShardKvStore},
};
use node115_rocksdb_checkpoint::NativeShardKvStore;
use node115_storage_key_builder::build_storage_key;
use std::{cell::RefCell, env, slice};

#[derive(Debug, PartialEq)]
struct Write([u64; 8], u32, Vec<u8>);
thread_local! {
    static CALLS: RefCell<Vec<Write>> = const { RefCell::new(Vec::new()) };
    static FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// probe.cc provides eight initialized integers and a string valid for this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn observe_write(
    fields: *const [u64; 8],
    count: u32,
    ptr: *const u8,
    len: usize,
) -> bool {
    let write = unsafe { Write(*fields, count, slice::from_raw_parts(ptr, len).to_vec()) };
    CALLS.with_borrow_mut(|log| log.push(write));
    FAIL.get()
}

fn take() -> Vec<Write> {
    CALLS.take()
}

fn target() -> [u64; 8] {
    env!("TARGET_FIELDS")
        .split(',')
        .map(|v| v.parse().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

#[test]
fn adapter_to_write() {
    let home = env::temp_dir().join("shard");
    let mut db = NativeShardKvStore::open(&home, RocksDbShard::EvmState).unwrap();
    // Es is a chosen prefix. This test does not infer the caller's dynamic prefix.
    let key = build_storage_key(
        DbKind::EvmStateStorage.prefix_bytes(),
        &[0x15; 20],
        [1, 2, 3, 4],
    );
    let delete = DbWriteBatchOp::Delete {
        cf: "default".into(),
        key: key.clone(),
    };
    db.write_batch(std::slice::from_ref(&delete)).unwrap();
    assert_eq!(take(), [Write(target(), 1, key.clone())]);
    let wrong = DbWriteBatchOp::Delete {
        cf: "other".into(),
        key: key.clone(),
    };
    assert!(db.write_batch(&[delete.clone(), wrong]).is_err());
    assert!(take().is_empty());

    FAIL.set(true);
    let err = db.write_batch(&[delete]).unwrap_err();
    assert_eq!(err.to_string(), "fixture write failed");
    assert_eq!(take(), [Write(target(), 1, key)]);
    FAIL.set(false);
    // Keep the difference with the target count guard observable.
    db.write_batch(&[]).unwrap();
    assert_eq!(take(), [Write(target(), 0, vec![])]);
    println!(
        "delete fields {:?}, invalid family preflight, error propagated, empty batch submitted",
        target()
    );
}

#[test]
fn nondefault_controls() {
    let db = rocksdb::DB::open(
        &rocksdb::Options::default(),
        env::temp_dir().join("controls"),
    )
    .unwrap();
    for i in 0..2 {
        let mut o = rocksdb::WriteOptions::default();
        if i == 0 {
            o.set_sync(true);
        } else {
            o.disable_wal(true);
        }
        db.write_opt(rocksdb::WriteBatch::default(), &o).unwrap();
        let mut changed = target();
        changed[i] = 1;
        assert_ne!(changed, target());
        assert_eq!(take(), [Write(changed, 0, vec![])]);
    }
}

// Include the checkout's function unchanged. Only the I/O variant is reachable.
use std::collections::BTreeMap;
#[derive(Debug)]
enum EngineError {
    Io(std::io::Error),
}
include!(concat!(env!("OUT_DIR"), "/repair.rs"));

struct Live(NativeShardKvStore, Vec<Vec<u8>>);
impl ShardKvStore for Live {
    fn keys(&self, family: &str) -> std::io::Result<Vec<Vec<u8>>> {
        assert_eq!(family, "default");
        Ok(self.1.clone())
    }
    fn get(&self, _: &str, _: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
        panic!("empty expected state must not read values")
    }
    fn write_batch(&mut self, ops: &[DbWriteBatchOp]) -> std::io::Result<()> {
        self.0.write_batch(ops)
    }
}

#[test]
fn engine_repair() {
    let stale = build_storage_key(b"Es", &[0; 20], [0, 0, 0, u64::MAX]);
    let repair = |keys| {
        let store =
            NativeShardKvStore::open(&env::temp_dir().join("repair"), RocksDbShard::EvmState)
                .unwrap();
        reset_live_store(Box::new(Live(store, keys)), &BTreeMap::new())
    };
    drop(repair(vec![]).unwrap());
    assert!(take().is_empty());
    drop(repair(vec![stale.clone()]).unwrap());
    assert_eq!(take(), [Write(target(), 1, stale.clone())]);
    FAIL.set(true);
    let EngineError::Io(err) = repair(vec![stale.clone()]).err().unwrap();
    assert_eq!(err.to_string(), "fixture write failed");
    assert_eq!(take(), [Write(target(), 1, stale)]);
    FAIL.set(false);
    println!(
        "engine no-op 0 writes, one stale key 1 delete, injected error reached EngineError::Io"
    );
}
