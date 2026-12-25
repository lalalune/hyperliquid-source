#![forbid(unsafe_code)]
//! Real native RocksDB 8.1.1 crash-durability, SIGKILL, interrupted-receipt retry,
//! and corruption fail-closed integration tests for node #115 storage (#3910).

use node115_db::{
    db_home::DbHome,
    rocks_db::{DbWriteBatchOp, RocksDbShard, ShardKvStore},
};
use node115_rocksdb_checkpoint::NativeShardKvStore;
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Duration,
};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "hl115-rocksdb-durability-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Helper entry point invoked via self-re-exec for SIGKILL tests.
#[test]
fn sigkill_child_helper_noop_unless_selected() {
    let Ok(mode) = env::var("HL115_DURABILITY_CHILD_MODE") else {
        return;
    };
    let dir = PathBuf::from(env::var("HL115_DURABILITY_CHILD_DIR").expect("child dir"));
    match mode.as_str() {
        "commit_then_wait" => {
            let mut store = NativeShardKvStore::open(&dir, RocksDbShard::Exchange)
                .expect("child open Exchange");
            store
                .write_batch(&[
                    DbWriteBatchOp::Put {
                        cf: "default".into(),
                        key: b"height:100".to_vec(),
                        value: b"state_v1".to_vec(),
                    },
                    DbWriteBatchOp::Put {
                        cf: "default".into(),
                        key: b"height:101".to_vec(),
                        value: b"state_v2".to_vec(),
                    },
                    DbWriteBatchOp::Put {
                        cf: "default".into(),
                        key: b"obsolete".to_vec(),
                        value: b"gone".to_vec(),
                    },
                ])
                .expect("child batch 1");
            store
                .write_batch(&[DbWriteBatchOp::Delete {
                    cf: "default".into(),
                    key: b"obsolete".to_vec(),
                }])
                .expect("child batch 2");
            println!("HL115_CHILD_READY");
            let _ = std::io::stdout().flush();
            // Stay alive holding RocksDB open until parent sends SIGKILL.
            thread::sleep(Duration::from_secs(60));
        }
        "partial_receipt_then_wait" => {
            let home = DbHome::new(&dir).expect("DbHome::new");
            let mut store = NativeShardKvStore::open_evm_receipt(&home, 777)
                .expect("child open evm receipt");
            store
                .put_page([
                    (b"stale:001".to_vec(), b"partial_page_1".to_vec()),
                    (b"stale:002".to_vec(), b"partial_page_2".to_vec()),
                ])
                .expect("child put_page");
            println!("HL115_CHILD_READY");
            let _ = std::io::stdout().flush();
            thread::sleep(Duration::from_secs(60));
        }
        other => panic!("unexpected child mode: {other}"),
    }
}

fn spawn_and_sigkill_when_ready(mode: &str, dir: &Path) {
    let exe = env::current_exe().expect("current_exe");
    let mut child = Command::new(exe)
        .args(["--exact", "sigkill_child_helper_noop_unless_selected", "--nocapture"])
        .env("HL115_DURABILITY_CHILD_MODE", mode)
        .env("HL115_DURABILITY_CHILD_DIR", dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child");

    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;
    while reader.read_line(&mut line).expect("read child stdout") > 0 {
        if line.trim() == "HL115_CHILD_READY" {
            ready = true;
            break;
        }
        line.clear();
    }
    assert!(ready, "child did not signal HL115_CHILD_READY");

    // Send real SIGKILL while RocksDB holds the open DB & WAL without clean Drop.
    child.kill().expect("SIGKILL child");
    let status = child.wait().expect("wait child");
    assert!(!status.success(), "SIGKILL child must not exit 0");
}

#[test]
fn committed_write_batch_survives_sigkill_and_reopens() {
    let dir = TempDir::new("sigkill-commit");
    spawn_and_sigkill_when_ready("commit_then_wait", dir.path());

    assert!(dir.path().join("Exchange/CURRENT").is_file());
    let store = NativeShardKvStore::open(dir.path(), RocksDbShard::Exchange)
        .expect("reopen Exchange after SIGKILL");
    assert_eq!(
        store.get("default", b"height:100").unwrap(),
        Some(b"state_v1".to_vec())
    );
    assert_eq!(
        store.get("default", b"height:101").unwrap(),
        Some(b"state_v2".to_vec())
    );
    assert_eq!(store.get("default", b"obsolete").unwrap(), None);
    assert_eq!(
        store.keys("default").unwrap(),
        vec![b"height:100".to_vec(), b"height:101".to_vec()]
    );
}

#[test]
fn interrupted_evm_receipt_retries_cleanly_after_sigkill() {
    let dir = TempDir::new("sigkill-receipt");
    let home = DbHome::new(dir.path()).expect("DbHome::new");
    spawn_and_sigkill_when_ready("partial_receipt_then_wait", dir.path());

    // Partial receipt directory exists without completion marker; retry must clear stale data.
    let ckpt_dir = home.checkpoint_dir_for_height(777);
    assert!(ckpt_dir.join("EvmState/CURRENT").is_file());
    NativeShardKvStore::remove_evm_receipt(&home, 777).expect("remove stale receipt");
    assert!(!ckpt_dir.exists());

    let mut fresh = NativeShardKvStore::open_evm_receipt(&home, 777).expect("reopen clean receipt");
    fresh
        .put_page([
            (b"clean:001".to_vec(), b"final_1".to_vec()),
            (b"clean:002".to_vec(), b"final_2".to_vec()),
        ])
        .expect("put_page fresh");
    fresh.compact_all();
    drop(fresh);

    let reopened = NativeShardKvStore::open_evm_receipt(&home, 777).expect("reopen compacted");
    assert_eq!(reopened.get("default", b"stale:001").unwrap(), None);
    assert_eq!(
        reopened.get("default", b"clean:001").unwrap(),
        Some(b"final_1".to_vec())
    );
    assert_eq!(
        reopened.keys("default").unwrap(),
        vec![b"clean:001".to_vec(), b"clean:002".to_vec()]
    );
}

#[test]
fn corrupted_current_and_manifest_fail_closed() {
    // Control 1: truncated CURRENT file must fail closed on reopen.
    let dir1 = TempDir::new("corrupt-current-trunc");
    {
        let mut s = NativeShardKvStore::open(dir1.path(), RocksDbShard::Rpc).unwrap();
        s.write_batch(&[DbWriteBatchOp::Put {
            cf: "default".into(),
            key: b"k".to_vec(),
            value: b"v".to_vec(),
        }])
        .unwrap();
    }
    fs::write(dir1.path().join("Rpc/CURRENT"), b"").unwrap();
    assert!(
        NativeShardKvStore::open(dir1.path(), RocksDbShard::Rpc).is_err(),
        "truncated CURRENT must fail closed"
    );

    // Control 2: CURRENT pointing to nonexistent MANIFEST must fail closed.
    let dir2 = TempDir::new("corrupt-current-bad-ptr");
    {
        let mut s = NativeShardKvStore::open(dir2.path(), RocksDbShard::Rpc).unwrap();
        s.write_batch(&[DbWriteBatchOp::Put {
            cf: "default".into(),
            key: b"k".to_vec(),
            value: b"v".to_vec(),
        }])
        .unwrap();
    }
    fs::write(dir2.path().join("Rpc/CURRENT"), b"MANIFEST-999999\n").unwrap();
    assert!(
        NativeShardKvStore::open(dir2.path(), RocksDbShard::Rpc).is_err(),
        "bogus CURRENT manifest pointer must fail closed"
    );

    // Control 3: corrupted MANIFEST payload must fail closed.
    let dir3 = TempDir::new("corrupt-manifest-bytes");
    {
        let mut s = NativeShardKvStore::open(dir3.path(), RocksDbShard::Rpc).unwrap();
        s.write_batch(&[DbWriteBatchOp::Put {
            cf: "default".into(),
            key: b"k".to_vec(),
            value: b"v".to_vec(),
        }])
        .unwrap();
    }
    let manifest_name = fs::read_to_string(dir3.path().join("Rpc/CURRENT"))
        .unwrap()
        .trim()
        .to_owned();
    let manifest_path = dir3.path().join("Rpc").join(&manifest_name);
    fs::write(&manifest_path, vec![0xFFu8; 64]).unwrap();
    assert!(
        NativeShardKvStore::open(dir3.path(), RocksDbShard::Rpc).is_err(),
        "corrupted MANIFEST bytes must fail closed"
    );
}

#[test]
fn all_three_shards_atomic_batch_rejects_mixed_invalid_cf() {
    let dir = TempDir::new("three-shards-atomic");
    for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc, RocksDbShard::EvmState] {
        let mut s = NativeShardKvStore::open(dir.path(), shard).expect("open shard");
        // Mixed batch with valid Put followed by invalid CF must apply NEITHER op.
        let err = s
            .write_batch(&[
                DbWriteBatchOp::Put {
                    cf: "default".into(),
                    key: b"uncommitted".to_vec(),
                    value: b"should_not_persist".to_vec(),
                },
                DbWriteBatchOp::Put {
                    cf: "bogus_cf".into(),
                    key: b"x".to_vec(),
                    value: b"y".to_vec(),
                },
            ])
            .expect_err("invalid CF in batch must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(s.get("default", b"uncommitted").unwrap(), None);

        // Valid batch commits and survives reopen.
        s.write_batch(&[DbWriteBatchOp::Put {
            cf: "default".into(),
            key: b"committed".to_vec(),
            value: format!("{shard:?}").into_bytes(),
        }])
        .unwrap();
        drop(s);

        let reopened = NativeShardKvStore::open(dir.path(), shard).expect("reopen shard");
        assert_eq!(
            reopened.get("default", b"committed").unwrap(),
            Some(format!("{shard:?}").into_bytes())
        );
        assert_eq!(reopened.get("default", b"uncommitted").unwrap(), None);
    }
}
