//! Offline EVM receipt with native RocksDB. No sockets or captured data.
use bincode_fork::ByteVec;
use hl_node::gossip::NativeEvmCheckpointStore;
use net_utils::{EvmKvsMsg, GreetingHash};
use node_runtime::{
    Chain, EvmCheckpointHome, EvmCheckpointStore, GossipStateRestore, NodeError,
    connections::AdmittedState,
};
use node115_abci::abci_hash::{ReductionNode, compute_reduction_node_root};
use node115_db::{
    db_home::{DbHome, publish::STAGING_DIR},
    rocks_db::{RocksDbShard::EvmState, ShardKvStore},
};
use node115_rocksdb_checkpoint::NativeShardKvStore;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Tree(PathBuf);
impl Tree {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "hl115-evm-receipt-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn home(&self) -> EvmCheckpointHome {
        EvmCheckpointHome(self.0.to_str().unwrap().into())
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn row(key: &[u8], value: &[u8]) -> (ByteVec, ByteVec) {
    (ByteVec(key.to_vec()), ByteVec(value.to_vec()))
}

fn marker(dir: &Path) -> PathBuf {
    EvmState.checkpoint_complete_marker_path(dir)
}

// Supply a synthetic decoder and capture to exercise the public post-admission
// receiver. No peer authentication or real state serialization is implied.
struct Restore;

impl GossipStateRestore for Restore {
    type Decoded = ();
    type State = Vec<u8>;

    fn decode(bytes: &[u8]) -> Option<(u64, ())> {
        Some((u64::from_le_bytes(bytes.try_into().ok()?), ()))
    }

    fn build(&mut self, _: (), home: &EvmCheckpointHome, height: u64) -> (Chain, Self::State) {
        let dir = PathBuf::from(home.directory(height));
        assert_eq!(fs::read(marker(&dir)).unwrap(), b"");
        let db_path = dir.join("EvmState");
        assert!(db_path.join("CURRENT").is_file());
        let files: Vec<_> = fs::read_dir(&db_path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert!(
            files
                .iter()
                .any(|p| p.extension().is_some_and(|s| s == "sst"))
        );
        let opts = files
            .iter()
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("OPTIONS-")
            })
            .max()
            .unwrap();
        let options = fs::read_to_string(opts).unwrap();
        for setting in [
            "disable_auto_compactions=true",
            "num_levels=2",
            "level0_stop_writes_trigger=1073741824",
            "target_file_size_base=268435456",
            "max_write_buffer_number=6",
        ] {
            assert!(options.lines().any(|l| l.trim() == setting), "{setting}");
        }
        // Reopen with the normal live profile. The receiver must already have
        // released its exclusive RocksDB handle.
        let db = NativeShardKvStore::open(&dir, EvmState).unwrap();
        assert_eq!(db.keys("default").unwrap(), [vec![], vec![0, 255]]);
        assert_eq!(db.get("default", b"").unwrap(), Some(vec![]));
        (Chain::Local, db.get("default", &[0, 255]).unwrap().unwrap())
    }

    fn capture(&mut self, state: &Vec<u8>) -> ReductionNode {
        ReductionNode::Leaf([state[0]; 32])
    }
}

fn receive(
    tree: &Tree,
    height: u64,
    expected: u8,
    read: impl FnMut(u64) -> Result<EvmKvsMsg, String>,
) -> Result<u64, NodeError> {
    let home = tree.home();
    let mut store = NativeEvmCheckpointStore::new(&home).unwrap();
    let root = compute_reduction_node_root(&ReductionNode::Leaf([expected; 32])).unwrap();
    let admitted = AdmittedState {
        height,
        serialized_state: ByteVec(height.to_le_bytes().to_vec()),
        l1_hash: [0; 32],
        abci_digest: root,
        hash: Box::new(GreetingHash::Maps {
            first: [0; 32],
            last: root,
            left: vec![],
            right: vec![],
        }),
    };
    home.restore_admitted(admitted, read, Chain::Local, &mut store, &mut Restore)
        .map(|result| result.evm_bytes)
}

fn completed(tree: &Tree, height: u64, expected: u8) -> Result<u64, NodeError> {
    let dir = PathBuf::from(tree.home().directory(height));
    let mut pages = [
        EvmKvsMsg::Batch(vec![row(b"", b""), row(&[0, 255], &[1])]),
        EvmKvsMsg::Batch(vec![row(&[0, 255], &[2]), row(&[0, 255], &[3])]),
        EvmKvsMsg::Done,
    ]
    .into_iter();
    receive(tree, height, expected, |limit| {
        assert_eq!(limit, 4_000_000);
        assert!(!marker(&dir).exists());
        Ok(pages.next().unwrap())
    })
}

#[test]
fn bulk_load_compact_publish_reopen_and_prune() {
    let tree = Tree::new();
    let db = DbHome::new(&tree.0).unwrap();
    let old = db.checkpoint_dir_for_height(0);
    fs::create_dir_all(&old).unwrap();
    fs::write(old.join("stale"), b"x").unwrap();
    assert_eq!(completed(&tree, 0, 3).unwrap(), 137);
    assert!(!old.join("stale").exists());
    assert_eq!(completed(&tree, u64::MAX, 3).unwrap(), 137);
    assert!(tree.0.join("tmp").join(STAGING_DIR).is_dir());
    let latest = db.find_checkpoint_at(u64::MAX).unwrap();
    assert_eq!(latest.path, db.checkpoint_dir_for_height(u64::MAX));
    db.prune_checkpoints_with(1, |dir| fs::remove_dir_all(dir), |_| panic!("retry"))
        .unwrap();
    assert!(!old.exists());
    let db = NativeShardKvStore::open(&latest.path, EvmState).unwrap();
    assert_eq!(db.get("default", &[0, 255]).unwrap(), Some(vec![3]));
}

#[test]
fn failed_read_empty_page_and_root_mismatch_remove_only_the_failed_height() {
    let tree = Tree::new();
    let home = tree.home();
    let prior = PathBuf::from(home.directory(7));
    let failed = PathBuf::from(home.directory(8));
    completed(&tree, 7, 3).unwrap();
    for last in [Err("truncated".to_owned()), Ok(EvmKvsMsg::Batch(vec![]))] {
        let mut pages = [Ok(EvmKvsMsg::Batch(vec![row(b"k", b"v")])), last].into_iter();
        let result = receive(&tree, 8, 3, |_| pages.next().unwrap());
        assert!(matches!(result, Err(NodeError::EvmKvsRead(_))));
        assert!(pages.next().is_none());
        assert!(!failed.exists());
        assert!(marker(&prior).is_file());
    }
    assert!(matches!(
        completed(&tree, 8, 4),
        Err(NodeError::AbciDigestMismatch { .. })
    ));
    assert!(!failed.exists());
    assert!(marker(&prior).is_file());
}

#[test]
fn only_receiver_paths_inside_the_private_tree_are_accepted() {
    let tree = Tree::new();
    let home = tree.home();
    let mut store = NativeEvmCheckpointStore::new(&home).unwrap();
    let dir = home.directory(7);
    fs::create_dir_all(&dir).unwrap();
    for name in ["+7", "07", "7/.", "8/../7", "18446744073709551616"] {
        let path = format!("{}/checkpoint/{name}", home.0);
        assert!(store.remove_dir(&path).is_err());
        assert!(store.open_evm(&format!("{path}/EvmState")).is_err());
        assert!(
            store
                .write_empty_marker(&format!("{path}/CHECKPOINT_COMPLETE_EVMSTATE"))
                .is_err()
        );
    }
    assert!(Path::new(&dir).is_dir());
    assert!(!marker(Path::new(&dir)).exists());
    let other = Tree::new();
    let other_dir = other.home().directory(7);
    fs::create_dir_all(&other_dir).unwrap();
    assert!(store.remove_dir(&other_dir).is_err());
    assert!(Path::new(&other_dir).is_dir());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&other_dir, format!("{dir}/EvmState")).unwrap();
        assert!(store.open_evm(&format!("{dir}/EvmState")).is_err());
        assert!(!Path::new(&other_dir).join("CURRENT").exists());
    }
}

// Kill a rebuilt test process after two acknowledged native writes and
// before Done. This never starts either captured executable.
#[cfg(unix)]
fn kill_after_two_pages(test_name: &str) -> Tree {
    use std::{
        os::unix::process::ExitStatusExt,
        process::Command,
        thread,
        time::{Duration, Instant},
    };
    const CHILD: &str = "HL115_RECEIPT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let dir = std::env::current_dir().unwrap();
        assert!(
            dir.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("hl115-evm-receipt-")
        );
        let home = EvmCheckpointHome(dir.to_str().unwrap().into());
        let mut store = NativeEvmCheckpointStore::new(&home).unwrap();
        let mut db = store
            .open_evm(&format!("{}/EvmState", home.directory(8)))
            .unwrap();
        store.submit(&mut db, vec![row(b"k", b"previous")]).unwrap();
        store
            .submit(
                &mut db,
                vec![row(b"k", b"final"), row(b"large", &[7; 70_000])],
            )
            .unwrap();
        fs::write(dir.join("written"), b"").unwrap();
        thread::sleep(Duration::from_secs(90));
        std::process::exit(1);
    }

    let tree = Tree::new();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD, "1")
        .current_dir(&tree.0)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !tree.0.join("written").exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "child exited before writing"
        );
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("timeout waiting for native writes");
        }
        thread::sleep(Duration::from_millis(20));
    }
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(9));
    let home = DbHome::new(&tree.0).unwrap();
    assert!(home.find_checkpoint_at(8).is_none());
    assert!(
        home.checkpoint_dir_for_height(8)
            .join("EvmState/CURRENT")
            .is_file()
    );
    tree
}

#[cfg(unix)]
#[test]
fn killed_before_done_recovers_wal_without_publishing() {
    let tree = kill_after_two_pages("killed_before_done_recovers_wal_without_publishing");
    let dir = PathBuf::from(tree.home().directory(8));
    let db = NativeShardKvStore::open(&dir, EvmState).unwrap();
    assert_eq!(db.get("default", b"k").unwrap().unwrap(), b"final");
    assert_eq!(
        db.get("default", b"large").unwrap().unwrap(),
        vec![7; 70_000]
    );
    drop(db);
    assert!(!marker(&dir).exists());
    // A fresh receipt replaces the unmarked database, including both keys.
    completed(&tree, 8, 3).unwrap();
}

#[cfg(unix)]
#[test]
fn incomplete_last_wal_fragment_does_not_install_half_a_page() {
    let tree = kill_after_two_pages("incomplete_last_wal_fragment_does_not_install_half_a_page");
    let dir = PathBuf::from(tree.home().directory(8));
    let logs: Vec<_> = fs::read_dir(dir.join("EvmState"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "log"))
        .filter(|p| p.metadata().unwrap().len() >= 70_000)
        .collect();
    assert_eq!(logs.len(), 1);
    let wal = fs::OpenOptions::new().write(true).open(&logs[0]).unwrap();
    // Emulate a torn tail on the stopped writer's real WAL. There is no
    // injection into RocksDB or claim about where a power loss would land.
    wal.set_len(wal.metadata().unwrap().len() - 1).unwrap();
    drop(wal);
    let db = NativeShardKvStore::open(&dir, EvmState).unwrap();
    assert_eq!(db.get("default", b"k").unwrap().unwrap(), b"previous");
    assert_eq!(db.get("default", b"large").unwrap(), None);
    assert!(!marker(&dir).exists());
}
