//! Node #115 installs no SIGTERM or SIGINT handler, so a stop can land between
//! any two writes. Every such state has to reopen at a verified checkpoint.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine};

const CHILD_DIR: &str = "HL_NODE_KILL_TEST_DIR";

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-kill-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn checkpoint(&self, name: &str) -> PathBuf {
        self.0.join("checkpoint").join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Path) -> NodeEngine {
    NodeEngine::open_or_restore(ChainName::Local, dir).unwrap()
}

fn block(height: u64) -> NodeBlock {
    NodeBlock {
        height,
        round: height,
        proposer_id: 0,
        tx_payload: vec![7; 64],
        evm_kvs_writes: vec![(b"latest".to_vec(), height.to_le_bytes().to_vec())],
    }
}

/// A height saved twice, with different state each time.
fn saved_twice(dir: &Dir) -> String {
    let mut engine = open(&dir.0);
    engine.apply_block(block(1)).unwrap();
    engine.persist_checkpoint().unwrap();
    engine.apply_evm_kvs_pairs([(b"late".to_vec(), b"pair".to_vec())]).unwrap();
    engine.persist_checkpoint().unwrap();
    engine.abci_state_root_hex()
}

#[test]
fn unfinished_first_checkpoint_does_not_block_the_next_start() {
    let dir = Dir::new("first");
    let genesis = open(&dir.0).abci_state_root_hex();
    let staging = dir.checkpoint(".staging-1");
    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join("checkpoint.bin"), b"partial").unwrap();
    let engine = open(&dir.0);
    assert_eq!((engine.latest_height(), engine.abci_state_root_hex()), (0, genesis));
    assert!(!staging.exists());
}

#[test]
fn each_step_of_a_replacement_reopens_at_a_verified_state() {
    let dir = Dir::new("replace");
    let root = saved_twice(&dir);
    assert_eq!(open(&dir.0).abci_state_root_hex(), root);
    let (live, old) = (dir.checkpoint("1"), dir.checkpoint(".replaced-1"));

    // Killed after the old directory moved away: it comes back.
    fs::rename(&live, &old).unwrap();
    assert_eq!(open(&dir.0).abci_state_root_hex(), root);
    assert!(live.is_dir() && !old.exists());

    // Killed before the old directory was removed: the new one stays, and
    // files that other writers keep beside the checkpoint move across.
    fs::create_dir_all(old.join("EvmState")).unwrap();
    fs::write(old.join("EvmState/CURRENT"), b"kept").unwrap();
    fs::write(old.join("checkpoint.bin"), b"stale").unwrap();
    assert_eq!(open(&dir.0).abci_state_root_hex(), root);
    assert_eq!(fs::read(live.join("EvmState/CURRENT")).unwrap(), b"kept");
    assert!(!old.exists());
}

#[test]
fn replacing_a_checkpoint_keeps_neighbouring_shard_files() {
    let dir = Dir::new("neighbour");
    let mut engine = open(&dir.0);
    engine.apply_block(block(1)).unwrap();
    engine.persist_checkpoint().unwrap();
    fs::create_dir(dir.checkpoint("1/EvmState")).unwrap();
    engine.persist_checkpoint().unwrap();
    assert!(dir.checkpoint("1/EvmState").is_dir());
}

#[test]
fn live_evm_store_returns_to_the_restored_checkpoint() {
    let dir = Dir::new("rollback");
    {
        let mut engine = open(&dir.0);
        engine.apply_block(block(1)).unwrap();
        engine.persist_checkpoint().unwrap();
        let mut next = block(2);
        next.evm_kvs_writes.push((b"only-in-2".to_vec(), b"x".to_vec()));
        engine.apply_block(next).unwrap();
        // Dropped without a checkpoint, as a kill would leave it.
    }
    let engine = open(&dir.0);
    assert_eq!(engine.latest_height(), 1);
    assert_eq!(engine.persistent_evm_storage_get(b"only-in-2"), None);
    assert_eq!(
        engine.persistent_evm_storage_get(b"latest"),
        Some(&1u64.to_le_bytes()[..])
    );
    drop(engine);

    // With no checkpoint at all the store goes back to genesis.
    fs::remove_dir_all(dir.0.join("checkpoint")).unwrap();
    assert_eq!(open(&dir.0).persistent_evm_storage_get(b"latest"), None);
}

/// Child half of the test below. Saves each height twice until killed.
#[test]
fn child_writer() {
    let Some(dir) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    let mut engine = open(Path::new(&dir));
    loop {
        let height = engine.latest_height() + 1;
        engine.apply_block(block(height)).unwrap();
        engine.persist_checkpoint().unwrap();
        engine.apply_evm_kvs_pairs([(b"late".to_vec(), height.to_le_bytes().to_vec())]).unwrap();
        engine.persist_checkpoint().unwrap();
    }
}

#[test]
fn killed_writer_always_reopens_and_never_loses_a_height() {
    let dir = Dir::new("sigkill");
    let mut last = 0;
    let mut base_us = 15_000u64;
    for attempt in 0..40u64 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_writer"])
            .env(CHILD_DIR, &dir.0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let delay_us = base_us + (attempt % 10) * 1_337;
        thread::sleep(Duration::from_micros(delay_us));
        child.kill().unwrap();
        child.wait().unwrap();
        let engine = NodeEngine::open_or_restore(ChainName::Local, &dir.0)
            .unwrap_or_else(|error| panic!("attempt {attempt}: {error}"));
        let height = engine.latest_height();
        assert!(height >= last, "attempt {attempt}: {height} < {last}");
        if height > 0 {
            assert_eq!(
                engine.persistent_evm_storage_get(b"latest"),
                Some(&height.to_le_bytes()[..])
            );
            assert!(
                engine.persistent_exchange_storage_get(b"exchange/head").is_some(),
                "attempt {attempt}: missing native Exchange head at height {height}"
            );
        }
        if height == last {
            base_us = (base_us * 3 / 2).min(600_000);
        } else if height > last + 2 {
            base_us = (base_us * 3 / 4).max(15_000);
        }
        last = height;
    }
    assert!(last > 0, "the writer made too little progress: {last}");
}
