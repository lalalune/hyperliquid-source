//! `inspect` must not mutate a data directory a running node owns, so it
//! cannot `recover` an interrupted checkpoint publish by renaming. It still
//! has to read the newest complete checkpoint: a kill after the old height
//! directory moved to `.replaced-<height>` must not read as genesis (sole
//! checkpoint) or as the older live height.

use std::fs;
use std::path::PathBuf;

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine};

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-inspect-{label}-{}", std::process::id()));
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

fn block(height: u64) -> NodeBlock {
    NodeBlock {
        height,
        round: height,
        proposer_id: 0,
        tx_payload: vec![7; 64],
        evm_kvs_writes: vec![(b"latest".to_vec(), height.to_le_bytes().to_vec())],
    }
}

#[test]
fn inspect_reads_sole_checkpoint_left_as_replaced() {
    let dir = Dir::new("sole");
    let mut engine = NodeEngine::open_or_restore(ChainName::Local, &dir.0).unwrap();
    engine.apply_block(block(1)).unwrap();
    engine.persist_checkpoint().unwrap();
    let root = engine.abci_state_root_hex();
    drop(engine);

    // Killed mid-republish: old directory moved away, staging never landed.
    fs::rename(dir.checkpoint("1"), dir.checkpoint(".replaced-1")).unwrap();

    let inspected = NodeEngine::inspect(ChainName::Local, &dir.0).unwrap();
    assert_eq!(inspected.latest_height(), 1);
    assert_eq!(inspected.abci_state_root_hex(), root);
    // Read-only: nothing was renamed back.
    assert!(dir.checkpoint(".replaced-1").is_dir());
    assert!(!dir.checkpoint("1").exists());
}

#[test]
fn inspect_prefers_replaced_newer_height_over_older_live() {
    let dir = Dir::new("newer");
    let mut engine = NodeEngine::open_or_restore(ChainName::Local, &dir.0).unwrap();
    engine.apply_block(block(1)).unwrap();
    engine.persist_checkpoint().unwrap();
    engine.apply_block(block(2)).unwrap();
    engine.persist_checkpoint().unwrap();
    let root = engine.abci_state_root_hex();
    drop(engine);

    fs::rename(dir.checkpoint("2"), dir.checkpoint(".replaced-2")).unwrap();

    let inspected = NodeEngine::inspect(ChainName::Local, &dir.0).unwrap();
    assert_eq!(inspected.latest_height(), 2);
    assert_eq!(inspected.abci_state_root_hex(), root);
    assert!(dir.checkpoint(".replaced-2").is_dir());
    assert!(!dir.checkpoint("2").exists());
}
