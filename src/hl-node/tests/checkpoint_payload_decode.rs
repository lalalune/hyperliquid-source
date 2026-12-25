use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use global_constants::ChainName;
use hl_node::engine::{EngineError, NodeBlock, NodeEngine};
use serde_json::Value;

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self(std::env::temp_dir().join(format!(
            "hl-node-payload-decode-{label}-{}-{nanos}",
            std::process::id(),
        )))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn two_checkpoints(label: &str) -> (TestDir, PathBuf) {
    let dir = TestDir::new(label);
    let mut engine = NodeEngine::open_or_restore(ChainName::Local, dir.path()).unwrap();
    engine.persist_checkpoint().unwrap();
    engine
        .apply_block(NodeBlock {
            height: 1,
            round: 1,
            proposer_id: 0,
            tx_payload: Vec::new(),
            evm_kvs_writes: Vec::new(),
        })
        .unwrap();
    let newest = engine.persist_checkpoint().unwrap();
    drop(engine);
    (dir, newest)
}

fn require_payload_error(dir: &Path) {
    match NodeEngine::open_or_restore(ChainName::Local, dir) {
        Ok(restored) => panic!(
            "corrupt newest payload restored successfully at height {}",
            restored.latest_height()
        ),
        Err(EngineError::Codec(_)) => {}
        Err(other) => panic!("expected payload codec error, got {other}"),
    }
}

#[test]
fn selected_truncated_payload_is_an_error_not_older_state() {
    let (dir, newest) = two_checkpoints("truncated");
    let payload = newest.join("checkpoint.bin");
    let compressed = fs::read(&payload).unwrap();
    assert!(compressed.len() > 1);
    fs::write(&payload, &compressed[..compressed.len() / 2]).unwrap();

    require_payload_error(dir.path());
}

#[test]
fn selected_corrupt_payload_is_an_error_not_older_state() {
    let (dir, newest) = two_checkpoints("corrupt");
    let payload = newest.join("checkpoint.bin");
    let compressed: Vec<u8> = fs::read(&payload)
        .unwrap()
        .into_iter()
        .map(|byte| byte ^ 0xff)
        .collect();
    fs::write(&payload, compressed).unwrap();

    require_payload_error(dir.path());
}

#[test]
fn selected_unsupported_hardfork_is_an_error_not_older_state() {
    let (dir, newest) = two_checkpoints("hardfork");
    let metadata = newest.join("abci_state_meta.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&metadata).unwrap()).unwrap();
    value["hardfork_version"] = Value::from(u64::MAX);
    fs::write(&metadata, serde_json::to_vec(&value).unwrap()).unwrap();

    match NodeEngine::open_or_restore(ChainName::Local, dir.path()) {
        Ok(restored) => panic!(
            "unsupported newest metadata restored successfully at height {}",
            restored.latest_height()
        ),
        Err(EngineError::CheckpointLoad(error)) => {
            assert!(error.contains("hardfork version 18446744073709551615 differs from 1 of the state"), "{error}")
        }
        Err(other) => panic!("expected a hardfork version error, got {other}"),
    }
}
