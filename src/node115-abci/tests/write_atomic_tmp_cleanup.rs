use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use node115_abci::lt_hash::LtHashes;
use node115_abci::state::AbciCheckpointBundle;

fn unique_tmp(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "node115-abci-{tag}-{}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn failed_checkpoint_rename_cleans_up_staging_tmp_file() {
    let dir = unique_tmp("ckpt-rename-tmp-cleanup");
    fs::create_dir_all(dir.join("lt_hashes.json")).unwrap();
    let bundle = AbciCheckpointBundle {
        height: 10,
        round: 1,
        hardfork_version: 115,
        hardfork_height: None,
        lt_hashes: LtHashes::new(),
    };
    let err = bundle.save_to_checkpoint_dir(&dir);
    assert!(err.is_err(), "rename over a directory must fail");
    assert!(
        !dir.join("lt_hashes.tmp").exists(),
        "staging temp file must be removed when write_atomic fails"
    );
    fs::remove_dir_all(&dir).unwrap();
}
