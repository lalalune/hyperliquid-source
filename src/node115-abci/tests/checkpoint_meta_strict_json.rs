use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use node115_abci::lt_hash::LtHashes;
use node115_abci::state::{AbciCheckpointBundle, CheckpointBundleError};

#[test]
fn checkpoint_meta_rejects_duplicate_keys_unknown_fields_and_corrupt_framing() {
    let dir = std::env::temp_dir().join(format!(
        "hl-abci-meta-strict-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let bundle = AbciCheckpointBundle {
        height: 7,
        round: 1,
        hardfork_version: 115,
        hardfork_height: None,
        lt_hashes: LtHashes::new(),
    };
    bundle.save_to_checkpoint_dir(&dir).unwrap();
    let meta = dir.join("abci_state_meta.json");

    for bad in [
        // Duplicate hardfork_version attempting to smuggle a newer version past validation
        r#"{"height":7,"round":1,"hardfork_version":115,"hardfork_height":null,"hardfork_version":999}"#,
        // Truncated / missing braces with trailing garbage
        r#""height":7,"round":1,"hardfork_version":115,"hardfork_height":null, CORRUPT"#,
        // Trailing garbage after closing brace
        r#"{"height":7,"round":1,"hardfork_version":115,"hardfork_height":null} trailing"#,
        // Trailing comma
        r#"{"height":7,"round":1,"hardfork_version":115,"hardfork_height":null,}"#,
        // Unknown field
        r#"{"height":7,"round":1,"hardfork_version":115,"hardfork_height":null,"extra":1}"#,
    ] {
        fs::write(&meta, bad).unwrap();
        assert!(
            matches!(
                AbciCheckpointBundle::load_from_checkpoint_dir(&dir, 115),
                Err(CheckpointBundleError::CorruptPayload(_))
            ),
            "expected CorruptPayload for malformed abci_state_meta.json: `{bad}`"
        );
    }

    fs::remove_dir_all(&dir).unwrap();
}
