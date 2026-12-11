use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine};

#[test]
fn checkpoint_roundtrip_keeps_committed_and_applied_rounds_separate() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let data_dir = std::env::temp_dir().join(format!(
        "hl-node-commit-round-{}-{nanos}",
        std::process::id(),
    ));
    let mut engine = NodeEngine::open_or_restore(ChainName::Local, &data_dir).unwrap();
    let root = engine
        .apply_block(NodeBlock {
            height: 1,
            round: 7,
            proposer_id: 0,
            tx_payload: Vec::new(),
            evm_kvs_writes: Vec::new(),
        })
        .unwrap();
    assert_eq!(engine.committed_round(), 0);
    let checkpoint = engine.persist_checkpoint().unwrap();
    drop(engine);

    let restored = NodeEngine::open_or_restore(ChainName::Local, &data_dir).unwrap();
    let restored_committed = restored.committed_round();
    assert_eq!(restored.latest_round(), 7);
    assert_eq!(restored.abci_state_root(), root);
    drop(restored);

    let metadata = checkpoint.join("abci_state_meta.json");
    let saved = fs::read_to_string(&metadata).unwrap();
    assert!(saved.contains(",\"committed_round\":0"));
    fs::write(&metadata, saved.replace(",\"committed_round\":0", "")).unwrap();
    let legacy = NodeEngine::open_or_restore(ChainName::Local, &data_dir).unwrap();
    assert_eq!(legacy.committed_round(), 7);
    assert_eq!(legacy.abci_state_root(), root);
    drop(legacy);

    fs::remove_file(&metadata).unwrap();
    let without_sidecar = NodeEngine::open_or_restore(ChainName::Local, &data_dir).unwrap();
    assert_eq!(without_sidecar.committed_round(), 7);
    assert_eq!(without_sidecar.abci_state_root(), root);
    drop(without_sidecar);
    fs::remove_dir_all(&data_dir).unwrap();

    assert_eq!(restored_committed, 0, "restart replaced saved committed round");
}

#[test]
fn restart_reads_the_fields_of_formatted_checkpoint_sidecars() {
    use hl_node::engine::EngineError;
    use serde_json::Value;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let data_dir =
        std::env::temp_dir().join(format!("hl-node-formatted-{}-{nanos}", std::process::id()));
    let mut engine = NodeEngine::open_or_restore(ChainName::Local, &data_dir).unwrap();
    let root = engine
        .apply_block(NodeBlock {
            height: 1,
            round: 7,
            proposer_id: 0,
            tx_payload: Vec::new(),
            evm_kvs_writes: Vec::new(),
        })
        .unwrap();
    let cp = engine.persist_checkpoint().unwrap();
    drop(engine);
    let meta = cp.join("abci_state_meta.json");
    let lt = cp.join("lt_hashes.json");
    let original = fs::read(&lt).unwrap();
    let json: Value = serde_json::from_slice(&original).unwrap();
    fs::write(&lt, serde_json::to_string_pretty(&json).unwrap()).unwrap();
    fs::write(
        &meta,
        "{ \"committed_round\"  : 0, \"hardfork_version\" : 0 }",
    )
    .unwrap();
    let restored = NodeEngine::open_or_restore(ChainName::Local, &data_dir).unwrap();
    assert_eq!(
        (restored.committed_round(), restored.latest_round()),
        (0, 7)
    );
    assert_eq!(restored.abci_state_root(), root);
    drop(restored);

    let mut wrong = json.clone();
    wrong["storage_hash"]["n_bytes"] = Value::from(u64::MAX);
    fs::write(&lt, serde_json::to_vec_pretty(&wrong).unwrap()).unwrap();
    assert!(matches!(
        NodeEngine::open_or_restore(ChainName::Local, &data_dir),
        Err(EngineError::LtHashesMismatch { .. })
    ));

    fs::write(&lt, original).unwrap();
    for invalid in [
        r#"{"committed_round":0}"#,
        r#"{}"#,
        r#"{"hardfork_version":null,"committed_round":0}"#,
        r#"{"hardfork_version":0,"committed_round":null}"#,
        r#"{"hardfork_version":0,"committed_round":"seven"}"#,
    ] {
        fs::write(&meta, invalid).unwrap();
        assert!(
            matches!(
                NodeEngine::open_or_restore(ChainName::Local, &data_dir),
                Err(EngineError::CheckpointLoad(_))
            ),
            "metadata should fail restore: {invalid}"
        );
    }
    fs::write(&meta, r#"{"hardfork_version":18446744073709551615}"#).unwrap();
    assert!(matches!(
        NodeEngine::open_or_restore(ChainName::Local, &data_dir),
        Err(EngineError::StateHardforkNewer(_))
    ));
    fs::remove_dir_all(data_dir).unwrap();
}
