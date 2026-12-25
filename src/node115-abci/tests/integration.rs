use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use node115_abci::abci_hash::{
    ROOT_CAPTURE_SLOT_COUNT, ReductionNode, ReductionRow, blake3_hash, compute_reduction_tree_root,
    encode_reduction_tree,
};
use node115_abci::checkpoint_replay_fixture::{
    ACTION_TAG_ABCI_DIGEST_VOTE, ExternalDigestVote, SupportContext, restore_checkpoint,
};
use node115_abci::digest_reference_handoff::{Comparison, Registry};
use node115_abci::engine::{
    AbciEngine, EngineBlock, PRUNE_KEEP_EVM_CHECKPOINTS, TAR_COMPLETE_MARKER,
    build_daily_evm_tar_command, select_checkpoints_to_prune,
};
use node115_abci::hash_signature_tracker::{
    HashSignatureTracker, PRUNE_WINDOW_HEIGHTS, timer_is_mature,
};
use node115_abci::state::{AbciState, FreezeHeightError};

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

fn sample_support_and_registry() -> (SupportContext, Registry, u64) {
    let v32_a = [0x11u8; 32];
    let v32_b = [0x22u8; 32];
    let v32_c = [0x33u8; 32];
    let v20_a = [0xa1u8; 20];
    let v20_b = [0xb2u8; 20];
    let v20_c = [0xc3u8; 20];
    let support = SupportContext {
        weights_32: BTreeMap::from([(v32_a, 40), (v32_b, 35), (v32_c, 25)]),
        fraction_20: 0.5,
        eligible_20: BTreeSet::from([v20_a, v20_b, v20_c]),
        stored_total_20: 3,
    };
    let registry = BTreeMap::from([(7u64, BTreeMap::from([(v32_a, v20_a), (v32_b, v20_b), (v32_c, v20_c)]))]);
    (support, registry, 7)
}

#[test]
fn reduction_tree_preimage_matches_re017_msgpack_vectors() {
    assert_eq!(ROOT_CAPTURE_SLOT_COUNT, 59);
    // Empty vector -> 0x90
    assert_eq!(encode_reduction_tree(&[]).unwrap(), vec![0x90]);

    // Single zero leaf at index 0 -> 91 92 00 d9 42 "0x" + 64*'0'
    let one = encode_reduction_tree(&[ReductionRow {
        index: 0,
        value: ReductionNode::Leaf([0u8; 32]),
    }])
    .unwrap();
    assert_eq!(&one[..7], &[0x91, 0x92, 0x00, 0xd9, 0x42, b'0', b'x']);
    assert_eq!(one.len(), 7 + 64);
    assert!(one[7..].iter().all(|&b| b == b'0'));

    // Sparse index 200 (0xcc 0xc8) and nested child
    let nested = encode_reduction_tree(&[ReductionRow {
        index: 200,
        value: ReductionNode::Nested(vec![ReductionRow {
            index: 1,
            value: ReductionNode::Leaf([0xab; 32]),
        }]),
    }])
    .unwrap();
    assert_eq!(&nested[..9], &[0x91, 0x92, 0xcc, 0xc8, 0x91, 0x92, 0x01, 0xd9, 0x42]);
    assert_eq!(&nested[9..13], b"0xab");
}

#[test]
fn tracker_watermark_seal_prune_window_and_recheck() {
    let (mut support, registry, reg_ctx) = sample_support_and_registry();
    let mut tracker = HashSignatureTracker::new();

    // First vote at height 100 (below quorum)
    let d100 = [0x10u8; 32];
    let r1 = tracker
        .record_vote(
            &ExternalDigestVote {
                action_tag: ACTION_TAG_ABCI_DIGEST_VOTE,
                height: 100,
                digest: d100,
                voter_32: Some(([0x11; 32], true)),
                voter_20: Some(([0xa1; 20], true)),
            },
            &support,
            None,
        )
        .unwrap();
    assert!(!r1.selected_transition);

    // Recheck after raising v32_a weight to 70/100 and lowering fraction_20 to 0.25 promotes height 100!
    support.weights_32.insert([0x11; 32], 70);
    support.weights_32.insert([0x22; 32], 15);
    support.weights_32.insert([0x33; 32], 15);
    support.fraction_20 = 0.25;
    let promoted = tracker.recheck_candidates(&support);
    assert_eq!(promoted, vec![100]);
    assert_eq!(tracker.selected_digest(100), Some(d100));
    assert_eq!(tracker.max_watermark, 100);

    // Transition at height 60_000 sets seal_marker and prunes heights < 60_000 - 50_000 = 10_000!
    let h_high = 60_000u64;
    let d_high = [0x60u8; 32];
    let r2 = tracker
        .record_vote(
            &ExternalDigestVote {
                action_tag: ACTION_TAG_ABCI_DIGEST_VOTE,
                height: h_high,
                digest: d_high,
                voter_32: Some(([0x11; 32], true)),
                voter_20: Some(([0xa1; 20], true)),
            },
            &support,
            Some(h_high),
        )
        .unwrap();
    assert!(r2.selected_transition);
    assert!(r2.sealed_now);
    assert!(tracker.seal_marker);
    assert_eq!(r2.prune_cutoff, Some(h_high - PRUNE_WINDOW_HEIGHTS));
    assert_eq!(tracker.selected_digest(100), None);
    assert_eq!(tracker.selected_digest(h_high), Some(d_high));

    let (rows, lines) = tracker.drain_eligible(&[h_high], &registry, reg_ctx);
    assert_eq!(rows.len(), 1);
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("{\"height\":60000,\"d\":\"0x606060"));
    assert!(lines[0].ends_with("\"}\n"));
}

#[test]
fn engine_offline_replay_freeze_guard_and_checkpoint_maintenance() {
    let dir = unique_tmp("engine");
    let h = 9_999u64; // Next block is 10_000 (triggers % 10_000 == 0 root cadence!)
    let r = 500u64;
    fs::create_dir_all(dir.join(h.to_string())).unwrap();
    fs::write(dir.join(h.to_string()).join("CHECKPOINT_COMPLETE"), b"").unwrap();

    let restored = restore_checkpoint(&dir, h, h, r, 4).unwrap();
    let state = AbciState::new(restored, 0, None);
    assert_eq!(
        state.check_freeze_height(h - 1),
        Err(FreezeHeightError::FreezeHeightBelowCurrent {
            freeze_height: h - 1,
            current_height: h,
        })
    );
    assert!(state.check_freeze_height(h).is_ok());

    let (support, registry, reg_ctx) = sample_support_and_registry();
    let mut engine = AbciEngine::new(state);
    let root_10k = [0xfeu8; 32];

    // Block 1: height advances 9_999 -> 10_000, triggering default % 10_000 cadence.
    let rep1 = engine
        .apply_block(
            &EngineBlock {
                prev_round: r,
                new_round: r + 1,
                expected_loader_seq: 5,
                expected_copied_round: r,
                external_votes: vec![],
                timer_eligible_heights: vec![],
                synthetic_local_root: Some(root_10k),
            },
            &support,
            &registry,
            reg_ctx,
            |c, _| c.write_fallback(1u64 << 15, 0, 0),
        )
        .unwrap();
    assert_eq!(rep1.height, 10_000);
    assert_eq!(rep1.local_root.unwrap().1.selector_byte, 3);

    // Block 2: height 10_001 delivers external 0xdd votes for 10_000 -> quorum sink JSON + Equal!
    let rep2 = engine
        .apply_block(
            &EngineBlock {
                prev_round: r + 1,
                new_round: r + 2,
                expected_loader_seq: 5,
                expected_copied_round: r,
                external_votes: vec![
                    ExternalDigestVote {
                        action_tag: ACTION_TAG_ABCI_DIGEST_VOTE,
                        height: 10_000,
                        digest: root_10k,
                        voter_32: Some(([0x11; 32], true)),
                        voter_20: Some(([0xa1; 20], true)),
                    },
                    ExternalDigestVote {
                        action_tag: ACTION_TAG_ABCI_DIGEST_VOTE,
                        height: 10_000,
                        digest: root_10k,
                        voter_32: Some(([0x22; 32], true)),
                        voter_20: Some(([0xb2; 20], true)),
                    },
                ],
                timer_eligible_heights: vec![10_000],
                synthetic_local_root: None,
            },
            &support,
            &registry,
            reg_ctx,
            |_, _| 0,
        )
        .unwrap();
    assert_eq!(rep2.handoff.comparisons[0].comparison, Comparison::Equal);
    assert_eq!(rep2.quorum_sink_lines.len(), 1);
    assert_eq!(engine.quorum_sink_log.len(), 1);

    // EVM checkpoint prune (keep=100).
    let heights: Vec<u64> = (1..=105).collect();
    assert_eq!(
        select_checkpoints_to_prune(heights, PRUNE_KEEP_EVM_CHECKPOINTS),
        vec![1, 2, 3, 4, 5]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn real_blake3_state_root_and_timer_maturity_end_to_end() {
    // Build a 59-slot reduction tree and compute its exact node #115 BLAKE3 state root!
    let rows: Vec<ReductionRow> = (0..ROOT_CAPTURE_SLOT_COUNT as u64)
        .map(|i| ReductionRow {
            index: i,
            value: ReductionNode::Leaf([i as u8; 32]),
        })
        .collect();
    let preimage = encode_reduction_tree(&rows).unwrap();
    let root = compute_reduction_tree_root(&rows).unwrap();
    assert_eq!(root, blake3_hash(&preimage));

    // Timer maturity boundary (`0x515218d..0x51522cd`): 10.5 seconds = 10_500_000_000 ns
    let t0 = 1_700_000_000_000_000_000u64;
    assert!(!timer_is_mature(t0, 10.5, t0 + 10_499_999_999));
    assert!(timer_is_mature(t0, 10.5, t0 + 10_500_000_000));
    assert!(!timer_is_mature(t0, f64::NAN, t0 + 99_999_999_999));
    assert!(!timer_is_mature(t0, -1.0, t0 + 99_999_999_999));
}

#[test]
fn checkpoint_output_requires_exact_null_path_spelling() {
    use std::path::Path;

    use node115_abci::state::{CheckpointFormat, classify_checkpoint_path};

    assert_eq!(
        classify_checkpoint_path(Path::new("/dev/null")),
        CheckpointFormat::SkipDevNull,
    );
    for spelling in ["/dev//null", "/dev/./null", "//dev/null", "/dev/null/"] {
        let path = Path::new(spelling);
        assert_eq!(path, Path::new("/dev/null"), "{spelling}");
        assert_eq!(
            classify_checkpoint_path(path),
            CheckpointFormat::PrettyJson,
            "{spelling}",
        );
    }
    assert_eq!(
        classify_checkpoint_path(Path::new("checkpoint//state.rmp")),
        CheckpointFormat::MessagePackRmp,
    );
    for spelling in [".rmp", "state.rmp.json"] {
        assert_eq!(
            classify_checkpoint_path(Path::new(spelling)),
            CheckpointFormat::PrettyJson,
            "{spelling}",
        );
    }
}

#[test]
fn checkpoint_format_folds_ascii_case_in_the_last_extension() {
    use std::path::Path;

    use node115_abci::state::{CheckpointFormat, classify_checkpoint_path};

    for suffix in ["rmp", "rmP", "rMp", "rMP", "Rmp", "RmP", "RMp", "RMP"] {
        let name = format!("state.v2.{suffix}");
        assert_eq!(
            classify_checkpoint_path(Path::new(&name)),
            CheckpointFormat::MessagePackRmp,
            "{name}",
        );
    }
    for name in [
        ".RMP",
        "nested/.RmP",
        "state.rmp.",
        "state.RMP.json",
        "state.rm",
        "state.rmpx",
        "state.ＲＭＰ",
    ] {
        assert_eq!(
            classify_checkpoint_path(Path::new(name)),
            CheckpointFormat::PrettyJson,
            "{name}",
        );
    }
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let name = OsStr::from_bytes(b"\xff.state.RmP");
        assert_eq!(
            classify_checkpoint_path(Path::new(name)),
            CheckpointFormat::MessagePackRmp,
        );
    }
}

#[test]
fn tracker_wire_schema_checkpoint_format_and_straggler_filter() {
    use node115_abci::engine::{
        EvmCheckpointFilterOutcome, MARKED_FOR_DELETION_MARKER, classify_evm_checkpoint_entry,
        daily_evm_checkpoint_tar_path,
    };
    use node115_abci::hash_signature_tracker::{
        HASH_SIGNATURE_TRACKER_WIRE_FIELDS, PENDING_CUTOFF_WINDOW, QRS_ENTRY_SIZE_BYTES,
        QuorumStatus,
    };
    use node115_abci::state::{
        CHECKPOINT_JSON_INDENT, CHECKPOINT_JSON_INITIAL_CAPACITY, CheckpointFormat,
        classify_checkpoint_path,
    };
    use std::path::Path;

    assert_eq!(
        HASH_SIGNATURE_TRACKER_WIRE_FIELDS,
        ["tracker", "qrs", "highest_quorum_height", "htm", "adu", "h"]
    );
    assert_eq!(QRS_ENTRY_SIZE_BYTES, 0x68);
    assert_eq!(QuorumStatus::NoQuorum.wire_tag(), "N");
    assert_eq!(QuorumStatus::Quorum([0xaa; 32]).wire_tag(), "Q");

    let mut tracker = HashSignatureTracker::new();
    tracker.pending_heights.insert(500);
    tracker.pending_heights.insert(1_500);
    assert_eq!(tracker.quorum_status(500), QuorumStatus::NoQuorum);
    assert_eq!(tracker.prune_pending_window(2_000), 2_000 - PENDING_CUTOFF_WINDOW);
    assert!(!tracker.pending_heights.contains(&500));
    assert!(tracker.pending_heights.contains(&1_500));

    // Checkpoint path dispatch (`0x26a2c80`)
    assert_eq!(
        classify_checkpoint_path(Path::new("/dev/null")),
        CheckpointFormat::SkipDevNull
    );
    assert_eq!(
        classify_checkpoint_path(Path::new("/var/hl/abci_state.rmp")),
        CheckpointFormat::MessagePackRmp
    );
    assert_eq!(
        classify_checkpoint_path(Path::new("/var/hl/abci_state.json")),
        CheckpointFormat::PrettyJson
    );
    assert_eq!(
        classify_checkpoint_path(Path::new("..")),
        CheckpointFormat::PrettyJson
    );
    assert_eq!(CHECKPOINT_JSON_INITIAL_CAPACITY, 0x80);
    assert_eq!(CHECKPOINT_JSON_INDENT, "  ");

    // Daily archive path (`0x38c4478`)
    assert_eq!(
        daily_evm_checkpoint_tar_path(Path::new("/home/hl"), "20260401", "evm", "10000"),
        Path::new("/home/hl/data/daily_evm_checkpoints/20260401/evm_10000.tar")
    );

    // Straggler filter (`0x3d5dca0`)
    let dir = unique_tmp("straggler");
    let marked = dir.join("100");
    let clean = dir.join("200");
    fs::create_dir_all(&marked).unwrap();
    fs::create_dir_all(&clean).unwrap();
    fs::write(marked.join(MARKED_FOR_DELETION_MARKER), b"").unwrap();

    assert_eq!(
        classify_evm_checkpoint_entry(&marked, 100, 150, 300, 250),
        EvmCheckpointFilterOutcome::SkippedMarkedForDeletion
    );
    assert_eq!(
        classify_evm_checkpoint_entry(&clean, 100, 150, 300, 250),
        EvmCheckpointFilterOutcome::DroppedStraggler
    );
    assert_eq!(
        classify_evm_checkpoint_entry(&clean, 200, 150, 300, 250),
        EvmCheckpointFilterOutcome::Retained
    );
    assert_eq!(
        classify_evm_checkpoint_entry(&clean, 251, 150, 300, 250),
        EvmCheckpointFilterOutcome::DroppedOutOfWindow
    );
    assert_eq!(
        classify_evm_checkpoint_entry(&clean, 300, 150, 300, 400),
        EvmCheckpointFilterOutcome::DroppedOutOfWindow
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_block_six_ordered_guards_and_history_split_off_cutoff() {
    use node115_abci::state::{ApplyBlockPreconditionError, REQUIRED_FEATURE_VERSION};

    let dir = unique_tmp("guards");
    fs::create_dir_all(dir.join("100")).unwrap();
    fs::write(dir.join("100").join("CHECKPOINT_COMPLETE"), b"").unwrap();
    let restored = restore_checkpoint(&dir, 100, 100, 50, 1).unwrap();
    let _ = fs::remove_dir_all(&dir);

    // 1. Frozen state (hardfork_height == current_height)
    let frozen = AbciState::new(restored.clone(), 0, Some(100));
    assert!(frozen.is_frozen());
    assert_eq!(
        frozen.validate_apply_preconditions(50, 51, (1, 2), (1, 2), 4, 4, REQUIRED_FEATURE_VERSION),
        Err(ApplyBlockPreconditionError::StateFrozen { height: 100 })
    );

    // 2. Hardfork height below current height
    let past_hf = AbciState::new(restored.clone(), 0, Some(99));
    assert_eq!(
        past_hf.validate_apply_preconditions(50, 51, (1, 2), (1, 2), 4, 4, REQUIRED_FEATURE_VERSION),
        Err(ApplyBlockPreconditionError::HardforkHeightBelowCurrent {
            hardfork_height: 99,
            current_height: 100,
        })
    );

    // 3..6. Ordered round, parent_round, parent_time, action_count, feature_version guards
    let active = AbciState::new(restored, 0, Some(200));
    assert!(!active.is_frozen());
    assert_eq!(
        active.validate_apply_preconditions(50, 50, (1, 2), (1, 2), 4, 4, 3),
        Err(ApplyBlockPreconditionError::NonAdvancingRound {
            parent_round: 50,
            round: 50,
        })
    );
    assert_eq!(
        active.validate_apply_preconditions(49, 51, (1, 2), (1, 2), 4, 4, 3),
        Err(ApplyBlockPreconditionError::ParentRoundMismatch {
            state_round: 50,
            block_parent_round: 49,
        })
    );
    assert_eq!(
        active.validate_apply_preconditions(50, 51, (1, 2), (1, 3), 4, 4, 3),
        Err(ApplyBlockPreconditionError::ParentTimeMismatch {
            state_time: (1, 2),
            block_parent_time: (1, 3),
        })
    );
    assert_eq!(
        active.validate_apply_preconditions(50, 51, (1, 2), (1, 2), 4, 5, 3),
        Err(ApplyBlockPreconditionError::ActionCountMismatch {
            header_actions: 4,
            payload_actions: 5,
        })
    );
    assert_eq!(
        active.validate_apply_preconditions(50, 51, (1, 2), (1, 2), 4, 4, 2),
        Err(ApplyBlockPreconditionError::FeatureVersionMismatch {
            expected: 3,
            actual: 2,
        })
    );
    assert!(active.validate_apply_preconditions(50, 51, (1, 2), (1, 2), 4, 4, 3).is_ok());

    // Local raw-root history split_off(&(watermark.saturating_add(1))) (`0x5a05ea1..0x5a05fbd`)
    let mut engine = AbciEngine::new(active);
    engine.local_raw_history.insert(100, [0x10; 32]);
    engine.local_raw_history.insert(200, [0x20; 32]);
    engine.local_raw_history.insert(201, [0x21; 32]);
    assert_eq!(engine.prune_local_history_through(200), 2);
    assert_eq!(engine.local_raw_history.len(), 1);
    assert!(engine.local_raw_history.contains_key(&201));
}

#[test]
fn lthash_big_endian_homomorphic_arithmetic_and_hardfork_version_check() {
    use node115_abci::lt_hash::{
        LT_HASH_BYTES, LT_HASH_LANES, LT_HASH_REBUILD_BATCH_SIZE, LT_HASH_WIRE_FIELDS,
        LT_HASHES_WIRE_FIELDS, LtHash, LtHashes,
    };
    use node115_abci::state::{HardforkVersionError, validate_hardfork_version};

    assert_eq!(LT_HASH_BYTES, 2048);
    assert_eq!(LT_HASH_LANES, 1024);
    assert_eq!(LT_HASH_REBUILD_BATCH_SIZE, 1_000_000);
    assert_eq!(LT_HASH_WIRE_FIELDS, ["n_elements", "n_bytes", "hash"]);
    assert_eq!(
        LT_HASHES_WIRE_FIELDS,
        ["accounts_hash", "contracts_hash", "storage_hash"]
    );

    // Big-endian u16 lane wraparound (`0x3c289d0` / `0x3c27b10`):
    // BE 0x00ff + 0x0001 == 0x0100 ([0x01, 0x00]), NOT LE ([0x00, 0x00] or [0x01, 0x00])!
    let mut acc = [0u8; LT_HASH_BYTES];
    let mut delta = [0u8; LT_HASH_BYTES];
    acc[0] = 0x00;
    acc[1] = 0xff;
    delta[0] = 0x00;
    delta[1] = 0x01;
    LtHash::add_be_u16_lanes(&mut acc, &delta);
    assert_eq!((acc[0], acc[1]), (0x01, 0x00));
    LtHash::sub_be_u16_lanes(&mut acc, &delta);
    assert_eq!((acc[0], acc[1]), (0x00, 0xff));

    // Commutativity and exact invertibility of BLAKE3-XOF homomorphic mix_in / mix_out / replace
    let mut a = LtHash::new();
    let mut b = LtHash::new();
    a.mix_in(b"acct:alice:100");
    a.mix_in(b"acct:bob:200");
    b.mix_in(b"acct:bob:200");
    b.mix_in(b"acct:alice:100");
    assert_eq!(a, b);
    assert_eq!(a.n_elements, 2);
    assert_eq!(a.n_bytes, 26);
    assert_eq!(a.checksum(), blake3_hash(&a.hash));

    // In-place update matches direct construction
    a.replace(Some(b"acct:alice:100"), b"acct:alice:150");
    let mut direct = LtHash::new();
    direct.mix_in(b"acct:bob:200");
    direct.mix_in(b"acct:alice:150");
    assert_eq!(a, direct);

    // Full removal returns to zero identity
    a.mix_out(b"acct:bob:200");
    a.mix_out(b"acct:alice:150");
    assert_eq!(a, LtHash::new());

    // LtHashes triple checksums
    let mut hashes = LtHashes::new();
    hashes.accounts_hash.mix_in(b"acct0");
    hashes.contracts_hash.mix_in(b"code0");
    hashes.storage_hash.mix_in(b"slot0");
    let (c_acc, c_con, c_sto) = hashes.checksums();
    assert_ne!(c_acc, c_con);
    assert_ne!(c_con, c_sto);

    // Hardfork version validation (`0x595aff0..0x595b1a0`)
    assert!(validate_hardfork_version(115, 115).is_ok());
    assert_eq!(
        validate_hardfork_version(116, 115),
        Err(HardforkVersionError {
            state_version: 116,
            expected_version: 115,
        })
    );
}

#[test]
fn checkpoint_restore_accepts_json_spacing_around_colons() {
    use node115_abci::lt_hash::LtHashes;
    use node115_abci::state::AbciCheckpointBundle;

    let dir = unique_tmp("ckpt-bundle-json-layout");
    let mut lt_hashes = LtHashes::new();
    lt_hashes.accounts_hash.mix_in(b"observed account");
    let bundle = AbciCheckpointBundle {
        height: 9_999,
        round: 500,
        hardfork_version: 115,
        hardfork_height: Some(20_000),
        lt_hashes,
    };
    bundle.save_to_checkpoint_dir(&dir).unwrap();
    let loaded = {
        fs::write(
            dir.join("abci_state_meta.json"),
            "{\n  \"round\" \t: 500,\n  \"hardfork_version\" : 115,\n  \"height\" \n:9999,\n  \"hardfork_height\" : 20000\n}\n",
        ).unwrap();
        let lt_path = dir.join("lt_hashes.json");
        let hashes = fs::read_to_string(&lt_path).unwrap().replace("\":", "\" \t: ");
        fs::write(lt_path, hashes).unwrap();
        AbciCheckpointBundle::load_from_checkpoint_dir(&dir, 115)
    };
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(loaded.unwrap(), bundle);
}

#[test]
fn snapshot_hardfork_compat_bundle_roundtrip_and_7_stage_apply_block_pipeline() {
    use node115_abci::engine::{
        ApplyBlockPipelineError, ApplyBlockPipelineInput, ApplyBlockStage,
    };
    use node115_abci::lt_hash::LtHashes;
    use node115_abci::state::{
        AbciCheckpointBundle, ApplyBlockPreconditionError, CheckpointBundleError,
        REQUIRED_FEATURE_VERSION, StateHardforkNewerError, validate_state_hardfork_not_newer,
    };

    // Snapshot-load hardfork guard (`0x15a2219`/`0x15a2ae9` `ja`): <= allowed, > rejected
    assert!(validate_state_hardfork_not_newer(114, 115).is_ok());
    assert!(validate_state_hardfork_not_newer(115, 115).is_ok());
    let err = validate_state_hardfork_not_newer(116, 115).unwrap_err();
    assert_eq!(
        err,
        StateHardforkNewerError {
            state_version: 116,
            binary_version: 115,
        }
    );
    assert_eq!(
        err.to_string(),
        "state hardfork version 116 is newer than binary hardfork version 115"
    );

    // Atomic on-disk AbciCheckpointBundle save/load + lt_hashes.json round-trip
    let dir = unique_tmp("ckpt-bundle");
    let ckpt_dir = dir.join("checkpoint").join("9999");
    let mut lt_hashes = LtHashes::new();
    lt_hashes.accounts_hash.mix_in(b"acct:alice");
    lt_hashes.contracts_hash.mix_in(b"code:erc20");
    lt_hashes.storage_hash.mix_in(b"slot:0");
    let bundle = AbciCheckpointBundle {
        height: 9_999,
        round: 500,
        hardfork_version: 115,
        hardfork_height: Some(20_000),
        lt_hashes: lt_hashes.clone(),
    };
    bundle.save_to_checkpoint_dir(&ckpt_dir).unwrap();
    let loaded = AbciCheckpointBundle::load_from_checkpoint_dir(&ckpt_dir, 115).unwrap();
    assert_eq!(loaded, bundle);
    // Loading a v115 snapshot under a v114 binary must fail with StateHardforkNewer
    assert!(matches!(
        AbciCheckpointBundle::load_from_checkpoint_dir(&ckpt_dir, 114),
        Err(CheckpointBundleError::StateHardforkNewer(
            StateHardforkNewerError {
                state_version: 115,
                binary_version: 114,
            }
        ))
    ));

    // Full 7-stage AbciEngine::apply_block_pipeline (`0x5a04e40..0x5a065f8`)
    let restored_dir = dir.join("restore");
    fs::create_dir_all(restored_dir.join("9999")).unwrap();
    fs::write(restored_dir.join("9999").join("CHECKPOINT_COMPLETE"), b"").unwrap();
    let restored = restore_checkpoint(&restored_dir, 9_999, 9_999, 500, 4).unwrap();
    let mut engine = AbciEngine::new(AbciState::new(restored, 0, Some(20_000)));
    engine.local_raw_history.insert(9_900, [0x01; 32]);
    let (support, registry, reg_ctx) = sample_support_and_registry();

    // Testnet checkpoint preflight exits before begin_block/actions/end_block
    let blk = EngineBlock {
        prev_round: 500,
        new_round: 501,
        expected_loader_seq: 5,
        expected_copied_round: 500,
        external_votes: vec![],
        timer_eligible_heights: vec![],
        synthetic_local_root: Some([0x77; 32]),
    };
    let trace_events = std::cell::RefCell::new(Vec::new());
    let bad = engine.apply_block_pipeline(
        &ApplyBlockPipelineInput {
            block: &blk,
            state_time: (10, 20),
            block_parent_time: (10, 20),
            header_actions: 2,
            payload_actions: 2,
            feature_version: REQUIRED_FEATURE_VERSION,
            prune_watermark: Some(9_900),
        }
        .with_restored_chain(node115_abci::engine::ChainName::from_name("Testnet").unwrap()),
        &support,
        &registry,
        reg_ctx,
        |h| trace_events.borrow_mut().push(format!("begin:{h}")),
        |i| trace_events.borrow_mut().push(format!("act:{i}")),
        |h| trace_events.borrow_mut().push(format!("end:{h}")),
        |_, _| 0,
    );
    assert_eq!(
        bad,
        Err(ApplyBlockPipelineError::Precondition(
            ApplyBlockPreconditionError::FeatureVersionMismatch {
                expected: REQUIRED_FEATURE_VERSION,
                actual: 2,
            }
        ))
    );
    assert!(trace_events.borrow().is_empty());

    // Valid block runs all 7 stages in exact binary order and prunes history through watermark
    let rep = engine
        .apply_block_pipeline(
            &ApplyBlockPipelineInput {
                block: &blk,
                state_time: (10, 20),
                block_parent_time: (10, 20),
                header_actions: 2,
                payload_actions: 2,
                feature_version: 2,
                prune_watermark: Some(9_900),
            }
            .with_restored_chain(node115_abci::engine::ChainName::from_name("Mainnet").unwrap()),
            &support,
            &registry,
            reg_ctx,
            |h| trace_events.borrow_mut().push(format!("begin:{h}")),
            |i| trace_events.borrow_mut().push(format!("act:{i}")),
            |h| trace_events.borrow_mut().push(format!("end:{h}")),
            |c, _| c.write_fallback(1u64 << 15, 0, 0),
        )
        .unwrap();
    assert_eq!(
        rep.stages,
        vec![
            ApplyBlockStage::PreGuards,
            ApplyBlockStage::BeginBlock,
            ApplyBlockStage::ExecuteActions,
            ApplyBlockStage::EndBlock,
            ApplyBlockStage::UpdateDigestQuorum,
            ApplyBlockStage::VerifyStateRoot,
            ApplyBlockStage::PruneHistory,
        ]
    );
    assert_eq!(
        *trace_events.borrow(),
        vec!["begin:10000", "act:0", "act:1", "end:10000"]
    );
    assert_eq!(rep.pruned_history_entries, 1);
    assert_eq!(rep.engine_report.height, 10_000);
    assert!(engine.local_raw_history.contains_key(&10_000));
    assert!(!engine.local_raw_history.contains_key(&9_900));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn state_serialize_buffer_elapsed_seconds_and_zip_exact_slices() {
    use node115_abci::state::{
        ELAPSED_NANOS_PER_SEC, STATE_SERIALIZE_BUF_CAPACITY, ZipLengthMismatchError,
        elapsed_secs_from_nanos, zip_exact_slices,
    };

    assert_eq!(STATE_SERIALIZE_BUF_CAPACITY, 0);
    assert_eq!(
        node115_abci::state::named_checkpoint::STATE_RMP_OPTIONS,
        [0x00, 0x04, 0x00, 0x01, 0x00]
    );
    assert_eq!(ELAPSED_NANOS_PER_SEC, 1_000_000_000.0);
    assert_eq!(elapsed_secs_from_nanos(2_500_000_000.0), Some(2.5));
    assert_eq!(elapsed_secs_from_nanos(0.0), Some(0.0));
    assert_eq!(elapsed_secs_from_nanos(-1.0), None);
    assert_eq!(elapsed_secs_from_nanos(f64::INFINITY), None);
    assert_eq!(elapsed_secs_from_nanos(f64::NAN), None);

    // state.rs:340:21: exact slice length equality guard
    let zipped = zip_exact_slices(&[10u64, 20], &["a", "b"]).unwrap();
    assert_eq!(zipped, vec![(&10u64, &"a"), (&20u64, &"b")]);
    assert_eq!(
        zip_exact_slices(&[10u64, 20], &["a"]),
        Err(ZipLengthMismatchError {
            left_len: 2,
            right_len: 1,
        })
    );
}

#[test]
fn tracker_rounds_fractional_delays_to_nearest_nanosecond() {
    use node115_abci::hash_signature_tracker::delay_secs_to_nanos;

    assert_eq!(delay_secs_to_nanos(0.25e-9), Some(0));
    assert_eq!(delay_secs_to_nanos(0.75e-9), Some(1));
    assert_eq!(delay_secs_to_nanos(1.0 / 1024.0), Some(976_562));
    assert_eq!(delay_secs_to_nanos(3.0 / 1024.0), Some(2_929_688));
    assert_eq!(delay_secs_to_nanos(0.999_999_999_75), Some(1_000_000_000));
    assert_eq!(delay_secs_to_nanos(10_000_000_000.0), Some(i64::MAX as u64));
    assert_eq!(delay_secs_to_nanos(f64::MAX), Some(i64::MAX as u64));
    assert!(!timer_is_mature(100, 0.75e-9, 100));
    assert!(timer_is_mature(100, 0.75e-9, 101));
}

#[test]
fn restored_compact_timer_fixture_uses_materialized_delay_word() {
    use node115_abci::hash_signature_tracker::RestoredTimerDelay;

    let mut state = vec![0xa5; 0x42c8];
    state[0x28..0x30].copy_from_slice(&412_u64.to_le_bytes());
    state[0x23b8..0x23c0].copy_from_slice(&0.0_f64.to_le_bytes());
    state[0x3ed8..0x3ee0].copy_from_slice(&0.75e-9_f64.to_le_bytes());
    let delay = RestoredTimerDelay::from_compact_checkpoint(&state, 412).unwrap();

    assert_eq!(delay.nanos(), 1);
    assert!(!delay.is_mature(100, 100));
    assert!(delay.is_mature(100, 101));
    assert!(delay.is_mature(u64::MAX, u64::MAX));
}

#[test]
fn restored_compact_timer_fixture_checks_layout_height_and_delay() {
    use node115_abci::hash_signature_tracker::{CompactTimerFixtureError, RestoredTimerDelay};

    let mut state = vec![0; 0x42c8];
    assert_eq!(
        RestoredTimerDelay::from_compact_checkpoint(&state[..0x42c7], 0),
        Err(CompactTimerFixtureError::WrongSize { actual: 0x42c7 }),
    );
    assert_eq!(
        RestoredTimerDelay::from_compact_checkpoint(&state, 1),
        Err(CompactTimerFixtureError::HeightMismatch {
            expected: 1,
            actual: 0,
        }),
    );

    for value in [-1.0_f64, f64::NAN, f64::INFINITY] {
        state[0x3ed8..0x3ee0].copy_from_slice(&value.to_le_bytes());
        assert_eq!(
            RestoredTimerDelay::from_compact_checkpoint(&state, 0),
            Err(CompactTimerFixtureError::InvalidDelay {
                bits: value.to_bits()
            }),
        );
    }
    for (value, nanos) in [
        (-0.0_f64, 0),
        (f64::from_bits(1), 0),
        (f64::MAX, i64::MAX as u64),
    ] {
        state[0x3ed8..0x3ee0].copy_from_slice(&value.to_le_bytes());
        let delay = RestoredTimerDelay::from_compact_checkpoint(&state, 0).unwrap();
        assert_eq!(delay.nanos(), nanos);
    }
}

#[test]
fn evm_deletion_marker_requires_regular_file_before_bypassing_height_checks() {
    use node115_abci::engine::{
        EvmCheckpointFilterOutcome, MARKED_FOR_DELETION_MARKER, classify_evm_checkpoint_entry,
    };

    let dir = unique_tmp("deletion-marker");
    let marker = dir.join(MARKED_FOR_DELETION_MARKER);
    std::fs::create_dir_all(&marker).unwrap();
    let outcomes = |height| classify_evm_checkpoint_entry(&dir, height, 150, 300, 250);
    let directory_results = [149, 150, 250, 251, 300].map(outcomes);

    std::fs::remove_dir(&marker).unwrap();
    std::fs::write(&marker, b"").unwrap();
    let file_results = [149, 150, 250, 251, 300].map(outcomes);
    std::fs::remove_dir_all(&dir).unwrap();

    assert_eq!(
        directory_results,
        [
            EvmCheckpointFilterOutcome::DroppedStraggler,
            EvmCheckpointFilterOutcome::Retained,
            EvmCheckpointFilterOutcome::Retained,
            EvmCheckpointFilterOutcome::DroppedOutOfWindow,
            EvmCheckpointFilterOutcome::DroppedOutOfWindow,
        ],
    );
    assert_eq!(
        file_results,
        [EvmCheckpointFilterOutcome::SkippedMarkedForDeletion; 5],
    );
}

#[test]
fn daily_evm_archive_completion_prefers_final_regular_file() {
    use node115_abci::engine::{DailyEvmArchiveCompletion, plan_daily_evm_archive_completion};

    let dir = unique_tmp("archive-completion");
    std::fs::create_dir_all(&dir).unwrap();
    let temporary = dir.join("temporary.tar");
    let final_archive = dir.join("final.tar");
    let plan = || plan_daily_evm_archive_completion(&temporary, &final_archive);

    assert_eq!(plan(), DailyEvmArchiveCompletion::NoArchive);
    std::fs::write(&temporary, b"temporary contents").unwrap();
    assert_eq!(plan(), DailyEvmArchiveCompletion::PromoteTemporary);
    std::fs::create_dir(&final_archive).unwrap();
    assert_eq!(plan(), DailyEvmArchiveCompletion::PromoteTemporary);
    std::fs::remove_dir(&final_archive).unwrap();

    std::fs::write(&final_archive, b"finished contents").unwrap();
    assert_eq!(
        plan(),
        DailyEvmArchiveCompletion::KeepFinal { remove_temporary: true },
    );
    assert_eq!(std::fs::read(&temporary).unwrap(), b"temporary contents");
    assert_eq!(std::fs::read(&final_archive).unwrap(), b"finished contents");

    std::fs::remove_file(&temporary).unwrap();
    assert_eq!(
        plan(),
        DailyEvmArchiveCompletion::KeepFinal { remove_temporary: false },
    );
    std::fs::create_dir(&temporary).unwrap();
    assert_eq!(
        plan(),
        DailyEvmArchiveCompletion::KeepFinal { remove_temporary: false },
    );
    std::fs::remove_file(&final_archive).unwrap();
    assert_eq!(plan(), DailyEvmArchiveCompletion::NoArchive);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn first_replay_block_dispatches_the_actual_prepared_rows_after_the_count_guard() {
    use node115_abci::engine::{ApplyBlockPipelineError, ApplyBlockPipelineInput};
    use node115_abci::state::{ApplyBlockPreconditionError, REQUIRED_FEATURE_VERSION};

    let dir = unique_tmp("prepared-row-replay");
    let checkpoint = dir.join("9999");
    fs::create_dir_all(&checkpoint).unwrap();
    fs::write(checkpoint.join("CHECKPOINT_COMPLETE"), b"").unwrap();
    let restored = restore_checkpoint(&dir, 9_999, 9_999, 500, 4).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let mut engine = AbciEngine::new(AbciState::new(restored, 0, None));
    let (support, registry, reg_ctx) = sample_support_and_registry();
    let block = EngineBlock {
        prev_round: 500,
        new_round: 501,
        expected_loader_seq: 5,
        expected_copied_round: 500,
        external_votes: vec![],
        timer_eligible_heights: vec![],
        synthetic_local_root: None,
    };
    let mut input = ApplyBlockPipelineInput {
        block: &block,
        state_time: (10, 20),
        block_parent_time: (10, 20),
        header_actions: 3,
        payload_actions: 3,
        feature_version: REQUIRED_FEATURE_VERSION,
        prune_watermark: None,
    };
    let rows = ["fixture-a", "fixture-b"];
    assert_eq!(
        engine.apply_block_pipeline_with_rows(
            &input,
            &rows,
            &support,
            &registry,
            reg_ctx,
            |_| panic!("begin before count mismatch"),
            |_, _| panic!("row dispatched before count mismatch"),
            |_| panic!("end before count mismatch"),
            |_, _| panic!("selector entered before count mismatch"),
        ),
        Err(ApplyBlockPipelineError::Precondition(
            ApplyBlockPreconditionError::ActionCountMismatch {
                header_actions: 3,
                payload_actions: 2,
            },
        )),
    );
    assert_eq!(engine.state.height(), 9_999);
    assert_eq!(engine.state.round(), 500);

    let trace = std::cell::RefCell::new(Vec::new());
    input.header_actions = 2;
    let report = engine
        .apply_block_pipeline_with_rows(
            &input,
            &rows,
            &support,
            &registry,
            reg_ctx,
            |height| trace.borrow_mut().push(format!("begin:{height}")),
            |index, row| trace.borrow_mut().push(format!("{index}:{row}")),
            |height| trace.borrow_mut().push(format!("end:{height}")),
            |_, _| panic!("no candidate local root supplied"),
        )
        .unwrap();
    assert_eq!(
        trace.into_inner(),
        ["begin:10000", "0:fixture-a", "1:fixture-b", "end:10000"],
    );
    assert_eq!(report.engine_report.height, 10_000);
    assert_eq!(report.engine_report.round, 501);
}

#[test]
fn invalid_vote_rejects_block_before_state_or_vote_mutation() {
    use node115_abci::checkpoint_replay_fixture::BlockAdmissionError;
    let dir = unique_tmp("invalid-vote-preflight");
    fs::create_dir_all(dir.join("9999")).unwrap();
    fs::write(dir.join("9999/CHECKPOINT_COMPLETE"), b"").unwrap();
    let restored = restore_checkpoint(&dir, 9999, 9999, 500, 4).unwrap();
    let mut engine = AbciEngine::new(AbciState::new(restored, 0, None));
    let (support, registry, ctx) = sample_support_and_registry();
    let valid = ExternalDigestVote { action_tag: ACTION_TAG_ABCI_DIGEST_VOTE, height: 100,
        digest: [1; 32], voter_32: Some(([0x11; 32], true)), voter_20: None };
    let invalid = ExternalDigestVote { action_tag: 0, ..valid.clone() };
    let block = EngineBlock { prev_round: 500, new_round: 501, expected_loader_seq: 5,
        expected_copied_round: 500, external_votes: vec![valid, invalid],
        timer_eligible_heights: vec![], synthetic_local_root: None };
    let result = engine.apply_block(&block, &support, &registry, ctx, |_, _| 0);
    assert!(matches!(result, Err(BlockAdmissionError::InvalidActionTag { tag: 0 })));
    assert_eq!(engine.state.height(), 9999);
    assert_eq!(engine.state.round(), 500);
    assert!(engine.tracker.snapshot.is_empty());
    let events = std::cell::RefCell::new(Vec::new());
    let input = node115_abci::engine::ApplyBlockPipelineInput {
        block: &block, state_time: (10, 20), block_parent_time: (10, 20),
        header_actions: 1, payload_actions: 1,
        feature_version: node115_abci::state::REQUIRED_FEATURE_VERSION, prune_watermark: None,
    };
    let result = engine.apply_block_pipeline(&input, &support, &registry, ctx,
        |_| events.borrow_mut().push("begin"), |_| events.borrow_mut().push("action"),
        |_| events.borrow_mut().push("end"), |_, _| 0);
    assert!(matches!(result, Err(node115_abci::engine::ApplyBlockPipelineError::Admission(BlockAdmissionError::InvalidActionTag { tag: 0 }))));
    assert!(events.borrow().is_empty(), "rejected inputs must not call execution hooks");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn daily_evm_archive_checks_final_tar_and_preserves_quoted_exclusion() {
    use std::ffi::OsStr;

    let dir = unique_tmp("daily-tar");
    let home = dir.join("db");
    let checkpoint = home.join("checkpoint");
    let member = checkpoint.join("42");
    let temporary = dir.join("staged.tar");
    let final_tar = dir.join("published.tar");
    fs::create_dir_all(&member).unwrap();
    fs::write(member.join(TAR_COMPLETE_MARKER), b"marker").unwrap();

    let heights = [42, 7, 42, u64::MAX];
    let plan = |heights: &[u64]| build_daily_evm_tar_command(&home, heights, &temporary, &final_tar);
    assert!(plan(&[]).is_none());

    // A directory at the destination is not a finished archive.
    fs::create_dir(&final_tar).unwrap();
    let cmd = plan(&heights).expect("a nested marker is not an archive-completion signal");
    assert_eq!(cmd.get_program(), "tar");
    assert_eq!(
        cmd.get_args().collect::<Vec<_>>(),
        [
            OsStr::new("--exclude=\"**/TAR_COMPLETE\""),
            OsStr::new("-C"),
            checkpoint.as_os_str(),
            OsStr::new("-cf"),
            temporary.as_os_str(),
            OsStr::new("42"),
            OsStr::new("7"),
            OsStr::new("42"),
            OsStr::new("18446744073709551615"),
        ],
    );
    assert!(!temporary.exists());
    fs::remove_dir(&final_tar).unwrap();
    fs::write(&final_tar, b"existing archive").unwrap();
    assert!(plan(&heights).is_none());
    assert_eq!(fs::read(final_tar).unwrap(), b"existing archive");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn checkpoint_metadata_rejects_non_integer_height_and_round() {
    use node115_abci::lt_hash::LtHashes;
    use node115_abci::state::{AbciCheckpointBundle, CheckpointBundleError};

    let dir = unique_tmp("ckpt-invalid-json-number");
    let bundle = AbciCheckpointBundle { height: 7, round: 1, hardfork_version: 115,
        hardfork_height: None, lt_hashes: LtHashes::new() };
    bundle.save_to_checkpoint_dir(&dir).unwrap();
    let meta = dir.join("abci_state_meta.json");
    for (value, field) in [
        ("{\"height\":7.5,\"round\":1,\"hardfork_version\":115,\"hardfork_height\":null}", "height"),
        ("{\"height\":7,\"round\":1e2,\"hardfork_version\":115,\"hardfork_height\":null}", "round"),
        ("{\"height\":7,\"round\":1,\"hardfork_version\":115,\"hardfork_height\":nulltrue}", "hardfork_height"),
    ] {
        fs::write(&meta, value).unwrap();
        assert!(matches!(AbciCheckpointBundle::load_from_checkpoint_dir(&dir, 115),
            Err(CheckpointBundleError::CorruptPayload(name)) if name == field));
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn failed_checkpoint_overwrite_does_not_leave_completed_mixed_bundle() {
    use node115_abci::lt_hash::LtHashes;
    use node115_abci::state::{AbciCheckpointBundle, CheckpointBundleError};

    let dir = unique_tmp("ckpt-failed-overwrite-marker");
    let old = AbciCheckpointBundle { height: 10, round: 1, hardfork_version: 115,
        hardfork_height: None, lt_hashes: LtHashes::new() };
    old.save_to_checkpoint_dir(&dir).unwrap();
    fs::create_dir(dir.join("lt_hashes.tmp")).unwrap();
    let newer = AbciCheckpointBundle { height: 11, round: 2, ..old.clone() };
    assert!(newer.save_to_checkpoint_dir(&dir).is_err());
    let result = AbciCheckpointBundle::load_from_checkpoint_dir(&dir, 115);
    assert!(matches!(result, Err(CheckpointBundleError::MissingCompleteMarker)));
    fs::remove_dir(dir.join("lt_hashes.tmp")).unwrap();
    newer.save_to_checkpoint_dir(&dir).unwrap();
    assert_eq!(AbciCheckpointBundle::load_from_checkpoint_dir(&dir, 115).unwrap(), newer);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn daily_evm_archive_is_not_gated_by_a_sibling_marker() {
    let dir = unique_tmp("daily-tar-sibling");
    let temporary = dir.join("staged.tar");
    let final_tar = dir.join("published.tar");
    fs::create_dir_all(dir.join("checkpoint/7")).unwrap();
    fs::write(dir.join(TAR_COMPLETE_MARKER), b"marker").unwrap();
    assert!(build_daily_evm_tar_command(&dir, &[7], &temporary, &final_tar).is_some());
    fs::remove_dir_all(dir).unwrap();
}
