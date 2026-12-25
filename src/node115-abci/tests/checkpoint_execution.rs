use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use node115_abci::abci_hash::{AbciHashRecord, ReductionNode, ReductionRow};
use node115_abci::checkpoint_replay_fixture::{
    ACTION_TAG_ABCI_DIGEST_VOTE, BlockAdmissionError, ExternalDigestVote, ReplayBlock,
    ReplayEngineFixture, SupportContext,
};
use node115_abci::digest_reference_handoff::{Comparison, ReferenceRow};
use node115_abci::engine::{
    AbciEngine, ApplyBlockPipelineError, ApplyBlockStage, CheckpointBlockInput,
    CheckpointBlockReport, CheckpointExecutionError, CheckpointHandoff, CheckpointKind,
    EngineBlock, RootPlan, RootPlanError,
};
use node115_abci::state::{
    AbciState, ApplyBlockPreconditionError, REQUIRED_REPLAY_CHAIN, ReplayInitializer, RestoredState,
};

// Computed independently with blake3 1.8.5, see RE-009-node115-abci-checkpoint-execution.
const STATE: &[u8] = b"\x81\xa6height\xcd\x27\x10";
const RAW: &str = "f7a1a4d12d289a818cffced598c41164543c9fa8bca63952f376cc552d91d98f";
const LINKED: &str = "224cdd36632e153b689c509b9116420591cf2cb295675c51af6ab6572321fcf9";

fn digest(hex: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn leaf(_: &AbciState) -> ReductionNode {
    ReductionNode::Leaf(std::array::from_fn(|i| i as u8))
}

fn engine(height: u64, interval: u64, freeze: Option<u64>) -> AbciEngine {
    AbciEngine::new(AbciState::new(
        RestoredState {
            checkpoint_path: height.to_string().into(),
            height,
            round: 500,
            loader_seq: 5,
            copied_round: 500,
            replay_initializer: ReplayInitializer {
                initial_height: height,
                initial_round: 500,
            },
        },
        interval,
        freeze,
    ))
}

fn block(round: u64) -> EngineBlock {
    EngineBlock {
        prev_round: round,
        new_round: round + 1,
        expected_loader_seq: 5,
        expected_copied_round: 500,
        external_votes: vec![],
        timer_eligible_heights: vec![],
        synthetic_local_root: Some([0xee; 32]),
    }
}

fn input(block: &EngineBlock) -> CheckpointBlockInput<'_, u8> {
    CheckpointBlockInput {
        block,
        rows: &[7, 8],
        incoming_clock: None,
        header_actions: 2,
        chain: REQUIRED_REPLAY_CHAIN,
    }
}

fn support() -> SupportContext {
    SupportContext {
        weights_32: BTreeMap::from([([1; 32], 40), ([2; 32], 60)]),
        eligible_20: BTreeSet::from([[1; 20]]),
        stored_total_20: 1,
        fraction_20: 0.5,
    }
}

fn vote(tag: u64) -> ExternalDigestVote {
    ExternalDigestVote {
        action_tag: tag,
        height: 60_000,
        digest: [7; 32],
        voter_32: Some(([1; 32], true)),
        voter_20: Some(([1; 20], true)),
    }
}

fn row(height: u64, digest: [u8; 32]) -> ReferenceRow {
    ReferenceRow {
        height,
        digest,
        members: BTreeSet::from([[1; 20]]),
    }
}

fn no_capture(
    engine: &mut AbciEngine,
    input: &CheckpointBlockInput<'_, u8>,
    linked: Vec<u64>,
) -> Result<CheckpointBlockReport, CheckpointExecutionError> {
    engine.apply_checkpoint_block(
        input,
        &support(),
        &BTreeMap::new(),
        0,
        |_, _| {},
        |_| linked,
        |_| panic!("unexpected capture"),
        |_, _| panic!("unexpected serializer"),
        |_, _| panic!("unexpected selector"),
    )
}

#[test]
fn restored_h_and_successor_compare_before_pruning_and_hash_the_exact_serialization() {
    let mut e = engine(9_999, 1, None);
    let initial = e
        .capture_restored_checkpoint(leaf, |_, _| panic!("raw only"), |_, _| 1)
        .unwrap()
        .unwrap();
    assert_eq!(initial.raw.height, 9_999);
    assert_eq!(initial.raw.digest, digest(RAW));
    assert!(initial.checkpoint.is_none());
    e.local_raw_history.insert(10_000, [9; 32]);
    e.linked_history = BTreeMap::from([(4, [4; 32]), (5, [5; 32]), (9_999, [0xff; 32])]);
    e.tracker.handoff.ready = vec![
        row(10_000, [9; 32]),
        row(7, [1; 32]),
        row(9_999, digest(RAW)),
    ];
    let block = block(500);
    let i = input(&block);
    e.raw_quorum_height = Some(8);
    let events = RefCell::new(vec![]);
    let report = e
        .apply_checkpoint_block(
            &i,
            &support(),
            &BTreeMap::new(),
            0,
            |s, rows| {
                assert_eq!((s.height(), s.round()), (10_000, 501));
                assert_eq!(rows, &[7, 8]);
                events.borrow_mut().push("execute")
            },
            |_| {
                events.borrow_mut().push("finalize");
                vec![4, 2, 4]
            },
            |s| {
                events.borrow_mut().push("capture");
                leaf(s)
            },
            |s, k| {
                assert_eq!((s.height(), k), (10_000, CheckpointKind::Periodic));
                events.borrow_mut().push("serialize");
                Ok(STATE.to_vec())
            },
            |_, _| 1,
        )
        .unwrap();
    assert_eq!(
        events.into_inner(),
        ["execute", "finalize", "capture", "serialize"]
    );
    let execution = report.pipeline.engine_report;
    assert_eq!(execution.quorum_sink_lines.len(), 3);
    assert_eq!(execution.quorum_sink_lines, e.quorum_sink_log);
    assert_eq!(
        execution
            .handoff
            .comparisons
            .iter()
            .map(|r| &r.comparison)
            .collect::<Vec<_>>(),
        [
            &Comparison::Equal,
            &Comparison::MissingLocal,
            &Comparison::Equal
        ]
    );
    assert_eq!(
        (
            report.pipeline.pruned_history_entries,
            report.pruned_linked_entries
        ),
        (2, 1)
    );
    assert_eq!(
        (e.raw_quorum_height, e.linked_quorum_height),
        (Some(10_000), Some(4))
    );
    assert_eq!(e.local_raw_history, BTreeMap::from([(10_000, digest(RAW))]));
    assert_eq!(
        e.linked_history,
        BTreeMap::from([(5, [5; 32]), (9_999, [0xff; 32]), (10_000, digest(LINKED))])
    );
    assert_eq!(
        report.raw_hash_line.unwrap(),
        format!(
            concat!(
                "{{\"height\":10000,\"abci_digest\":\"0x{}\",\"exchange_abci_hash\":",
                "\"0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\"}}\n"
            ),
            RAW
        )
    );
    let cp = report.checkpoint.unwrap();
    assert_eq!(cp.serialized_state, STATE);
    assert_eq!(cp.raw_digest, digest(RAW));
    assert_eq!(cp.linked_digest, digest(LINKED));
    let mut payload = [0; 40];
    payload[..2].copy_from_slice(&[0x10, 0x27]);
    payload[8..].copy_from_slice(&digest(LINKED));
    assert_eq!(cp.handoff(0, 0), CheckpointHandoff::Queue(payload));
    assert_eq!(cp.handoff(2, 2), CheckpointHandoff::Queue(payload));
    assert_eq!(cp.handoff(1, 0), CheckpointHandoff::Retain);
    assert_eq!(cp.handoff(0, 1), CheckpointHandoff::Retain);
    assert_eq!(
        cp.handoff(0, u64::MAX - 1),
        CheckpointHandoff::CounterOverflow
    );
    assert!(matches!(
        e.capture_restored_checkpoint(leaf, |_, _| panic!(), |_, _| panic!()),
        Err(CheckpointExecutionError::ReplayAlreadyStarted)
    ));
}

#[test]
fn mismatch_preserves_both_histories_after_observing_the_entire_batch() {
    let mut e = engine(9_999, 1, None);
    e.local_raw_history.insert(4, [0; 32]);
    e.linked_history.insert(4, [1; 32]);
    e.tracker.handoff.ready = vec![row(4, [1; 32]), row(8, [0; 32])];
    let report = no_capture(&mut e, &input(&block(500)), vec![4]).unwrap();
    assert_eq!(
        report.pipeline.stages.last(),
        Some(&ApplyBlockStage::VerifyStateRoot)
    );
    assert!(report.pipeline.engine_report.handoff.has_mismatch());
    assert_eq!(e.quorum_sink_log.len(), 2);
    assert_eq!(
        (e.raw_quorum_height, e.linked_quorum_height),
        (Some(8), Some(4))
    );
    assert_eq!(e.local_raw_history[&4], [0; 32]);
    assert_eq!(e.linked_history[&4], [1; 32]);
    assert!(report.checkpoint.is_none() && report.raw_hash_line.is_none());
}

#[test]
fn empty_batches_reuse_maxima_and_saturating_successors_keep_max_key() {
    let mut e = engine(1, 100, None);
    e.tracker.handoff.ready = vec![row(u64::MAX, [0; 32]), row(0, [0; 32])];
    no_capture(&mut e, &input(&block(500)), vec![u64::MAX, 2]).unwrap();
    e.local_raw_history = BTreeMap::from([(u64::MAX, [0; 32]), (u64::MAX - 1, [1; 32])]);
    e.linked_history = e.local_raw_history.clone();
    let r = no_capture(&mut e, &input(&block(501)), vec![]).unwrap();
    assert_eq!(
        (r.pipeline.pruned_history_entries, r.pruned_linked_entries),
        (1, 1)
    );
    assert_eq!(e.local_raw_history, BTreeMap::from([(u64::MAX, [0; 32])]));
    assert_eq!(e.linked_history, e.local_raw_history);
}

#[test]
fn filtered_rows_do_not_advance_the_raw_watermark() {
    let mut e = engine(1, 100, None);
    let mut empty = row(99, [1; 32]);
    empty.members.clear();
    e.tracker.handoff.ready = vec![empty, row(0, [1; 32])];
    e.local_raw_history.insert(1, [2; 32]);
    no_capture(&mut e, &input(&block(500)), vec![]).unwrap();
    assert_eq!(e.raw_quorum_height, Some(0));
    assert_eq!(e.local_raw_history[&1], [2; 32]);
    assert_eq!(e.quorum_sink_log.len(), 1);
}

#[test]
fn mode_two_drains_without_sinking_comparing_pruning_or_publishing() {
    let mut e = engine(9_999, 0, None).with_root_context_mode(2);
    e.tracker.handoff.ready = vec![row(3, [1; 32])];
    e.local_raw_history.insert(3, [2; 32]);
    e.linked_history.insert(1, [3; 32]);
    let r = no_capture(&mut e, &input(&block(500)), vec![2]).unwrap();
    assert_eq!(r.pipeline.stages.last(), Some(&ApplyBlockStage::EndBlock));
    assert!(e.tracker.handoff.ready.is_empty() && e.quorum_sink_log.is_empty());
    assert_eq!((e.raw_quorum_height, e.linked_quorum_height), (None, None));
    assert_eq!((e.local_raw_history.len(), e.linked_history.len()), (1, 1));
    assert!(!r.pipeline.engine_report.handoff.has_mismatch());
}

#[test]
fn freeze_overrides_interval_and_selects_the_token_even_at_fixed_height() {
    for height in [9_999, 10_000] {
        let mut e = engine(height - 1, 0, Some(height));
        let r = e
            .apply_checkpoint_block(
                &input(&block(500)),
                &support(),
                &BTreeMap::new(),
                0,
                |_, _| {},
                |_| vec![],
                leaf,
                |_, kind| {
                    assert_eq!(kind, CheckpointKind::Freeze);
                    Ok(vec![])
                },
                |_, _| 1,
            )
            .unwrap();
        let cp = r.checkpoint.unwrap();
        assert_eq!(
            cp.handoff(0, 0),
            if height == 10_000 {
                CheckpointHandoff::Retain
            } else {
                CheckpointHandoff::Discard
            }
        );
        assert!(matches!(
            no_capture(&mut e, &input(&block(501)), vec![]),
            Err(CheckpointExecutionError::Pipeline(
                ApplyBlockPipelineError::Precondition(
                    ApplyBlockPreconditionError::StateFrozen { .. }
                )
            ))
        ));
    }
    let e = engine(0, 0, Some(9_998)).with_root_context_mode(2);
    assert!(matches!(
        e.root_plan(9_999),
        Err(RootPlanError::PastFreeze { .. })
    ));
    assert_eq!(e.root_plan(10_000), Ok(RootPlan::Skip));
    let e = engine(0, 0, None);
    assert_eq!(e.root_plan(1), Err(RootPlanError::ZeroInterval));
    assert_eq!(
        e.root_plan(10_000),
        Ok(RootPlan::Checkpoint(CheckpointKind::Periodic))
    );
}

#[test]
fn serialization_failure_leaves_only_the_raw_publication() {
    let mut e = engine(9_999, 0, None);
    let r = e.apply_checkpoint_block(
        &input(&block(500)),
        &support(),
        &BTreeMap::new(),
        0,
        |_, _| {},
        |_| vec![],
        leaf,
        |_, _| Err(std::io::Error::other("fixture")),
        |_, _| 1,
    );
    let Err(CheckpointExecutionError::Serialize { raw_hash_line, .. }) = r else {
        panic!("expected a serialization failure");
    };
    assert!(raw_hash_line.contains(RAW));
    assert_eq!(e.state.height(), 10_000);
    assert_eq!(e.local_raw_history[&10_000], digest(RAW));
    assert!(e.linked_history.is_empty());
}

#[test]
fn both_publications_evict_on_the_fifty_first_distinct_key() {
    let mut e = engine(9_999, 1, None);
    e.local_raw_history = (0..50).map(|h| (h, [0; 32])).collect();
    e.linked_history = (10..60).map(|h| (h, [0; 32])).collect();
    e.apply_checkpoint_block(
        &input(&block(500)),
        &support(),
        &BTreeMap::new(),
        0,
        |_, _| {},
        |_| vec![],
        leaf,
        |_, _| Ok(STATE.to_vec()),
        |_, _| 1,
    )
    .unwrap();
    assert_eq!(
        (e.local_raw_history.len(), e.linked_history.len()),
        (50, 50)
    );
    assert_eq!(e.local_raw_history.first_key_value().unwrap().0, &1);
    assert_eq!(e.linked_history.first_key_value().unwrap().0, &11);
}

#[test]
fn guards_use_the_materialized_pair_and_actual_rows_before_any_mutation() {
    let mut e = engine(4, 1, None);
    let mut b = block(500);
    b.external_votes = vec![vote(ACTION_TAG_ABCI_DIGEST_VOTE), vote(0xdc)];
    b.expected_copied_round = 0;
    let mut i = input(&b);
    i.header_actions = 1;
    use ApplyBlockPipelineError::{Admission, Precondition};
    use CheckpointExecutionError::Pipeline;
    assert!(matches!(
        no_capture(&mut e, &i, vec![]),
        Err(Pipeline(Precondition(
            ApplyBlockPreconditionError::ParentTimeMismatch { .. }
        )))
    ));
    b.expected_copied_round = 500;
    let mut i = input(&b);
    i.header_actions = 1;
    assert!(matches!(
        no_capture(&mut e, &i, vec![]),
        Err(Pipeline(Precondition(
            ApplyBlockPreconditionError::ActionCountMismatch {
                payload_actions: 2,
                ..
            }
        )))
    ));
    i.header_actions = 2;
    assert!(matches!(
        no_capture(&mut e, &i, vec![]),
        Err(Pipeline(Admission(BlockAdmissionError::InvalidActionTag {
            tag: 0xdc
        })))
    ));
    assert!(e.tracker.snapshot.is_empty());
    assert_eq!((e.state.height(), e.state.round()), (4, 500));
}

#[test]
fn standalone_replay_preflights_all_tags_and_carries_the_highest_reference() {
    let mut e = ReplayEngineFixture::from_restored(engine(9_999, 1, None).state.inner, 1, None);
    let mut b = ReplayBlock {
        prev_round: 500,
        new_round: 501,
        expected_loader_seq: 5,
        expected_copied_round: 500,
        votes: vec![vote(0xdd), vote(0xdc)],
        timer_eligible_heights: vec![],
        synthetic_local_root: Some([9; 32]),
    };
    assert!(matches!(
        e.apply_block(&b, &support(), &BTreeMap::new(), 0, |_, _| 1),
        Err(BlockAdmissionError::InvalidActionTag { .. })
    ));
    assert!(e.tracker_snapshot.is_empty());
    assert_eq!(e.state.height, 9_999);
    b.votes.clear();
    e.local_raw_history = (1..=52).map(|h| (h, [0; 32])).collect();
    e.tracker_handoff.ready = vec![row(2, [0; 32]), row(1, [0; 32])];
    e.apply_block(&b, &support(), &BTreeMap::new(), 0, |_, _| 1)
        .unwrap();
    assert_eq!(e.raw_quorum_height, Some(2));
    assert_eq!(e.local_raw_history.len(), 50);
    assert_eq!(e.local_raw_history.first_key_value().unwrap().0, &4);
    assert_eq!(e.local_raw_history[&10_000], [9; 32]);
}

#[test]
fn validator_recheck_uses_promoted_height_for_seal_and_cutoff() {
    let mut e = engine(1, 1, None);
    let mut s = support();
    e.seal_target = Some(60_000);
    e.tracker.max_watermark = 99_000;
    e.tracker.pending_heights.extend([9_999, 10_000]);
    assert!(
        !e.tracker
            .record_vote(&vote(0xdd), &s, e.seal_target)
            .unwrap()
            .selected_transition
    );
    s.weights_32.remove(&[2; 32]);
    assert_eq!(e.recheck_candidates(&s), [60_000]);
    assert!(e.tracker.seal_marker);
    assert_eq!(e.tracker.max_watermark, 99_000);
    // The cutoff 10_000 prunes only the height map: #115 keeps the +0x60
    // schedule row 9_999 (RE-009-i3923-hash-signature-recheck-115).
    assert_eq!(
        e.tracker.pending_heights,
        BTreeSet::from([9_999, 10_000, 60_000])
    );
    assert!(e.recheck_candidates(&s).is_empty());
}

#[test]
fn raw_hash_line_preserves_nested_empty_arrays_and_unsigned_indices() {
    let tree = ReductionNode::Nested(vec![
        ReductionRow {
            index: u64::MAX,
            value: ReductionNode::Nested(vec![]),
        },
        ReductionRow {
            index: 3,
            value: ReductionNode::Leaf([0xab; 32]),
        },
    ]);
    let line = AbciHashRecord {
        height: 0,
        digest: [0; 32],
        tree: &tree,
    }
    .json_line();
    assert_eq!(
        line,
        format!(
            "{{\"height\":0,\"abci_digest\":\"0x{}\",\"exchange_abci_hash\":[[18446744073709551615,[]],[3,\"0x{}\"]]}}\n",
            "00".repeat(32),
            "ab".repeat(32)
        )
    );
}

#[test]
fn mode_two_wraps_the_shared_height_after_finalizing_a_saturated_state() {
    let mut e = engine(u64::MAX, 1, None).with_root_context_mode(2);
    e.tracker.handoff.ready.push(row(1, [0; 32]));
    let result = no_capture(&mut e, &input(&block(500)), vec![]);
    assert!(matches!(
        result,
        Err(CheckpointExecutionError::Pipeline(
            ApplyBlockPipelineError::Admission(BlockAdmissionError::SharedHeightMismatch {
                state: u64::MAX,
                observed: 0
            })
        ))
    ));
    assert_eq!(
        (e.state.height(), e.state.round(), e.shared_height),
        (u64::MAX, 501, 0)
    );
    assert!(e.tracker.handoff.ready.is_empty() && e.quorum_sink_log.is_empty());
}

#[test]
fn compact_state_rotates_clocks_before_actions_and_publishes_updated_state() {
    use node115_abci::actions::{ActionMembership, ItemResult, PreparedAction};
    use node115_abci::state::ClockWords;
    use std::fs;
    let dir = std::env::temp_dir().join(format!("abci-compact-exec-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join("8")).unwrap();
    fs::write(dir.join("8/CHECKPOINT_COMPLETE"), []).unwrap();
    let mut image = vec![0u8; 0x42c8];
    for (offset, value) in [
        (0, 1u64),
        (8, 22),
        (0x18, 5),
        (0x20, 500),
        (0x28, 8),
        (0x30, 500),
        (0xb40, 4),
        (0xb48, 7),
        (0x39c8, 100),
        (0x4198, 1_000),
    ] {
        image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    image[0xb9a] = 3;
    image[0x60..0x64].copy_from_slice(&(-1_i32).to_le_bytes());
    image[0x64..0x68].copy_from_slice(&u32::MAX.to_le_bytes());
    let state = AbciState::from_post_restore_image(&dir, 8, &image).unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(state.actions.index, 22);
    let mut e = AbciEngine::new(state);
    let b = block(500);
    let incoming = ClockWords {
        date_word: 1,
        seconds: 0,
        nanos: 0,
    };
    let rows = [PreparedAction {
        tag: 0x1a2,
        inline: [1; 20],
        descriptor: [2; 20],
        payload: 42,
    }];
    let i = CheckpointBlockInput {
        block: &b,
        rows: &rows,
        header_actions: 1,
        chain: REQUIRED_REPLAY_CHAIN,
        incoming_clock: Some(incoming),
    };
    let r = e
        .apply_checkpoint_block(
            &i,
            &support(),
            &BTreeMap::new(),
            0,
            |s, items| {
                assert_eq!(s.actions.index, 0);
                assert_eq!(s.clocks.unwrap().previous.date_word, u32::MAX);
                assert_eq!(s.clocks.unwrap().current, incoming);
                let r = s.actions.execute_group(
                    true,
                    items,
                    &ActionMembership::default(),
                    |_| 1,
                    |state, payload| {
                        assert_eq!(state.checks, if payload.is_some() { 6 } else { 5 });
                        0x1a2
                    },
                    |s, &value| {
                        assert_eq!(s.successful_checks, 9);
                        value
                    },
                );
                assert_eq!(r.items, [ItemResult::Continued(42)]);
                s.hardfork_height = Some(9);
            },
            |s| {
                assert_eq!(s.actions.index, 1);
                vec![]
            },
            |s| {
                assert_eq!(s.actions.checks, 6);
                leaf(s)
            },
            |s, k| {
                assert_eq!(k, CheckpointKind::Freeze);
                Ok(s.actions.successful_checks.to_le_bytes().to_vec())
            },
            |_, _| 1,
        )
        .unwrap();
    assert_eq!(r.freeze_changed, Some(true));
    assert_eq!(r.checkpoint.unwrap().serialized_state, 9u64.to_le_bytes());
}

#[test]
fn missing_clock_input_state_is_an_error_before_begin() {
    use node115_abci::state::ClockWords;
    let mut e = engine(1, 100, None);
    let b = block(500);
    let mut i = input(&b);
    i.incoming_clock = Some(ClockWords {
        date_word: 1,
        seconds: 1,
        nanos: 1,
    });
    assert!(matches!(
        no_capture(&mut e, &i, vec![]),
        Err(CheckpointExecutionError::Pipeline(
            ApplyBlockPipelineError::MissingRestoredClocks
        ))
    ));
    assert_eq!((e.state.height(), e.state.round()), (1, 500));
}

#[test]
fn both_legacy_paths_stop_before_the_round_check_at_or_past_freeze() {
    for (freeze, expected) in [
        (10, BlockAdmissionError::StateFrozen { height: 10 }),
        (
            9,
            BlockAdmissionError::FreezeHeightBelowCurrent {
                height: 10,
                freeze: 9,
            },
        ),
    ] {
        let mut e = engine(10, 1, Some(freeze));
        let mut lower = ReplayEngineFixture::from_restored(e.state.inner.clone(), 1, Some(freeze));
        let mut b = block(500);
        b.new_round = 500;
        let rb = ReplayBlock {
            prev_round: 500,
            new_round: 500,
            expected_loader_seq: 5,
            expected_copied_round: 500,
            votes: vec![],
            timer_eligible_heights: vec![],
            synthetic_local_root: None,
        };
        assert_eq!(
            e.apply_block(&b, &support(), &BTreeMap::new(), 0, |_, _| panic!())
                .unwrap_err(),
            expected
        );
        assert_eq!(
            lower
                .apply_block(&rb, &support(), &BTreeMap::new(), 0, |_, _| panic!())
                .unwrap_err(),
            expected
        );
        assert_eq!(e.state.inner, lower.state);
        assert_eq!(e.state.height(), 10);
    }
}

#[test]
fn restored_chain_controls_admission_before_begin() {
    use node115_abci::engine::ChainName;
    use std::fs;
    let dir = std::env::temp_dir().join(format!("abci-chain-{}", std::process::id()));
    fs::create_dir_all(dir.join("8")).unwrap();
    fs::write(dir.join("8/CHECKPOINT_COMPLETE"), []).unwrap();
    let mut image = vec![0u8; 0x42c8];
    for (offset, value) in [(0x18, 5u64), (0x20, 500), (0x28, 8), (0x30, 500), (0x39c8, 100)] {
        image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    let b = block(500);
    for tag in 0..=255 {
        image[0xb9a] = tag;
        let state = AbciState::from_post_restore_image(&dir, 8, &image).unwrap();
        let mut e = AbciEngine::new(state.clone());
        let mut i = input(&b);
        i.header_actions = 1;
        assert!(matches!(no_capture(&mut e, &i, vec![]),
            Err(CheckpointExecutionError::Pipeline(ApplyBlockPipelineError::Precondition(
                ApplyBlockPreconditionError::ActionCountMismatch { .. })))));
        assert_eq!(e.state, state);
        i.header_actions = 2;
        if tag == 3 {
            i.chain = ChainName::Testnet;
            no_capture(&mut e, &i, vec![]).unwrap();
            assert_eq!((e.state.height(), e.state.round()), (9, 501));
        } else {
            assert!(matches!(no_capture(&mut e, &i, vec![]),
                Err(CheckpointExecutionError::Pipeline(ApplyBlockPipelineError::Precondition(
                    ApplyBlockPreconditionError::FeatureVersionMismatch { expected: 3, actual }
                ))) if actual == tag), "accepted or misreported image tag {tag}");
            assert_eq!(e.state, state);
            assert!(e.apply_block(&b, &support(), &BTreeMap::new(), 0, |_, _| panic!()).is_err());
            assert_eq!(e.state, state);
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn nested_prefix_drives_compact_replay_to_periodic_checkpoint() {
    use node115_abci::engine::CompactReplayBlock;
    use node115_abci::state::ClockWords;
    use std::fs;

    // Independent little-endian fixture. The first two words are opaque.
    let mut prefix = [0xa5; 0x44];
    prefix[0x10..].copy_from_slice(&[
        2, 0, 0, 0, 0, 0, 0, 0, // header count
        7, 2, 0, 0, 0, 0, 0, 0, // round 519
        244, 1, 0, 0, 0, 0, 0, 0, // parent 500
        5, 0, 0, 0, 0, 0, 0, 0, 41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 1, 2, 3, 4,
    ]);
    for n in 0..prefix.len() {
        assert!(CompactReplayBlock::from_nested_prefix(&prefix[..n], vec![], vec![]).is_none());
    }
    let dir = std::env::temp_dir().join(format!("abci-prefix-{}", std::process::id()));
    fs::create_dir_all(dir.join("9999")).unwrap();
    fs::write(dir.join("9999/CHECKPOINT_COMPLETE"), []).unwrap();
    let mut image = vec![0u8; 0x42c8];
    for (offset, value) in [(0x18, 5u64), (0x20, 41), (0x28, 9999), (0x30, 500)] {
        image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    image[0xb9a] = 3;
    image[0x60..0x64].fill(255);
    image[0x4198..0x41a0].copy_from_slice(&1_000u64.to_le_bytes());
    let state = AbciState::from_post_restore_image(&dir, 9999, &image).unwrap();
    fs::remove_dir_all(dir).unwrap();
    let mut e = AbciEngine::new(state.clone());
    for offset in [0x17, 0x19, 0x20, 0x2f, 0x37] {
        let mut damaged = prefix;
        damaged[offset] ^= 2;
        let bad = CompactReplayBlock::from_nested_prefix(&damaged, vec![], vec![]).unwrap();
        let err =
            no_capture(&mut e, &bad.input(&[7, 8], REQUIRED_REPLAY_CHAIN), vec![]).unwrap_err();
        let CheckpointExecutionError::Pipeline(ApplyBlockPipelineError::Precondition(err)) = err
        else {
            panic!("unexpected error {err:?}")
        };
        assert!(matches!(
            (offset, err),
            (
                0x17,
                ApplyBlockPreconditionError::ActionCountMismatch { .. }
            ) | (0x19, ApplyBlockPreconditionError::NonAdvancingRound { .. })
                | (
                    0x20,
                    ApplyBlockPreconditionError::ParentRoundMismatch { .. }
                )
                | (
                    0x2f | 0x37,
                    ApplyBlockPreconditionError::ParentTimeMismatch { .. }
                )
        ));
        assert_eq!(e.state, state);
    }
    let decoded = CompactReplayBlock::from_nested_prefix(&prefix, vec![], vec![]).unwrap();
    let result = e
        .apply_checkpoint_block(
            &decoded.input(&[7, 8], REQUIRED_REPLAY_CHAIN),
            &support(),
            &BTreeMap::new(),
            0,
            |s, rows| {
                assert_eq!((s.height(), s.round(), rows), (10000, 519, &[7, 8][..]));
                let clocks = s.clocks.unwrap();
                assert_eq!(clocks.previous, state.clocks.unwrap().current);
                assert_eq!(
                    clocks.current,
                    ClockWords {
                        date_word: 0,
                        seconds: 0x80000000,
                        nanos: 0x04030201,
                    }
                );
            },
            |s| {
                assert_eq!(s.clocks.unwrap().current.nanos, 0x04030201);
                vec![]
            },
            leaf,
            |s, kind| {
                assert_eq!(kind, CheckpointKind::Periodic);
                let mut bytes = b"\x81\xa6height\xcd".to_vec();
                bytes.extend(u16::try_from(s.height()).unwrap().to_be_bytes());
                Ok(bytes)
            },
            |_, _| 1,
        )
        .unwrap();
    let checkpoint = result.checkpoint.unwrap();
    assert_eq!(checkpoint.serialized_state, STATE);
    assert_eq!(checkpoint.raw_digest, digest(RAW));
    assert_eq!(checkpoint.linked_digest, digest(LINKED));
}

fn compact_begin_engine(period: u64, last: u64) -> AbciEngine {
    use std::fs;
    let dir = std::env::temp_dir().join(format!(
        "abci-bucket-{}-{period}-{last}",
        std::process::id()
    ));
    fs::create_dir_all(dir.join("8")).unwrap();
    fs::write(dir.join("8/CHECKPOINT_COMPLETE"), []).unwrap();
    let mut image = vec![0u8; 0x42c8];
    for (offset, value) in [
        (0x18, 5u64),
        (0x20, 500),
        (0x28, 8),
        (0x30, 500),
        (0x39c8, 100),
        (0x4198, period),
        (0x41a0, last),
    ] {
        image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    image[0xb9a] = 3;
    let state = AbciState::from_post_restore_image(&dir, 8, &image).unwrap();
    fs::remove_dir_all(dir).unwrap();
    AbciEngine::new(state)
}

#[test]
fn compact_begin_empty_block_cannot_complete_with_zero_period() {
    let mut e = compact_begin_engine(0, 0);
    let b = block(500);
    let mut i = input(&b);
    i.rows = &[];
    i.header_actions = 0;
    i.incoming_clock = e.state.clocks.map(|c| c.current);
    let before = e.state.clone();
    assert!(no_capture(&mut e, &i, vec![]).is_err());
    assert_eq!(e.state, before);
}

#[test]
fn compact_begin_empty_and_duplicate_rows_use_incoming_time_even_if_clock_stays_ahead() {
    use node115_abci::state::ClockWords;
    let mut e = compact_begin_engine(250, 3);
    let mut incoming = ClockWords {
        date_word: (1970 << 13) | (1 << 4) | 10,
        seconds: 0,
        nanos: 999_999_999,
    };
    e.state.clocks.as_mut().unwrap().current = ClockWords {
        seconds: 10,
        nanos: 0,
        ..incoming
    };
    let initial = e.state.clone();
    let b = block(500);
    let mut i = input(&b);
    i.rows = &[];
    i.header_actions = 0;
    i.incoming_clock = Some(incoming);
    no_capture(&mut e, &i, vec![]).unwrap();
    let mut at_boundary = AbciEngine::new(initial);
    incoming.seconds = 1;
    incoming.nanos = 0;
    i.incoming_clock = Some(incoming);
    no_capture(&mut at_boundary, &i, vec![]).unwrap();
    assert_eq!(e.state.clocks, at_boundary.state.clocks);
    assert!(
        e.state != at_boundary.state,
        "only the second empty block crosses into bucket 4"
    );

    let b = block(501);
    let mut i = input(&b);
    i.rows = &[7, 7];
    i.incoming_clock = Some(incoming);
    no_capture(&mut e, &i, vec![]).unwrap();
    no_capture(&mut at_boundary, &i, vec![]).unwrap();
    assert_eq!(e.state, at_boundary.state);
    assert_eq!((e.state.height(), e.state.round()), (10, 502));
}

#[test]
fn compact_begin_bucket_precedes_duplicate_rows_and_respects_count_guard() {
    use node115_abci::state::ClockWords;
    for (date_word, period, last, expected) in [
        (0xf636d9, 1, 0, 0),                 // 1969-12-31, clamped
        (0xfa03d4, 1, 5, 951_868_800_123),   // 2000-03-01
        (0x10683cb, 10_000_000_000, 1, 410), // 2100-03-01
        (0xfa03d4, 1, u64::MAX, u64::MAX),
    ] {
        let mut e = compact_begin_engine(period, last);
        let b = block(500);
        let mut i = input(&b);
        i.rows = &[7, 7];
        i.incoming_clock = Some(ClockWords {
            date_word,
            seconds: 0,
            nanos: 123_999_999,
        });
        i.header_actions = 1;
        assert!(matches!(
            no_capture(&mut e, &i, vec![]),
            Err(CheckpointExecutionError::Pipeline(
                ApplyBlockPipelineError::Precondition(
                    ApplyBlockPreconditionError::ActionCountMismatch { .. }
                )
            ))
        ));
        assert_eq!(e.state.begin_block_logic_guard.unwrap().last_bucket, last);
        i.header_actions = 2;
        e.apply_checkpoint_block(
            &i,
            &support(),
            &BTreeMap::new(),
            0,
            |s, rows| {
                assert_eq!(rows, &[7, 7]);
                let guard = s.begin_block_logic_guard.unwrap();
                assert_eq!((guard.bucket_millis, guard.last_bucket), (period, expected));
            },
            |_| vec![],
            leaf,
            |_, _| unreachable!(),
            |_, _| 1,
        )
        .unwrap();
    }
}

#[test]
fn compact_begin_resets_action_counts_before_the_first_group() {
    use node115_abci::actions::{ActionMembership, PreparedAction};
    use node115_abci::state::{ACTION_SUCCESS_CODE, ClockWords};

    let mut e = compact_begin_engine(1_000, 86_399);
    e.state.actions.checks = u64::MAX;
    e.state.actions.successful_checks = 9;
    e.state.clocks.as_mut().unwrap().current = ClockWords {
        date_word: 0xf6401a, // 1970-01-01
        seconds: 86_399,
        nanos: 999_999_999,
    };
    let b = block(500);
    let i = CheckpointBlockInput {
        block: &b,
        rows: &[PreparedAction {
            tag: ACTION_SUCCESS_CODE,
            inline: [1; 20],
            descriptor: [2; 20],
            payload: (),
        }],
        header_actions: 1,
        chain: REQUIRED_REPLAY_CHAIN,
        incoming_clock: Some(ClockWords {
            date_word: 0xf6402a, // 1970-01-02
            seconds: 0,
            nanos: 0,
        }),
    };
    e.apply_checkpoint_block(
        &i,
        &support(),
        &BTreeMap::new(),
        0,
        |s, rows| {
            assert_eq!((s.actions.index_tag, s.actions.index), (1, 0));
            assert_eq!((s.actions.checks, s.actions.successful_checks), (0, 0));
            s.actions.execute_group(
                true,
                rows,
                &ActionMembership::default(),
                |_| 1,
                |_, _| ACTION_SUCCESS_CODE,
                |_, _| (),
            );
        },
        |_| vec![],
        leaf,
        |_, _| unreachable!(),
        |_, _| 1,
    )
    .unwrap();
    let a = e.state.actions;
    assert_eq!((a.index, a.checks, a.successful_checks), (1, 2, 2));
}

#[test]
fn compact_begin_action_counts_use_the_stored_dates_only_on_a_new_bucket() {
    use node115_abci::state::{CheckpointClocks, ClockWords};

    let day1 = 0xf6401a;
    let day2 = 0xf6402a;
    let clock = |date_word, seconds| ClockWords {
        date_word,
        seconds,
        nanos: 0,
    };
    let initial = compact_begin_engine(1_000, 0).state;
    // The incoming quotient is always 86,401. When the context clock is
    // ahead, #115 0x54bcc64 compares the unchanged pair at +0x6c/+0x60.
    for (previous, current, seconds, last, expected) in [
        (day1, day1, 0, 86_401, (13, 9)),       // equal bucket
        (day1, day1, 0, 86_402, (13, 9)),       // earlier bucket
        (day1, day2, 0, 86_400, (13, 9)),       // rotation within a date
        (day2, day2, 9, 86_400, (13, 9)),       // no rotation, same date
        (0xf6403a, day2, 9, 86_400, (13, 9)),   // reversed stored dates
        (day1, day2, 9, 86_400, (0, 0)),        // no rotation, distinct dates
        (day1, 0xffff_e01a, 0, 86_400, (0, 0)), // signed date ordering
    ] {
        let mut state = initial.clone();
        state.clocks = Some(CheckpointClocks {
            previous: clock(previous, 0),
            current: clock(current, seconds),
        });
        state.begin_block_logic_guard.as_mut().unwrap().last_bucket = last;
        state.actions.checks = 13;
        state.actions.successful_checks = 9;
        let mut e = AbciEngine::new(state);
        let b = block(500);
        let mut i = input(&b);
        i.rows = &[];
        i.header_actions = 0;
        i.incoming_clock = Some(clock(day2, 1));
        no_capture(&mut e, &i, vec![]).unwrap();
        let a = e.state.actions;
        assert_eq!(
            (a.checks, a.successful_checks),
            expected,
            "{current:x} {seconds} {last}"
        );
    }
}

// #115 0x59ec817 calls the post-block gate at 0x5a6db30 with a present
// checkpoint. Even an empty block can produce the fixed-height result.
mod checkpoint_queue {
    use super::*;
    use node115_abci::engine::{CheckpointQueueWords, LinkedCheckpoint};
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    fn periodic() -> LinkedCheckpoint {
        let b = block(500);
        let mut i = input(&b);
        i.header_actions = 0;
        i.rows = &[];
        engine(9_999, 1, None)
            .apply_checkpoint_block(
                &i,
                &support(),
                &BTreeMap::new(),
                0,
                |_, rows| assert!(rows.is_empty()),
                |_| vec![],
                leaf,
                |_, _| Ok(STATE.to_vec()),
                |_, _| 1,
            )
            .unwrap()
            .checkpoint
            .unwrap()
    }

    fn words(guard: u64, notification: u64) -> CheckpointQueueWords {
        CheckpointQueueWords {
            auxiliary: AtomicU64::new(u64::MAX),
            guard: AtomicU64::new(guard),
            notification: AtomicU64::new(notification),
        }
    }

    #[test]
    fn empty_block_pushes_linked_record_before_consuming_wake() {
        let cp = periodic();
        let q = words(u64::MAX - 3, 0);
        let mut expected = [0; 40];
        expected[..2].copy_from_slice(&[0x10, 0x27]);
        expected[8..].copy_from_slice(&digest(LINKED));
        let events = RefCell::new(vec![]);
        let mut slot = Some(|| {
            assert_eq!(q.notification.load(SeqCst), 0);
            q.notification.store(4, SeqCst);
            events.borrow_mut().push("wake");
        });
        let result = cp.handoff_to(
            2,
            &q,
            |record| {
                assert_eq!(record, expected);
                assert_eq!(q.auxiliary.load(SeqCst), 0);
                assert_eq!(q.guard.load(SeqCst), u64::MAX - 1);
                assert_eq!(q.notification.load(SeqCst), 0);
                events.borrow_mut().push("push");
            },
            &mut slot,
        );
        assert_eq!(result, CheckpointHandoff::Queue(expected));
        assert!(slot.is_none());
        assert_eq!(events.into_inner(), ["push", "wake"]);
        assert_eq!(q.notification.load(SeqCst), 4);
        assert_eq!(cp.linked_digest, digest(LINKED));
    }

    #[test]
    fn odd_guard_reverses_increment_but_overflow_stops_at_failure_call() {
        let cp = periodic();
        use CheckpointHandoff::{CounterOverflow, Discard, Retain};
        use CheckpointKind::Freeze;
        let high = u64::MAX;
        for (height, kind, flag, guard, result, count) in [
            (9_999, Freeze, 1, 0, Discard, high),
            (10_000, Freeze, 0, high - 1, Retain, high),
            (10_000, cp.kind, 1, high - 1, Retain, high),
            (10_000, cp.kind, 0, 1, Retain, high),
            (10_000, cp.kind, 2, high, Retain, high),
            (10_000, cp.kind, 0, high - 1, CounterOverflow, 0),
        ] {
            let item = LinkedCheckpoint {
                height,
                kind,
                ..cp.clone()
            };
            let q = words(guard, 0);
            let mut slot = Some(|| panic!("unexpected wake"));
            assert_eq!(
                item.handoff_to(flag, &q, |_| panic!("unexpected push"), &mut slot),
                result
            );
            assert_eq!(q.auxiliary.load(SeqCst), count);
            assert_eq!(q.guard.load(SeqCst), guard);
            assert_eq!(q.notification.load(SeqCst), 0);
            assert!(slot.is_some());
        }
    }

    #[test]
    fn notification_reads_after_push_and_only_zero_takes_the_slot() {
        let cp = periodic();
        for old in [1, 2, 4, u64::MAX] {
            let q = words(2, 0);
            let mut slot = Some(|| panic!("busy"));
            q.auxiliary.store(7, SeqCst);
            let status = cp.handoff_to(
                0,
                &q,
                |_| {
                    // Closure after acquisition does not reverse a completed push.
                    assert_eq!(q.guard.fetch_or(1, SeqCst), 4);
                    q.notification.store(old, SeqCst);
                },
                &mut slot,
            );
            assert_eq!(status, cp.handoff(0, 2));
            assert_eq!(q.guard.load(SeqCst), 5);
            assert_eq!(q.auxiliary.load(SeqCst), 8);
            assert_eq!(q.notification.load(SeqCst), old | 2);
            assert!(slot.is_some());
        }
        let q = words(0, 2);
        let mut absent: Option<fn()> = None;
        cp.handoff_to(0, &q, |_| q.notification.store(0, SeqCst), &mut absent);
        assert_eq!(q.notification.load(SeqCst), 0);
    }

    #[test]
    fn interrupted_push_never_reaches_notification() {
        let cp = periodic();
        let q = words(0, 0);
        let mut slot = Some(|| panic!("unexpected wake"));
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            cp.handoff_to(0, &q, |_| panic!("push interrupted"), &mut slot);
        }));
        assert!(stopped.is_err() && slot.is_some());
        assert_eq!(q.auxiliary.load(SeqCst), 0);
        assert_eq!(q.guard.load(SeqCst), 2);
        assert_eq!(q.notification.load(SeqCst), 0);
    }
}

#[test]
fn batch_index_controls_execution_but_replies_keep_their_original_positions() {
    use ItemResult::{Continued, InnerRejected};
    use node115_abci::actions::{ActionMembership, BatchAction, ItemResult, PreparedAction};
    use node115_abci::state::ACTION_SUCCESS_CODE;

    struct Action(u32);
    impl BatchAction for Action {
        fn kind(&self) -> u32 {
            self.0
        }
        fn is_cancel(&self) -> bool {
            matches!(self.0, 0x89 | 0x8a)
        }
        fn is_alo_only(&self) -> bool {
            self.0 == 0x94
        }
    }

    let mut e = engine(1, 100, None);
    let b = block(500);
    // Other, cancel, noop, ALO order, second cancel.
    let rows = [0x8b, 0x89, 0x86, 0x94, 0x8a].map(|kind| PreparedAction {
        tag: ACTION_SUCCESS_CODE,
        inline: [kind as u8; 20],
        descriptor: [0; 20],
        payload: Action(kind),
    });
    let input = CheckpointBlockInput {
        block: &b,
        rows: &rows,
        header_actions: rows.len() as u64,
        chain: REQUIRED_REPLAY_CHAIN,
        incoming_clock: None,
    };
    e.apply_checkpoint_block(
        &input,
        &support(),
        &BTreeMap::new(),
        0,
        |state, items| {
            let result = state.actions.execute_batch(
                true,
                items,
                &ActionMembership::default(),
                |_| 1,
                |s, item| {
                    if item.is_some() && s.index == 2 {
                        0x15
                    } else {
                        ACTION_SUCCESS_CODE
                    }
                },
                |s, _| s.index,
            );
            // The first cancellation runs third and receives the rejection.
            assert_eq!(
                result.items,
                [
                    Continued(4),
                    InnerRejected(0x15),
                    Continued(0),
                    Continued(1),
                    Continued(3)
                ]
            );
            assert_eq!(
                result.reply_keys,
                items.iter().map(|i| Some(i.inline)).collect::<Vec<_>>()
            );
        },
        |s| {
            let a = s.actions;
            assert_eq!((a.index, a.checks, a.successful_checks), (5, 6, 5));
            vec![]
        },
        |_| unreachable!(),
        |_, _| unreachable!(),
        |_, _| unreachable!(),
    )
    .unwrap();
}
