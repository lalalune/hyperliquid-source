use std::collections::BTreeMap;
use std::panic::catch_unwind;

use node115_abci::checkpoint_replay_fixture::{ReplayInitializer, RestoredState, SupportContext};
use node115_abci::engine::{
    AbciEngine, ApplyBlockPipelineInput, EngineBlock, block_execution_depth,
};
use node115_abci::state::{AbciState, REQUIRED_FEATURE_VERSION};

fn apply(mode: u32, expected: u64, mut action: impl FnMut()) {
    let state = RestoredState {
        checkpoint_path: "fixture/41".into(),
        height: 41,
        round: 105,
        loader_seq: 8,
        copied_round: 99,
        replay_initializer: ReplayInitializer {
            initial_height: 41,
            initial_round: 105,
        },
    };
    let mut engine =
        AbciEngine::new(AbciState::new(state, 1000, None)).with_root_context_mode(mode);
    let block = EngineBlock {
        prev_round: 105,
        new_round: 106,
        expected_loader_seq: 8,
        expected_copied_round: 99,
        external_votes: vec![],
        timer_eligible_heights: vec![],
        synthetic_local_root: None,
    };
    let input = ApplyBlockPipelineInput {
        block: &block,
        state_time: (8, 99),
        block_parent_time: (8, 99),
        header_actions: 1,
        payload_actions: 1,
        feature_version: REQUIRED_FEATURE_VERSION,
        prune_watermark: None,
    };
    let support = SupportContext {
        weights_32: BTreeMap::new(),
        fraction_20: 0.0,
        eligible_20: Default::default(),
        stored_total_20: 0,
    };
    engine
        .apply_block_pipeline(
            &input,
            &support,
            &BTreeMap::new(),
            0,
            |_| assert_eq!(block_execution_depth(), expected),
            |_| {
                assert_eq!(block_execution_depth(), expected);
                action();
            },
            |_| assert_eq!(block_execution_depth(), expected),
            |_, _| 0,
        )
        .unwrap();
}

#[test]
fn nested_blocks_share_depth_only_on_the_same_thread() {
    assert_eq!(block_execution_depth(), 0);
    apply(0, 1, || {
        apply(1, 2, || {});
        apply(2, 1, || {});
        assert_eq!(block_execution_depth(), 1);
        std::thread::spawn(|| {
            assert_eq!(block_execution_depth(), 0);
            apply(0, 1, || {});
            assert_eq!(block_execution_depth(), 0);
        })
        .join()
        .unwrap();
    });
    assert_eq!(block_execution_depth(), 0);
}

#[test]
fn panic_releases_only_the_entered_scope() {
    apply(1, 1, || {
        for (mode, expected) in [(0, 2), (2, 1)] {
            let result = catch_unwind(|| apply(mode, expected, || panic!("stop in action")));
            assert_eq!(
                result.unwrap_err().downcast_ref::<&str>(),
                Some(&"stop in action")
            );
            assert_eq!(block_execution_depth(), 1);
        }
    });
    assert_eq!(block_execution_depth(), 0);
}
