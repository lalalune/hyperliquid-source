use node115_abci::apply_block_115::*;
use node115_abci::engine::{CheckpointKind, RootPlanError};

fn ring(n: u64) -> HistoryMapRepr {
    HistoryMapRepr::VecDeque {
        cap: n,
        head: n / 2,
        entries: (0..n).map(|i| (i, [7; 32])).collect(),
    }
}

fn engine(
    height: u64,
    freeze: Option<u64>,
    mode: EngineWatermarkMode,
    n: u64,
) -> ApplyBlockEngine115 {
    ApplyBlockEngine115 {
        raw_hash_mode: mode,
        digest_watermark: None,
        state_height: height,
        state_round: 0,
        state_parent_time: (0, 0),
        freeze_height: freeze,
        feature_tag: 3,
        replay_counter: 0,
        tls_block_depth: 0,
        raw_history: ring(n),
        digest_history: ring(n),
    }
}

fn check(map: &HistoryMapRepr, height: u64, n: u64, value: u8) {
    let HistoryMapRepr::VecDeque { entries, .. } = map else {
        panic!()
    };
    let mut expected: std::collections::BTreeMap<_, _> = (0..n).map(|i| (i, [7; 32])).collect();
    expected.insert(height, [value; 32]);
    while expected.len() > 50 {
        expected.pop_first();
    }
    assert_eq!(*entries, expected.into_iter().collect::<Vec<_>>());
}

fn main() {
    integration();
    use EngineWatermarkMode as Mode;
    let mut counts = [0; 6];
    for h in [
        0u64,
        1,
        2,
        49,
        50,
        9999,
        10000,
        10001,
        20000,
        1 << 32,
        1 << 63,
        u64::MAX / 10000 * 10000,
        u64::MAX,
    ] {
        for freeze in [None, Some(h), h.checked_sub(1), h.checked_add(1)] {
            for mode in [Mode::None, Mode::Some(99), Mode::Replay] {
                for cadence in [0, 1, 2, 3, 1 << 32, u64::MAX] {
                    for n in [0, 1, 49, 50, 51, 63] {
                        let mut e = engine(h, freeze, mode, n);
                        let before = e.clone();
                        let mut computed = false;
                        let mut linked = None;
                        let result = e.post_apply_history(
                            cadence,
                            &mut vec![],
                            &mut vec![],
                            |s| {
                                assert_eq!(s, &before);
                                computed = true;
                                [11; 32]
                            },
                            |s, k, d| {
                                assert_eq!(*d, [11; 32]);
                                check(&s.digest_history, h, n, 11);
                                assert_eq!(s.raw_history, before.raw_history);
                                linked = Some(k);
                                ([0x55; 56], [22; 32])
                            },
                        );
                        // Follow the target's multiply/rotate predicate and ordered branches.
                        let fixed =
                            h.wrapping_mul(0xd288ce703afb7e91).rotate_right(4) < 0x68db8bac710cc;
                        let past = freeze.is_some_and(|x| x < h);
                        let replay = mode == Mode::Replay;
                        let class = if !fixed && past {
                            0
                        } else if replay {
                            1
                        } else if past {
                            0
                        } else if fixed || freeze == Some(h) {
                            2
                        } else if cadence == 0 {
                            3
                        } else if h % cadence == 0 {
                            4
                        } else {
                            5
                        };
                        counts[class] += 1;
                        assert_eq!(computed, matches!(class, 2 | 4));
                        assert_eq!(linked.is_some(), class == 2);
                        if !computed {
                            assert_eq!(e, before);
                        }
                        if class == 0 {
                            assert_eq!(
                                result,
                                Err(PostApplyError115::Plan(RootPlanError::PastFreeze {
                                    height: h,
                                    freeze: freeze.unwrap()
                                }))
                            );
                        } else if class == 3 {
                            assert_eq!(
                                result,
                                Err(PostApplyError115::Plan(RootPlanError::ZeroInterval))
                            );
                        } else {
                            let row = PostApplyCheckpoint115::decode(&result.unwrap());
                            if computed {
                                check(&e.digest_history, h, n, 11);
                            }
                            if class == 2 {
                                check(&e.raw_history, h, n, 22);
                                assert_eq!(
                                    linked,
                                    Some(if freeze == Some(h) {
                                        CheckpointKind::Freeze
                                    } else {
                                        CheckpointKind::Periodic
                                    })
                                );
                                assert_eq!(
                                    row,
                                    Some(PostApplyCheckpoint115 {
                                        descriptors: [0x55; 56],
                                        height: h,
                                        linked_digest: [22; 32],
                                        state_digest: [11; 32]
                                    })
                                );
                            } else {
                                assert_eq!(row, None);
                                assert_eq!(e.raw_history, before.raw_history);
                            }
                        }
                    }
                }
            }
        }
    }
    let mut e = engine(10000, None, Mode::None, 0);
    let mut invalid = vec![5];
    assert_eq!(
        e.post_apply_history(
            1,
            &mut invalid,
            &mut vec![],
            |_| [11; 32],
            |_, _, _| panic!()
        ),
        Err(PostApplyError115::DigestHistory)
    );
    assert_eq!(e.digest_history, ring(0));
    assert_eq!(
        e.post_apply_history(
            1,
            &mut vec![],
            &mut invalid,
            |_| [11; 32],
            |_, _, _| ([0; 56], [22; 32])
        ),
        Err(PostApplyError115::RawHistory)
    );
    check(&e.digest_history, 10000, 0, 11);
    assert_eq!(e.raw_history, ring(0));
    println!("past,replay,checkpoint,zero,digest_only,skip={counts:?} invalid=2");
}

use node115_abci::state::ClockWords;
struct Hooks;
impl ApplyBlockHooks115 for Hooks {
    fn begin_block(
        &mut self,
        _: &mut ApplyBlockEngine115,
        _: ClockWords,
        _: u64,
        _: bool,
    ) -> [u8; 24] {
        [0; 24]
    }
    fn apply_actions(&mut self, i: &[PreparedActionInput]) -> u64 {
        assert!(i.is_empty());
        0
    }
    fn zip_action_results(
        &mut self,
        _: &[IndexedHeaderRow],
        _: u64,
    ) -> Vec<Option<MergedActionEntry>> {
        vec![]
    }
    fn map_insert(
        &mut self,
        _: &mut ActionMapState,
        _: u64,
        _: &[u8; 56],
    ) -> Option<ReplacedActionVec> {
        panic!()
    }
    fn after_actions(&mut self, _: ActionMapState) -> [u8; 24] {
        [0; 24]
    }
    fn end_block(&mut self, e: &mut ApplyBlockEngine115, _: bool) -> EndBlockHookOutput {
        e.state_height += 1;
        EndBlockHookOutput {
            prefix: [0; 24],
            raw_quorum: vec![],
            digest_quorum: vec![],
        }
    }
    fn split_off_raw_history(&mut self, m: &mut HistoryMapRepr, h: u64) -> SplitOffHookOutput {
        assert_eq!(h, 4);
        m.split_known_shape(h).unwrap()
    }
    fn split_off_digest_history(&mut self, m: &mut HistoryMapRepr, h: u64) -> SplitOffHookOutput {
        assert_eq!(h, 3);
        m.split_known_shape(h).unwrap()
    }
    fn post_apply_block(&mut self, e: &mut ApplyBlockEngine115) -> [u8; 128] {
        e.post_apply_history(
            0,
            &mut vec![],
            &mut vec![],
            |_| [11; 32],
            |_, _, _| ([1; 56], [22; 32]),
        )
        .unwrap()
    }
}

fn integration() {
    let mut e = engine(9999, None, EngineWatermarkMode::Some(3), 5);
    e.digest_watermark = Some(2);
    let input = ApplyBlockInput115 {
        round: 1,
        parent_round: 0,
        parent_time: (0, 0),
        clock_words: ClockWords {
            date_word: 0,
            seconds: 0,
            nanos: 0,
        },
        header_action_count: 0,
        payload_action_count: 0,
        header_rows: vec![],
        payload_rows: vec![],
    };
    let out = apply_block_115(&mut e, &input, &mut Hooks).result.unwrap();
    let row = out.checkpoint().unwrap();
    assert_eq!(row.height, 10000);
    let HistoryMapRepr::VecDeque { entries: raw, .. } = e.raw_history else {
        panic!()
    };
    let HistoryMapRepr::VecDeque { entries: state, .. } = e.digest_history else {
        panic!()
    };
    assert_eq!(raw, vec![(4, [7; 32]), (10000, row.linked_digest)]);
    assert_eq!(
        state,
        vec![(3, [7; 32]), (4, [7; 32]), (10000, row.state_digest)]
    );
    println!("apply_block_115 post_prune_checkpoint=ok");
}
